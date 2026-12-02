"""
HawkEyes Dataset Loader & Downloader
Unified streaming ingestion, schema normalization, and download utilities for
large-scale phishing & malicious URL benchmark datasets:

  1. phreshphish      — PhreshPhish (2026), Hugging Face (phreshphish/phreshphish)
  2. kaggle_malicious — Kaggle Malicious URLs Dataset (sid321axn/malicious-urls-dataset)
  3. phiusiil         — UCI PhiUSIIL Phishing URL Dataset (UCI ID 967)
  4. phishtank        — Kaggle PhishTank Active Phishing URLs (quangnguynv)
  5. custom           — Any local CSV, TSV, JSONL, ZIP, Parquet, or URL-per-line TXT
"""
import argparse
import csv
import glob
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from typing import Iterator, Optional

import requests

# Support very large HTML/Title fields in CSVs (safe C-long ceiling on Windows)
try:
    csv.field_size_limit(50 * 1024 * 1024)
except OverflowError:
    csv.field_size_limit(2_147_483_647)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATASETS_DIR = os.path.join(BASE_DIR, "datasets")

DATASET_REGISTRY = {
    "phreshphish": {
        "title": "PhreshPhish Dataset (2026)",
        "source": "Hugging Face (phreshphish/phreshphish)",
        "scale": "498,255 train + 168,060 test URL-HTML pairs (298k+ phish, 368k benign)",
        "default_files": [
            "phreshphish_test_000.parquet",
            "phreshphish_test.parquet",
            "phreshphish.parquet",
            "phreshphish.jsonl",
            "phreshphish.csv",
            "phreshphish_sample.jsonl",
        ],
        "hf_repo": "phreshphish/phreshphish",
        "parquet_url_template": (
            "https://huggingface.co/datasets/phreshphish/phreshphish/resolve/"
            "refs%2Fconvert%2Fparquet/default/test/{shard:04d}.parquet"
        ),
        "parquet_url": (
            "https://huggingface.co/datasets/phreshphish/phreshphish/resolve/"
            "refs%2Fconvert%2Fparquet/default/test/0000.parquet"
        ),
        "first_rows_url": (
            "https://datasets-server.huggingface.co/first-rows?"
            "dataset=phreshphish%2Fphreshphish&config=default&split=test"
        ),
    },
    "kaggle_malicious": {
        "title": "Kaggle Malicious URLs Dataset (sid321axn)",
        "source": "Kaggle (sid321axn/malicious-urls-dataset)",
        "scale": "651,191 URLs across benign, phishing, malware, and defacement classes",
        "default_files": [
            "malicious_phish.csv",
            "malicious_urls.csv",
            "kaggle_malicious.csv",
            "malicious-urls-dataset.zip",
        ],
        "kaggle_slugs": ["sid321axn/malicious-urls-dataset"],
    },
    "phiusiil": {
        "title": "UCI PhiUSIIL Phishing URL Dataset",
        "source": "UCI ML Repository (ID 967, donated March 2024)",
        "scale": "235,795 URLs (134,850 legitimate, 100,945 phishing) + 54 extracted features (~54.2 MB CSV)",
        "default_files": [
            "phiusiil.csv",
            "PhiUSIIL_Phishing_URL_Dataset.csv",
            "data.csv",
        ],
        "download_url": "https://archive.ics.uci.edu/static/public/967/data.csv",
        "note": "In UCI PhiUSIIL, raw CSV label 1=legitimate and 0=phishing (automatically inverted to 1=threat).",
    },
    "phishtank": {
        "title": "Kaggle PhishTank Active Phishing URLs (quangnguynv)",
        "source": "Kaggle (quangnguynv) / PhishTank verified feed",
        "scale": "56,079 confirmed active phishing URLs",
        "default_files": [
            "phishtank.csv",
            "verified_online.csv",
            "phishtank_urls.csv",
            "phishtank_dataset.csv",
        ],
        "kaggle_slugs": [
            "quangnguynv/phishtank-phishing-url",
            "quangnguynv/phishtank-url-dataset",
            "quangnguynv/phishtank-phishing-urls",
        ],
    },
    "custom": {
        "title": "Custom Local Dataset (CSV / TSV / JSONL / ZIP / Parquet / TXT)",
        "source": "Local file supplied via --file",
        "scale": "User-provided dataset",
        "default_files": [],
    },
}


@dataclass
class BenchmarkRecord:
    """Normalized benchmark row consumed by benchmark.py."""

    url: str
    label: int  # 1 = malicious/phishing threat, 0 = benign/legitimate
    category: str = "unknown"
    target: str = ""
    html: str = ""
    features: dict = field(default_factory=dict)


def _to_int(val, default=None):
    if val is None or val == "":
        return default
    try:
        return int(float(str(val).strip()))
    except (ValueError, TypeError):
        return default


def normalize_label(raw_label, dataset_key: str) -> tuple[Optional[int], str]:
    """
    Normalizes raw dataset labels to unified binary ground truth:
      1 -> Malicious / Phishing / Defacement / Malware
      0 -> Benign / Legitimate

    Returns:
      (binary_label_or_None, normalized_category)
    """
    if raw_label is None:
        return None, "unknown"

    val_str = str(raw_label).strip().lower()
    if not val_str:
        return None, "unknown"

    # Explicit UCI PhiUSIIL convention: 1 = legitimate, 0 = phishing
    if dataset_key == "phiusiil":
        if val_str in ("1", "1.0", "true"):
            return 0, "benign"
        if val_str in ("0", "0.0", "false"):
            return 1, "phishing"

    # Textual categories (PhreshPhish, Kaggle Malicious URLs, custom CSVs)
    if val_str in ("benign", "legitimate", "legit", "clean", "safe", "good", "normal"):
        return 0, "benign"
    if val_str in ("phish", "phishing"):
        return 1, "phishing"
    if val_str in ("malware", "malicious_download", "trojan", "ransomware"):
        return 1, "malware"
    if val_str in ("defacement",):
        return 1, "defacement"
    if val_str in ("malicious", "bad", "spam", "threat", "fraud", "true", "yes"):
        return 1, val_str

    # Generic binary integer fallback: 1 = malicious/phishing, 0 = benign
    if val_str in ("1", "1.0"):
        return 1, "phishing"
    if val_str in ("0", "0.0", "-1", "false", "no"):
        return 0, "benign"

    return None, val_str


def _extract_phiusiil_features(row: dict) -> dict:
    """Extracts comparable structural & page features from a PhiUSIIL row."""
    feats = {}
    if "IsDomainIP" in row:
        feats["is_domain_ip"] = _to_int(row.get("IsDomainIP"))
    if "IsHTTPS" in row:
        feats["is_https"] = _to_int(row.get("IsHTTPS"))
    if "NoOfSubDomain" in row:
        feats["num_subdomains"] = _to_int(row.get("NoOfSubDomain"))
    if "URLLength" in row:
        feats["url_length"] = _to_int(row.get("URLLength"))
    if "HasObfuscation" in row:
        feats["has_obfuscation"] = _to_int(row.get("HasObfuscation"))
    if "HasPasswordField" in row:
        feats["has_password_field"] = _to_int(row.get("HasPasswordField"))
    if "HasExternalFormSubmit" in row:
        feats["has_external_form_submit"] = _to_int(row.get("HasExternalFormSubmit"))
    if "TLD" in row:
        feats["tld"] = (row.get("TLD") or "").strip().lower()
    if "Domain" in row:
        feats["domain"] = (row.get("Domain") or "").strip().lower()
    if "Title" in row:
        feats["title"] = (row.get("Title") or "").strip()
    return feats


def _pick_first(row: dict, candidates: tuple[str, ...]):
    lowered_map = None
    for key in candidates:
        if key in row and row[key] is not None and str(row[key]).strip() != "":
            return row[key]
    lowered_map = {k.lower().strip(): v for k, v in row.items()}
    for key in candidates:
        lk = key.lower()
        if lk in lowered_map and lowered_map[lk] is not None and str(lowered_map[lk]).strip() != "":
            return lowered_map[lk]
    return None


def row_to_record(
    row: dict,
    dataset_key: str,
    include_html: bool = False,
    assume_label: Optional[int] = None,
) -> Optional[BenchmarkRecord]:
    """Converts a raw dict row into a normalized BenchmarkRecord."""
    url = _pick_first(row, ("url", "URL", "uri", "link", "domain"))
    if not url:
        return None
    url = str(url).strip()
    if not url:
        return None

    # PhishTank raw verified dumps have phish_id/verified/online columns without a binary label
    raw_target = _pick_first(row, ("target", "brand", "impersonated_brand")) or ""
    raw_target = str(raw_target).strip()
    if raw_target.lower() in ("none", "null", "other", "nan"):
        raw_target = ""

    raw_label = _pick_first(
        row,
        ("label", "type", "class", "status", "result", "is_phishing", "malicious", "category"),
    )

    if dataset_key == "phishtank" and raw_label is None:
        # Standard PhishTank export where all entries are confirmed phishing URLs
        if any(k in row for k in ("phish_id", "verified", "online", "submission_time")):
            bin_label, category = 1, "phishing"
        elif assume_label is not None:
            bin_label = int(assume_label)
            category = "phishing" if bin_label == 1 else "benign"
        else:
            bin_label, category = 1, "phishing"
    elif raw_label is not None:
        bin_label, category = normalize_label(raw_label, dataset_key)
    elif assume_label is not None:
        bin_label = int(assume_label)
        category = "phishing" if bin_label == 1 else "benign"
    else:
        return None

    if bin_label is None:
        return None

    html_val = ""
    if include_html:
        raw_html = _pick_first(row, ("html", "HTML", "content", "page_source"))
        if raw_html:
            html_val = str(raw_html)

    features = {}
    if dataset_key == "phiusiil" or "IsDomainIP" in row or "NoOfSubDomain" in row:
        features = _extract_phiusiil_features(row)

    if dataset_key == "phishtank" and "online" in row:
        features["phishtank_online"] = str(row.get("online", "")).strip().lower()

    return BenchmarkRecord(
        url=url,
        label=bin_label,
        category=category,
        target=raw_target,
        html=html_val,
        features=features,
    )


def resolve_dataset_paths(
    dataset_key: str,
    custom_path: Optional[str] = None,
    datasets_dir: str = DEFAULT_DATASETS_DIR,
) -> list[str]:
    """Resolves one or more local file paths (e.g. multi-shard Parquet) for a dataset key."""
    if custom_path:
        return [os.path.abspath(custom_path)] if os.path.exists(custom_path) else []

    spec = DATASET_REGISTRY.get(dataset_key)
    if not spec:
        return []

    found = []
    if os.path.isdir(datasets_dir):
        if dataset_key == "phreshphish":
            shard_matches = sorted(
                m
                for pat in ("phreshphish_test_*.parquet", "*test-*.parquet", "*train-*.parquet")
                for m in glob.glob(os.path.join(datasets_dir, pat))
                if os.path.isfile(m)
            )
            if shard_matches:
                # Preserve deterministic sorted order without duplicates
                return list(dict.fromkeys(shard_matches))

    for fname in spec.get("default_files", []):
        candidate = os.path.join(datasets_dir, fname)
        if os.path.exists(candidate):
            return [candidate]

    # Glob fallback inside datasets_dir matching dataset key
    if os.path.isdir(datasets_dir):
        patterns = [f"*{dataset_key}*", f"*{dataset_key.replace('_', '')}*"]
        if dataset_key == "kaggle_malicious":
            patterns.extend(["*malicious*phish*", "*malicious*url*", "*sid321*"])
        elif dataset_key == "phishtank":
            patterns.extend(["*phishtank*", "*verified_online*", "*quangnguynv*"])
        elif dataset_key == "phreshphish":
            patterns.extend(["*phreshphish*"])
        elif dataset_key == "phiusiil":
            patterns.extend(["*PhiUSIIL*", "*phiusiil*"])

        for pat in patterns:
            matches = sorted(glob.glob(os.path.join(datasets_dir, pat)))
            for m in matches:
                if os.path.isfile(m) and not m.endswith(".part"):
                    found.append(m)
            if found:
                return list(dict.fromkeys(found))

    return []


def resolve_dataset_path(
    dataset_key: str,
    custom_path: Optional[str] = None,
    datasets_dir: str = DEFAULT_DATASETS_DIR,
) -> Optional[str]:
    """Resolves the primary local file path for the given dataset key."""
    paths = resolve_dataset_paths(dataset_key, custom_path=custom_path, datasets_dir=datasets_dir)
    return paths[0] if paths else None


def _stream_download(url: str, dest_path: str, desc: str = "") -> str:
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    tmp_path = dest_path + ".part"
    print(f"Downloading {desc or url} -> {dest_path}")
    with requests.get(url, stream=True, timeout=30) as resp:
        resp.raise_for_status()
        total = int(resp.headers.get("Content-Length") or 0)
        downloaded = 0
        last_pct = -1
        with open(tmp_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                f.write(chunk)
                downloaded += len(chunk)
                if total > 0:
                    pct = int((downloaded * 100) / total)
                    if pct >= last_pct + 10 or pct == 100:
                        mb_done = downloaded / (1024 * 1024)
                        mb_tot = total / (1024 * 1024)
                        print(f"  ... {pct:3d}% ({mb_done:.1f} / {mb_tot:.1f} MB)")
                        last_pct = pct
    shutil.move(tmp_path, dest_path)
    return dest_path


def _find_kaggle_credentials() -> tuple[str, str, str]:
    """
    Discovers Kaggle API credentials across env vars, local project directory,
    ~/.kaggle/kaggle.json, and WSL Windows user directories.

    Returns:
        (username, key, api_token)
    """
    api_token = os.environ.get("KAGGLE_API_TOKEN", "").strip()
    username = os.environ.get("KAGGLE_USERNAME", "").strip()
    key = os.environ.get("KAGGLE_KEY", "").strip()
    if api_token or (username and key):
        return username, key, api_token

    candidate_files = [
        os.path.join(os.path.expanduser("~"), ".kaggle", "kaggle.json"),
        os.path.join(BASE_DIR, ".kaggle", "kaggle.json"),
        os.path.join(BASE_DIR, "kaggle.json"),
    ]
    # Support running in WSL while kaggle.json lives in Windows %USERPROFILE%\.kaggle
    if os.path.isdir("/mnt/c/Users"):
        candidate_files.extend(glob.glob("/mnt/c/Users/*/.kaggle/kaggle.json"))
        candidate_files.extend(glob.glob("/mnt/c/Users/*/Downloads/kaggle.json"))

    for path in candidate_files:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    creds = json.load(f)
                u = (creds.get("username") or "").strip()
                k = (creds.get("key") or "").strip()
                t = (creds.get("token") or creds.get("api_token") or "").strip()
                if t or (u and k):
                    return u, k, t
            except Exception:
                continue

    return "", "", ""


def _try_kaggle_download(slugs: list[str], datasets_dir: str) -> Optional[str]:
    """Attempts to download a Kaggle dataset via kagglehub, Kaggle CLI, or API credentials."""
    os.makedirs(datasets_dir, exist_ok=True)
    username, key, api_token = _find_kaggle_credentials()

    # Propagate discovered credentials to environment so CLI / kagglehub sees them
    env = os.environ.copy()
    if username and key:
        env.setdefault("KAGGLE_USERNAME", username)
        env.setdefault("KAGGLE_KEY", key)
    if api_token:
        env.setdefault("KAGGLE_API_TOKEN", api_token)

    # 1. Try kaggle CLI executable if installed and creds are present
    kaggle_exe = shutil.which("kaggle")
    if kaggle_exe and (api_token or (username and key)):
        for slug in slugs:
            try:
                cmd = [kaggle_exe, "datasets", "download", "-d", slug, "-p", datasets_dir, "--unzip"]
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
                if proc.returncode == 0:
                    return datasets_dir
            except Exception:
                continue

    # 2. Try kagglehub if installed
    try:
        import kagglehub

        for slug in slugs:
            try:
                cached_dir = kagglehub.dataset_download(slug)
                if cached_dir and os.path.isdir(cached_dir):
                    for fn in os.listdir(cached_dir):
                        src = os.path.join(cached_dir, fn)
                        if os.path.isfile(src):
                            shutil.copy2(src, os.path.join(datasets_dir, fn))
                    return datasets_dir
            except Exception:
                continue
    except ImportError:
        pass

    # 3. Direct Kaggle v1 REST API using Bearer token or HTTP Basic Auth
    if api_token or (username and key):
        headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
        auth = (username, key) if (username and key and not api_token) else None
        for slug in slugs:
            api_url = f"https://www.kaggle.com/api/v1/datasets/download/{slug}"
            zip_name = slug.split("/")[-1] + ".zip"
            zip_path = os.path.join(datasets_dir, zip_name)
            try:
                with requests.get(api_url, auth=auth, headers=headers, stream=True, timeout=30) as resp:
                    if resp.status_code == 200:
                        with open(zip_path, "wb") as f:
                            for chunk in resp.iter_content(chunk_size=65536):
                                if chunk:
                                    f.write(chunk)
                        with zipfile.ZipFile(zip_path, "r") as zf:
                            zf.extractall(datasets_dir)
                        return zip_path
            except Exception:
                continue

    return None


def download_dataset(
    dataset_key: str,
    datasets_dir: str = DEFAULT_DATASETS_DIR,
    force: bool = False,
    shards: int = 1,
) -> Optional[str]:
    """
    Downloads the requested dataset (or sample) into datasets_dir.
    Supports:
      - phiusiil           : Direct UCI ML Repository CSV (~54.2 MB, zero auth)
      - phreshphish-sample : Instant JSONL sample from HF API (zero extra libs)
      - phreshphish        : 1..N Parquet test shards from Hugging Face (--shards N)
      - kaggle_malicious   : Uses Kaggle CLI/kagglehub/credentials if configured
      - phishtank          : Uses Kaggle CLI/kagglehub/credentials if configured
    """
    os.makedirs(datasets_dir, exist_ok=True)

    if dataset_key == "phiusiil":
        dest = os.path.join(datasets_dir, "phiusiil.csv")
        if os.path.exists(dest) and not force:
            return dest
        return _stream_download(DATASET_REGISTRY["phiusiil"]["download_url"], dest, "UCI PhiUSIIL (data.csv)")

    if dataset_key == "phreshphish-sample":
        dest = os.path.join(datasets_dir, "phreshphish_sample.jsonl")
        if os.path.exists(dest) and not force:
            return dest
        url = DATASET_REGISTRY["phreshphish"]["first_rows_url"]
        print("Fetching PhreshPhish live sample rows from Hugging Face API...")
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        payload = resp.json()
        rows = [item.get("row", {}) for item in payload.get("rows", []) if item.get("row")]
        with open(dest, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"Saved {len(rows)} sample rows -> {dest}")
        return dest

    if dataset_key == "phreshphish":
        shard_count = max(1, min(int(shards or 1), 21))
        url_tpl = DATASET_REGISTRY["phreshphish"]["parquet_url_template"]
        downloaded_paths = []
        for s_idx in range(shard_count):
            dest = os.path.join(datasets_dir, f"phreshphish_test_{s_idx:03d}.parquet")
            if os.path.exists(dest) and not force:
                downloaded_paths.append(dest)
                continue
            shard_url = url_tpl.format(shard=s_idx)
            downloaded_paths.append(
                _stream_download(shard_url, dest, f"PhreshPhish Parquet test shard ({s_idx:04d}.parquet)")
            )
        return downloaded_paths[0] if len(downloaded_paths) == 1 else f"{len(downloaded_paths)} shards in {datasets_dir}"

    if dataset_key in ("kaggle_malicious", "phishtank"):
        existing = resolve_dataset_path(dataset_key, datasets_dir=datasets_dir)
        if existing and not force:
            return existing
        slugs = DATASET_REGISTRY[dataset_key]["kaggle_slugs"]
        dl_res = _try_kaggle_download(slugs, datasets_dir)
        resolved = resolve_dataset_path(dataset_key, datasets_dir=datasets_dir)
        if dl_res and resolved:
            return resolved
        raise RuntimeError(
            f"Kaggle requires authentication to download '{slugs[0]}'.\n"
            f"Option 1 (API): Put your kaggle.json in ~/.kaggle/kaggle.json (or {BASE_DIR}/kaggle.json),\n"
            f"               or export KAGGLE_USERNAME + KAGGLE_KEY (or KAGGLE_API_TOKEN).\n"
            f"Option 2 (Manual): Download the dataset ZIP/CSV from https://www.kaggle.com/datasets/{slugs[0]}\n"
            f"                  and drop it directly into:\n"
            f"                    {datasets_dir}"
        )

    raise ValueError(f"Unknown dataset download target: {dataset_key}")


def _iter_csv_stream(text_stream, delimiter: str = ",") -> Iterator[dict]:
    reader = csv.DictReader(text_stream, delimiter=delimiter)
    for row in reader:
        yield row


def _iter_parquet_records(file_path: str, include_html: bool = False) -> Iterator[dict]:
    cols = ["url", "label", "target", "sha256", "date"]
    if include_html:
        cols.append("html")

    # 1. Try pyarrow (fastest, column pruning skips huge HTML blob unless needed)
    try:
        import pyarrow.parquet as pq

        pf = pq.ParquetFile(file_path)
        available = set(pf.schema_arrow.names)
        read_cols = [c for c in cols if c in available]
        if not read_cols:
            read_cols = None
        for batch in pf.iter_batches(batch_size=4096, columns=read_cols):
            py_dict = batch.to_pydict()
            keys = list(py_dict.keys())
            if not keys:
                continue
            n_rows = len(py_dict[keys[0]])
            for i in range(n_rows):
                yield {k: py_dict[k][i] for k in keys}
        return
    except ImportError:
        pass

    # 2. Try duckdb
    try:
        import duckdb

        col_list = ", ".join(cols) if include_html else "url, label, target"
        con = duckdb.connect(":memory:")
        try:
            rel = con.execute(f"SELECT {col_list} FROM read_parquet(?)", [file_path])
            col_names = [d[0] for d in rel.description]
            while True:
                rows = rel.fetchmany(4096)
                if not rows:
                    break
                for r in rows:
                    yield dict(zip(col_names, r))
            return
        finally:
            con.close()
    except ImportError:
        pass

    # 3. Try pandas
    try:
        import pandas as pd

        df = pd.read_parquet(file_path)
        keep = [c for c in cols if c in df.columns]
        if keep:
            df = df[keep]
        for rec in df.to_dict(orient="records"):
            yield rec
        return
    except ImportError:
        pass

    raise RuntimeError(
        "Reading .parquet files (like PhreshPhish shards) requires 'pyarrow', 'duckdb', or 'pandas'.\n"
        "Install one via:\n"
        "  pip install pyarrow\n"
        "Or test right away without extra dependencies using the JSONL sample:\n"
        "  python dataset_loader.py --download phreshphish-sample"
    )


def _iter_raw_rows(file_path: str, include_html: bool = False, assume_label: Optional[int] = None) -> Iterator[dict]:
    ext = os.path.splitext(file_path)[1].lower()

    if ext == ".parquet":
        yield from _iter_parquet_records(file_path, include_html=include_html)
        return

    if ext == ".zip":
        with zipfile.ZipFile(file_path, "r") as zf:
            members = [n for n in zf.namelist() if not n.endswith("/") and n.lower().endswith((".csv", ".tsv", ".jsonl", ".txt"))]
            if not members:
                raise RuntimeError(f"No CSV/TSV/JSONL/TXT files found inside archive: {file_path}")
            # Pick the largest file inside archive
            members.sort(key=lambda n: zf.getinfo(n).file_size, reverse=True)
            chosen = members[0]
            chosen_ext = os.path.splitext(chosen)[1].lower()
            with zf.open(chosen, "r") as raw_bin:
                text_stream = io.TextIOWrapper(raw_bin, encoding="utf-8", errors="replace", newline="")
                if chosen_ext == ".tsv":
                    yield from _iter_csv_stream(text_stream, delimiter="\t")
                elif chosen_ext == ".jsonl":
                    for line in text_stream:
                        line = line.strip()
                        if line:
                            yield json.loads(line)
                elif chosen_ext == ".txt":
                    for line in text_stream:
                        u = line.strip()
                        if u and not u.startswith("#"):
                            yield {"url": u, "label": assume_label if assume_label is not None else 1}
                else:
                    yield from _iter_csv_stream(text_stream, delimiter=",")
        return

    if ext in (".jsonl", ".ndjson"):
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    yield json.loads(line)
        return

    if ext == ".json":
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
            if isinstance(data, dict) and "rows" in data:
                for item in data["rows"]:
                    yield item.get("row", item)
            elif isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        yield item
        return

    if ext == ".txt":
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                u = line.strip()
                if u and not u.startswith("#"):
                    yield {"url": u, "label": assume_label if assume_label is not None else 1}
        return

    delim = "\t" if ext == ".tsv" else ","
    with open(file_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        yield from _iter_csv_stream(f, delimiter=delim)


def iter_dataset_records(
    dataset_key: str,
    file_path: Optional[str] = None,
    limit: Optional[int] = None,
    include_html: bool = False,
    assume_label: Optional[int] = None,
    hf_split: str = "test",
) -> Iterator[BenchmarkRecord]:
    """
    Streams normalized BenchmarkRecord objects from local datasets (or optional
    Hugging Face `datasets` streaming when dataset_key=='phreshphish' and no local file).
    """
    resolved_list = resolve_dataset_paths(dataset_key, custom_path=file_path)

    if not resolved_list and dataset_key == "phreshphish":
        # Optional direct streaming via HuggingFace datasets library if installed
        try:
            from datasets import load_dataset

            ds = load_dataset("phreshphish/phreshphish", split=hf_split, streaming=True)
            count = 0
            for row in ds:
                rec = row_to_record(row, dataset_key, include_html=include_html, assume_label=assume_label)
                if rec is None:
                    continue
                yield rec
                count += 1
                if limit and count >= limit:
                    break
            return
        except ImportError:
            pass

    if not resolved_list:
        slug_hint = ""
        if dataset_key in ("kaggle_malicious", "phishtank"):
            slug = DATASET_REGISTRY[dataset_key]["kaggle_slugs"][0]
            slug_hint = (
                f"\nOr download manually from https://www.kaggle.com/datasets/{slug}"
                f" and place the CSV/ZIP in: {DEFAULT_DATASETS_DIR}"
            )
        raise FileNotFoundError(
            f"No dataset file found for '{dataset_key}'.\n"
            f"Run 'python dataset_loader.py --download {dataset_key}' or specify '--file <path>'.{slug_hint}"
        )

    count = 0
    for fpath in resolved_list:
        for row in _iter_raw_rows(fpath, include_html=include_html, assume_label=assume_label):
            rec = row_to_record(row, dataset_key, include_html=include_html, assume_label=assume_label)
            if rec is None:
                continue
            yield rec
            count += 1
            if limit and count >= limit:
                return


def inspect_dataset(dataset_key: str, file_path: Optional[str] = None, sample_rows: int = 5) -> dict:
    """Quick summary of class counts (up to scan cap) and sample records."""
    resolved = resolve_dataset_path(dataset_key, custom_path=file_path)
    pos = 0
    neg = 0
    categories = {}
    samples = []
    targets = set()
    has_html = False
    has_features = False

    for i, rec in enumerate(iter_dataset_records(dataset_key, file_path=resolved, limit=5000, include_html=True)):
        if rec.label == 1:
            pos += 1
        else:
            neg += 1
        categories[rec.category] = categories.get(rec.category, 0) + 1
        if rec.target:
            targets.add(rec.target)
        if rec.html:
            has_html = True
        if rec.features:
            has_features = True
        if len(samples) < sample_rows:
            samples.append({
                "url": rec.url[:90],
                "label": rec.label,
                "category": rec.category,
                "target": rec.target,
                "html_bytes": len(rec.html),
            })

    return {
        "dataset": dataset_key,
        "path": resolved or "(streaming)",
        "sampled_total": pos + neg,
        "threat_count": pos,
        "benign_count": neg,
        "categories": categories,
        "has_html": has_html,
        "has_precomputed_features": has_features,
        "sample_targets": sorted(list(targets))[:15],
        "samples": samples,
    }


def main():
    parser = argparse.ArgumentParser(description="HawkEyes Benchmark Dataset Registry & Downloader")
    parser.add_argument("--list", action="store_true", help="List supported benchmark datasets and local status")
    parser.add_argument(
        "--download",
        type=str,
        choices=["phiusiil", "phreshphish", "phreshphish-sample", "kaggle_malicious", "phishtank"],
        help="Download a dataset into datasets/",
    )
    parser.add_argument("--shards", type=int, default=1, help="Number of Parquet shards to download for PhreshPhish (1-21)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing downloaded file")
    parser.add_argument("--inspect", type=str, help="Inspect schema and first 5,000 rows of a dataset")
    parser.add_argument("--file", type=str, help="Explicit file path for --inspect")
    args = parser.parse_args()

    if args.list or (not args.download and not args.inspect):
        print("\nHawkEyes Supported Benchmark Datasets:\n")
        for key, info in DATASET_REGISTRY.items():
            if key == "custom":
                continue
            local_paths = resolve_dataset_paths(key)
            if len(local_paths) > 1:
                status = f"READY ({len(local_paths)} shards: {os.path.basename(local_paths[0])} .. {os.path.basename(local_paths[-1])})"
            elif local_paths:
                status = f"READY ({os.path.basename(local_paths[0])})"
            else:
                status = "NOT DOWNLOADED"
            print(f"  [{key}] {info['title']}")
            print(f"     Source : {info['source']}")
            print(f"     Scale  : {info['scale']}")
            print(f"     Status : {status}")
            if "note" in info:
                print(f"     Note   : {info['note']}")
            print()
        return

    if args.download:
        try:
            path = download_dataset(args.download, force=args.force, shards=args.shards)
            print(f"\nDataset ready at: {path}")
        except Exception as e:
            print(f"\nDownload failed: {e}", file=sys.stderr)
            sys.exit(1)

    if args.inspect:
        try:
            info = inspect_dataset(args.inspect, file_path=args.file)
            print(json.dumps(info, indent=2))
        except Exception as e:
            print(f"Inspection failed: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
