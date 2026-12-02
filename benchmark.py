#!/usr/bin/env python3
"""
HawkEyes Internal Accuracy & Detailing Benchmark Suite
Evaluates HawkEyes' real threat detection engines at scale across large phishing
and malicious URL datasets:

  1. phreshphish      — PhreshPhish (2026, Hugging Face) [URL + optional HTML & brand]
  2. kaggle_malicious — Kaggle Malicious URLs (sid321axn) [benign/phish/malware/deface]
  3. phiusiil         — UCI PhiUSIIL Phishing URL Dataset [URL + feature parity audit]
  4. phishtank        — Kaggle PhishTank Active URLs (quangnguynv) [Recall + target]
  5. custom           — Any local CSV, TSV, JSONL, ZIP, Parquet, or TXT file

Uses multi-core chunked streaming + exact 0..100 score-histogram ROC-AUC so even
650,000+ URLs run in minutes with bounded memory.
"""
import argparse
import csv
import heapq
import json
import math
import os
import random
import re
import sys
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, as_completed, wait
from datetime import datetime, timezone
from typing import Optional

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from dataset_loader import (
    BASE_DIR,
    DATASET_REGISTRY,
    download_dataset,
    iter_dataset_records,
    resolve_dataset_path,
)
from heuristics import _is_ip_address, _is_obfuscated_ip
from pipeline import run_offline_pipeline, run_pipeline

REPORTS_DIR = os.path.join(BASE_DIR, "benchmark_reports")

# Regexes to collapse high-cardinality URL/domain literals in flag aggregation
_QUOTED_STR_RE = re.compile(r"'[^']{2,60}'")
_PAREN_COUNT_RE = re.compile(r"\(\d+\)")


def _normalize_flag_template(flag: str) -> str:
    """Normalizes dynamic domain/count values inside red-flag strings for aggregation."""
    if flag.startswith("Redirects to a different domain"):
        return "Redirects to a different domain"
    if flag.startswith("Typosquatting detected:"):
        # Preserve brand + technique summary up to em-dash
        prefix = flag.split(" — ")[0]
        return prefix
    if flag.startswith("Contains phishing-style keywords:"):
        return "Contains phishing-style keywords"
    if flag.startswith("Excessive subdomains"):
        return "Excessive subdomains (>= 3)"
    if flag.startswith("Hosted on a free anonymous tunnel service"):
        return _QUOTED_STR_RE.sub("<domain>", flag.split(":")[0])
    if flag.startswith("Hosted on a free/shared hosting platform"):
        return "Hosted on a free/shared hosting platform"
    if flag.startswith("Contains ") and "confusable Unicode" in flag:
        return "Contains confusable Unicode character(s)"
    if flag.startswith("Contains ") and "invisible/zero-width" in flag:
        return "Contains invisible/zero-width character(s)"
    if flag.startswith("Domain '") and "looks like a typo/lookalike" in flag:
        # Keep targeted brand
        parts = flag.split(" of ")
        return f"Domain lookalike of {parts[-1]}" if len(parts) > 1 else "Domain lookalike"
    if flag.startswith("Hostname contains the brand name"):
        return flag
    return _PAREN_COUNT_RE.sub("(N)", flag)


def _evaluate_chunk(chunk_items: list[tuple]) -> list[tuple]:
    """
    Multiprocessing worker evaluating a chunk of records via HawkEyes' real
    offline pipeline. Returns compact tuples to keep IPC and RAM tiny.

    Input item:
      (idx, url, label, category, target, html, feat_dict)
    """
    results = []
    for idx, url, label, category, target, html, pre_feats in chunk_items:
        try:
            res = run_offline_pipeline(url, html_body=html or "", include_graph=False)
            parsed = res.get("parsed", {})
            risk = res.get("risk", {})
            heur = res.get("heuristics", {})
            typo = res.get("typosquatting", {})
            homo = res.get("homoglyph", {})
            phish = res.get("phishing", {})
            content = res.get("content", {})

            score = int(risk.get("score", 0))
            verdict = risk.get("verdict", "Unknown")
            reasons = risk.get("reasons", [])

            detected_brand = (
                typo.get("matched_brand")
                or phish.get("targeted_brand")
                or homo.get("target_impersonated")
                or ""
            )
            typo_tech = typo.get("technique") or ""

            engine_bits = (
                1 if (heur.get("score", 0) > 0 or heur.get("direct_score", 0) > 0) else 0,
                1 if typo.get("is_typosquat") else 0,
                1 if homo.get("has_homoglyphs") else 0,
                1 if (phish.get("is_phishing") or phish.get("phishing_score", 0) > 0) else 0,
                1 if (isinstance(content, dict) and content.get("score", 0) > 0) else 0,
            )

            # Lightweight feature audit extraction (used when PhiUSIIL columns exist)
            audit = None
            if pre_feats:
                hostname = parsed.get("hostname") or ""
                subdomain = parsed.get("subdomain") or ""
                hk_sub_count = len([s for s in subdomain.split(".") if s])
                hk_is_ip = 1 if _is_ip_address(hostname) else 0
                hk_is_https = 1 if parsed.get("scheme") == "https" else 0
                hk_obf = 1 if (
                    "%" in url
                    or "@" in url
                    or _is_obfuscated_ip(hostname)
                    or homo.get("has_homoglyphs")
                ) else 0
                audit = (
                    (pre_feats.get("is_domain_ip"), hk_is_ip),
                    (pre_feats.get("is_https"), hk_is_https),
                    (pre_feats.get("num_subdomains"), hk_sub_count),
                    (pre_feats.get("has_obfuscation"), hk_obf),
                )

            results.append((
                idx,
                url[:300],
                label,
                category,
                target,
                score,
                verdict,
                detected_brand,
                typo_tech,
                engine_bits,
                [_normalize_flag_template(r) for r in reasons[:12]],
                audit,
                None,
            ))
        except Exception as e:
            results.append((
                idx,
                url[:300],
                label,
                category,
                target,
                0,
                "Error",
                "",
                "",
                (0, 0, 0, 0, 0),
                [],
                None,
                str(e),
            ))
    return results


def metrics_from_histograms(pos_hist: list[int], neg_hist: list[int], threshold: int) -> dict:
    """Computes exact classification metrics from 0..100 score histograms at score >= threshold."""
    tp = sum(pos_hist[threshold:])
    fn = sum(pos_hist[:threshold])
    fp = sum(neg_hist[threshold:])
    tn = sum(neg_hist[:threshold])

    total = tp + fn + fp + tn
    has_pos = (tp + fn) > 0
    has_neg = (tn + fp) > 0
    both_classes = has_pos and has_neg

    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 and both_classes else None
    recall = tp / (tp + fn) if has_pos else None
    specificity = tn / (tn + fp) if has_neg else None
    fpr = fp / (tn + fp) if has_neg else None
    fnr = fn / (tp + fn) if has_pos else None

    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = (2 * precision * recall) / (precision + recall)

    balanced_acc = None
    if recall is not None and specificity is not None:
        balanced_acc = 0.5 * (recall + specificity)

    mcc = None
    if both_classes:
        denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        if denom > 0:
            mcc = ((tp * tn) - (fp * fn)) / denom

    return {
        "threshold": threshold,
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "specificity": round(specificity, 4) if specificity is not None else None,
        "fpr": round(fpr, 4) if fpr is not None else None,
        "fnr": round(fnr, 4) if fnr is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "balanced_accuracy": round(balanced_acc, 4) if balanced_acc is not None else None,
        "mcc": round(mcc, 4) if mcc is not None else None,
    }


def compute_roc_auc_from_histograms(pos_hist: list[int], neg_hist: list[int]) -> Optional[float]:
    """
    Computes exact Mann-Whitney U / ROC-AUC from discrete 0..100 score histograms,
    counting ties as 0.5 weight. Returns None if either class has 0 samples.
    """
    total_pos = sum(pos_hist)
    total_neg = sum(neg_hist)
    if total_pos == 0 or total_neg == 0:
        return None

    cum_neg_below = 0
    concordant_sum = 0.0
    for score in range(101):
        p = pos_hist[score]
        n = neg_hist[score]
        if p > 0:
            concordant_sum += p * (cum_neg_below + 0.5 * n)
        cum_neg_below += n

    return round(concordant_sum / (total_pos * total_neg), 4)


def compute_histogram_stats(hist: list[int]) -> dict:
    """Computes mean, min, median, P25, P75, P95, max directly from a 0..100 score histogram."""
    total = sum(hist)
    if total == 0:
        return {"count": 0}

    weighted_sum = sum(s * c for s, c in enumerate(hist))
    mean = weighted_sum / total

    def _percentile(q: float) -> int:
        rank = max(1, math.ceil(q * total))
        acc = 0
        for s, c in enumerate(hist):
            acc += c
            if acc >= rank:
                return s
        return 100

    min_s = next(s for s, c in enumerate(hist) if c > 0)
    max_s = next(s for s in range(100, -1, -1) if hist[s] > 0)

    return {
        "count": total,
        "mean": round(mean, 2),
        "min": min_s,
        "p25": _percentile(0.25),
        "median": _percentile(0.50),
        "p75": _percentile(0.75),
        "p95": _percentile(0.95),
        "max": max_s,
    }


def _brand_matches(detected: str, truth: str) -> bool:
    """Checks fuzzy/substring match between HawkEyes detected brand and dataset target."""
    if not detected or not truth:
        return False
    d = re.sub(r"[^a-z0-9]", "", detected.lower())
    t = re.sub(r"[^a-z0-9]", "", truth.lower())
    if not d or not t:
        return False
    return d == t or d in t or t in d


def _run_live_spot_check(sample_items: list[dict], max_workers: int = 4) -> dict:
    """
    Executes the full online run_pipeline() on a small stratified sample of URLs
    to compare full live signals (DNS, TLS, Redirects, WHOIS, URLhaus, Safe Browsing)
    against offline scoring, and measure live URL survival/reachability.
    """
    if not sample_items:
        return {}

    def _scan_one(item):
        t0 = time.perf_counter()
        res = run_pipeline(
            item["url"],
            use_urlscan=False,
            follow_redirects=True,
            vt_max_wait=0.0,
        )
        dt = time.perf_counter() - t0
        dns_res = res.get("dns", {})
        resolved = bool(dns_res.get("A") or dns_res.get("AAAA"))
        tls_valid = bool(res.get("tls", {}).get("valid"))
        urlhaus_listed = bool(res.get("urlhaus", {}).get("listed") or res.get("urlhaus", {}).get("host_listed"))
        sb_matched = bool(res.get("safe_browsing", {}).get("matched"))
        live_score = int(res.get("risk", {}).get("score", 0))
        live_verdict = res.get("risk", {}).get("verdict", "Unknown")
        return {
            "url": item["url"][:120],
            "label": item["label"],
            "category": item["category"],
            "offline_score": item["offline_score"],
            "live_score": live_score,
            "live_verdict": live_verdict,
            "score_delta": live_score - item["offline_score"],
            "dns_resolved": resolved,
            "tls_valid": tls_valid,
            "urlhaus_hit": urlhaus_listed,
            "safe_browsing_hit": sb_matched,
            "redirect_count": res.get("redirect", {}).get("redirect_count", 0),
            "elapsed_sec": round(dt, 2),
            "top_reasons": res.get("risk", {}).get("reasons", [])[:5],
        }

    records = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(_scan_one, it) for it in sample_items]
        for fut in as_completed(futs):
            try:
                records.append(fut.result())
            except Exception:
                pass

    total = len(records)
    if total == 0:
        return {"sample_size": 0, "records": []}

    live_resolved = sum(1 for r in records if r["dns_resolved"])
    threats = [r for r in records if r["label"] == 1]
    benigns = [r for r in records if r["label"] == 0]

    summary = {
        "sample_size": total,
        "dns_resolved_count": live_resolved,
        "dns_resolved_pct": round(100 * live_resolved / total, 1),
        "threat_count": len(threats),
        "benign_count": len(benigns),
        "threat_avg_offline_score": round(sum(r["offline_score"] for r in threats) / len(threats), 2) if threats else None,
        "threat_avg_live_score": round(sum(r["live_score"] for r in threats) / len(threats), 2) if threats else None,
        "threat_live_recall_40": round(sum(1 for r in threats if r["live_score"] >= 40) / len(threats), 4) if threats else None,
        "benign_avg_offline_score": round(sum(r["offline_score"] for r in benigns) / len(benigns), 2) if benigns else None,
        "benign_avg_live_score": round(sum(r["live_score"] for r in benigns) / len(benigns), 2) if benigns else None,
        "benign_live_fpr_40": round(sum(1 for r in benigns if r["live_score"] >= 40) / len(benigns), 4) if benigns else None,
        "urlhaus_hits": sum(1 for r in records if r["urlhaus_hit"]),
        "safe_browsing_hits": sum(1 for r in records if r["safe_browsing_hit"]),
        "records": records,
    }
    return summary


def run_benchmark(
    dataset_key: str,
    file_path: Optional[str] = None,
    limit: Optional[int] = None,
    workers: int = 0,
    include_html: bool = False,
    threshold: int = 40,
    online_sample: int = 0,
    assume_label: Optional[int] = None,
    hf_split: str = "test",
    save_report: bool = True,
    seed: int = 42,
    quiet: bool = False,
) -> dict:
    """
    Runs HawkEyes internal evaluation over a dataset (single or multi-core).
    Returns a structured accuracy, score distribution, engine telemetry, and
    error-analysis summary dictionary.
    """
    t_start = time.perf_counter()

    # Auto-select sensible worker count unless specified
    if workers <= 0:
        if limit is not None and limit <= 400:
            workers = 1
        else:
            workers = min(os.cpu_count() or 4, 8)

    pos_hist = [0] * 101
    neg_hist = [0] * 101
    verdict_counts = {"threat": Counter(), "benign": Counter()}
    cat_hists = {}  # category -> [0]*101

    engine_tp = Counter()
    engine_fp = Counter()
    engine_tn = Counter()
    engine_fn = Counter()
    typo_techniques = Counter()

    tp_flags = Counter()
    fp_flags = Counter()

    # Brand target attribution counters (for PhreshPhish / PhishTank)
    brand_truth_total = 0
    brand_detected_any = 0
    brand_exact_match = 0

    # PhiUSIIL structural feature parity counters
    feat_total = Counter()
    feat_match = Counter()
    feat_names = ("is_domain_ip", "is_https", "num_subdomains", "has_obfuscation")

    # Bounded min/max heaps for worst error inspection (keep max 50 each)
    worst_fn_heap = []  # min-neg-score -> max-heap by -score, i.e., lowest score threats kept as (-score, idx, url, ...)
    worst_fp_heap = []  # min-heap by +score, keeping highest score benign URLs

    # Reservoir sample for optional online spot-check
    rng = random.Random(seed)
    spot_reservoir = []

    processed = 0
    errors = 0
    last_progress_t = time.perf_counter()

    def _consume_batch(batch_results):
        nonlocal processed, errors, brand_truth_total, brand_detected_any, brand_exact_match, last_progress_t
        for (
            idx,
            url,
            label,
            category,
            target,
            score,
            verdict,
            detected_brand,
            typo_tech,
            engine_bits,
            flags,
            audit,
            err,
        ) in batch_results:
            processed += 1
            if err:
                errors += 1

            clamped = max(0, min(100, int(score)))
            if label == 1:
                pos_hist[clamped] += 1
                verdict_counts["threat"][verdict] += 1
            else:
                neg_hist[clamped] += 1
                verdict_counts["benign"][verdict] += 1

            if category not in cat_hists:
                cat_hists[category] = [0] * 101
            cat_hists[category][clamped] += 1

            pred = 1 if clamped >= threshold else 0
            heur_h, typo_h, homo_h, phish_h, html_h = engine_bits

            if label == 1 and pred == 1:
                c = engine_tp
                for f in flags:
                    tp_flags[f] += 1
            elif label == 0 and pred == 1:
                c = engine_fp
                for f in flags:
                    fp_flags[f] += 1
            elif label == 1 and pred == 0:
                c = engine_fn
            else:
                c = engine_tn

            if heur_h:
                c["heuristics"] += 1
            if typo_h:
                c["typosquatting"] += 1
                if label == 1 and typo_tech:
                    typo_techniques[typo_tech] += 1
            if homo_h:
                c["homoglyph"] += 1
            if phish_h:
                c["phishing"] += 1
            if html_h:
                c["html_content"] += 1

            # Brand attribution comparison
            if label == 1 and target:
                brand_truth_total += 1
                if detected_brand:
                    brand_detected_any += 1
                    if _brand_matches(detected_brand, target):
                        brand_exact_match += 1

            # PhiUSIIL pre-computed feature parity audit
            if audit:
                for name, (expected_v, actual_v) in zip(feat_names, audit):
                    if expected_v is not None and actual_v is not None:
                        feat_total[name] += 1
                        if int(expected_v) == int(actual_v):
                            feat_match[name] += 1

            # Track worst false negatives (lowest scores among label==1)
            if label == 1 and clamped < threshold:
                item = (-clamped, idx, url, category, target, verdict, flags[:5])
                if len(worst_fn_heap) < 50:
                    heapq.heappush(worst_fn_heap, item)
                elif item > worst_fn_heap[0]:
                    heapq.heapreplace(worst_fn_heap, item)

            # Track worst false positives (highest scores among label==0)
            if label == 0 and clamped >= threshold:
                item = (clamped, idx, url, category, detected_brand, verdict, flags[:5])
                if len(worst_fp_heap) < 50:
                    heapq.heappush(worst_fp_heap, item)
                elif item > worst_fp_heap[0]:
                    heapq.heapreplace(worst_fp_heap, item)

            # Reservoir sampling for optional online spot check
            if online_sample > 0:
                rec_spot = {
                    "url": url,
                    "label": label,
                    "category": category,
                    "offline_score": clamped,
                }
                if len(spot_reservoir) < online_sample:
                    spot_reservoir.append(rec_spot)
                else:
                    j = rng.randint(0, processed - 1)
                    if j < online_sample:
                        spot_reservoir[j] = rec_spot

        now_t = time.perf_counter()
        if not quiet and (now_t - last_progress_t >= 2.0):
            rate = processed / max(now_t - t_start, 0.001)
            tp_now = sum(pos_hist[threshold:])
            fn_now = sum(pos_hist[:threshold])
            fp_now = sum(neg_hist[threshold:])
            rec_str = f"{(100*tp_now/(tp_now+fn_now)):.1f}%" if (tp_now + fn_now) else "n/a"
            tn_now = sum(neg_hist[:threshold])
            fpr_str = f"{(100*fp_now/(tn_now+fp_now)):.2f}%" if (tn_now + fp_now) else "n/a"
            print(
                f"  [Benchmark] {processed:,} URLs | {rate:,.0f} URLs/s | "
                f"Recall@{threshold}={rec_str} | FPR@{threshold}={fpr_str}"
            )
            last_progress_t = now_t

    batch_size = 500 if include_html else 2000
    rec_iter = iter_dataset_records(
        dataset_key=dataset_key,
        file_path=file_path,
        limit=limit,
        include_html=include_html,
        assume_label=assume_label,
        hf_split=hf_split,
    )

    if workers == 1:
        chunk = []
        for idx, rec in enumerate(rec_iter):
            chunk.append((idx, rec.url, rec.label, rec.category, rec.target, rec.html, rec.features))
            if len(chunk) >= batch_size:
                _consume_batch(_evaluate_chunk(chunk))
                chunk.clear()
        if chunk:
            _consume_batch(_evaluate_chunk(chunk))
    else:
        max_in_flight = workers * 2
        with ProcessPoolExecutor(max_workers=workers) as pool:
            pending = set()
            chunk = []
            for idx, rec in enumerate(rec_iter):
                chunk.append((idx, rec.url, rec.label, rec.category, rec.target, rec.html, rec.features))
                if len(chunk) >= batch_size:
                    pending.add(pool.submit(_evaluate_chunk, chunk))
                    chunk = []
                    if len(pending) >= max_in_flight:
                        done_futs, pending = wait(pending, return_when=FIRST_COMPLETED)
                        for fut in done_futs:
                            _consume_batch(fut.result())
            if chunk:
                pending.add(pool.submit(_evaluate_chunk, chunk))
            for fut in as_completed(pending):
                _consume_batch(fut.result())

    elapsed = time.perf_counter() - t_start

    # Compute metrics at key HawkEyes thresholds
    metrics_at_15 = metrics_from_histograms(pos_hist, neg_hist, 15)
    metrics_at_40 = metrics_from_histograms(pos_hist, neg_hist, 40)
    metrics_at_70 = metrics_from_histograms(pos_hist, neg_hist, 70)
    primary_metrics = metrics_from_histograms(pos_hist, neg_hist, threshold)

    # Optimal F1 threshold sweep (5..95 step 5)
    sweep = [metrics_from_histograms(pos_hist, neg_hist, t) for t in range(5, 100, 5)]
    best_f1_point = max(
        (m for m in sweep if m["f1"] is not None),
        key=lambda m: (m["f1"], -(m["fpr"] or 0)),
        default=None,
    )

    roc_auc = compute_roc_auc_from_histograms(pos_hist, neg_hist)
    threat_stats = compute_histogram_stats(pos_hist)
    benign_stats = compute_histogram_stats(neg_hist)

    # Category breakdown
    category_breakdown = {}
    for cat, hist in sorted(cat_hists.items()):
        total_cat = sum(hist)
        is_benign_cat = cat == "benign"
        flagged_15 = sum(hist[15:])
        flagged_40 = sum(hist[40:])
        flagged_70 = sum(hist[70:])
        cstats = compute_histogram_stats(hist)
        category_breakdown[cat] = {
            "count": total_cat,
            "is_threat": not is_benign_cat,
            "mean_score": cstats.get("mean"),
            "median_score": cstats.get("median"),
            "rate_ge_15": round(flagged_15 / total_cat, 4) if total_cat else 0.0,
            "rate_ge_40": round(flagged_40 / total_cat, 4) if total_cat else 0.0,
            "rate_ge_70": round(flagged_70 / total_cat, 4) if total_cat else 0.0,
        }

    # Feature parity summary (for PhiUSIIL)
    feature_parity = {}
    for name in feat_names:
        if feat_total[name] > 0:
            feature_parity[name] = {
                "compared": feat_total[name],
                "exact_matches": feat_match[name],
                "agreement_pct": round(100.0 * feat_match[name] / feat_total[name], 2),
            }

    # Format worst error lists cleanly
    worst_fn = [
        {
            "score": -neg_s,
            "url": u,
            "category": cat,
            "target": tgt,
            "verdict": v,
            "reasons": rs,
        }
        for (neg_s, _idx, u, cat, tgt, v, rs) in sorted(worst_fn_heap, key=lambda x: -x[0])
    ]
    worst_fp = [
        {
            "score": s,
            "url": u,
            "category": cat,
            "detected_brand": br,
            "verdict": v,
            "reasons": rs,
        }
        for (s, _idx, u, cat, br, v, rs) in sorted(worst_fp_heap, key=lambda x: -x[0])
    ]

    online_report = None
    if online_sample > 0 and spot_reservoir:
        if not quiet:
            print(f"\n  [Live Spot-Check] Running full online pipeline on {len(spot_reservoir)} sampled URLs...")
        online_report = _run_live_spot_check(spot_reservoir)

    resolved_src = resolve_dataset_path(dataset_key, custom_path=file_path) or file_path or "hf_streaming"
    report = {
        "hawkeyes_benchmark_version": "1.0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "key": dataset_key,
            "title": DATASET_REGISTRY.get(dataset_key, {}).get("title", dataset_key),
            "source_file": resolved_src,
            "with_html": include_html,
            "total_evaluated": processed,
            "threat_samples": threat_stats.get("count", 0),
            "benign_samples": benign_stats.get("count", 0),
            "worker_errors": errors,
        },
        "performance": {
            "elapsed_seconds": round(elapsed, 3),
            "urls_per_second": round(processed / max(elapsed, 0.001), 1),
            "workers": workers,
        },
        "classification": {
            "active_threshold": threshold,
            "roc_auc": roc_auc,
            "at_active_threshold": primary_metrics,
            "at_low_risk_15": metrics_at_15,
            "at_medium_risk_40": metrics_at_40,
            "at_high_risk_70": metrics_at_70,
            "optimal_f1_point": best_f1_point,
            "threshold_sweep": sweep,
        },
        "score_distributions": {
            "threat": threat_stats,
            "benign": benign_stats,
            "verdict_counts": {
                "threat": dict(verdict_counts["threat"]),
                "benign": dict(verdict_counts["benign"]),
            },
        },
        "category_breakdown": category_breakdown,
        "detailing": {
            "brand_attribution": {
                "ground_truth_labeled": brand_truth_total,
                "brand_detected_any": brand_detected_any,
                "exact_or_partial_brand_match": brand_exact_match,
                "brand_accuracy_pct": round(100.0 * brand_exact_match / brand_truth_total, 2)
                if brand_truth_total
                else None,
            },
            "engine_activations": {
                "true_positives": dict(engine_tp),
                "false_positives": dict(engine_fp),
                "true_negatives": dict(engine_tn),
                "false_negatives": dict(engine_fn),
            },
            "typosquatting_techniques": dict(typo_techniques.most_common(15)),
            "top_tp_flags": tp_flags.most_common(15),
            "top_fp_flags": fp_flags.most_common(15),
            "phiusiil_feature_parity": feature_parity,
        },
        "error_analysis": {
            "worst_false_negatives": worst_fn,
            "worst_false_positives": worst_fp,
        },
        "live_spot_check": online_report,
    }

    if save_report:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        json_path = os.path.join(REPORTS_DIR, f"benchmark_{dataset_key}_{stamp}.json")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        report["saved_report_path"] = json_path

        if worst_fn or worst_fp:
            err_csv = os.path.join(REPORTS_DIR, f"errors_{dataset_key}_{stamp}.csv")
            with open(err_csv, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["error_type", "score", "verdict", "category", "target_or_brand", "url", "reasons"])
                for r in worst_fn:
                    writer.writerow(["FalseNegative", r["score"], r["verdict"], r["category"], r["target"], r["url"], " | ".join(r["reasons"])])
                for r in worst_fp:
                    writer.writerow(["FalsePositive", r["score"], r["verdict"], r["category"], r["detected_brand"], r["url"], " | ".join(r["reasons"])])
            report["saved_errors_csv"] = err_csv

    return report


def _fmt_pct(val: Optional[float]) -> str:
    return f"{val * 100:6.2f}%" if val is not None else "    N/A"


def _fmt_num(val: Optional[float]) -> str:
    return f"{val:7.4f}" if val is not None else "    N/A"


def format_benchmark_report(report: dict) -> str:
    ds = report["dataset"]
    perf = report["performance"]
    cls = report["classification"]
    dists = report["score_distributions"]
    det = report["detailing"]

    lines = []
    sep = "=" * 76
    thin = "-" * 76
    lines.append(sep)
    lines.append("  HAWKEYES INTERNAL BENCHMARK REPORT (ACCURACY & DETAILING)")
    lines.append(sep)
    lines.append(f"  Dataset      : {ds['title']} [{ds['key']}]")
    lines.append(f"  Source File  : {ds['source_file']}")
    lines.append(f"  Mode         : {'URL + HTML Payload' if ds['with_html'] else 'Offline URL Engine'}")
    lines.append(
        f"  Evaluated    : {ds['total_evaluated']:,} URLs "
        f"(Threats: {ds['threat_samples']:,} | Benign: {ds['benign_samples']:,})"
    )
    lines.append(
        f"  Throughput   : {perf['urls_per_second']:,.1f} URLs/sec "
        f"({perf['elapsed_seconds']:.2f}s across {perf['workers']} worker(s))"
    )

    lines.append("")
    lines.append("1. CLASSIFICATION ACCURACY ACROSS HAWKEYES THRESHOLDS")
    lines.append(thin)
    roc_str = f"{cls['roc_auc']:.4f}" if cls["roc_auc"] is not None else "N/A (single-class dataset)"
    lines.append(f"  ROC-AUC (0..100 Score Ranking): {roc_str}")
    lines.append("")
    lines.append(f"  {'Threshold':<22} {'Accuracy':>9} {'Precision':>10} {'Recall/TPR':>11} {'FPR':>9} {'F1':>9} {'MCC':>9}")
    lines.append("  " + "-" * 74)
    for label_name, key in (
        ("Low Risk    (>= 15)", "at_low_risk_15"),
        ("Medium Risk (>= 40)*", "at_medium_risk_40"),
        ("High Risk   (>= 70)", "at_high_risk_70"),
    ):
        m = cls[key]
        lines.append(
            f"  {label_name:<22} {_fmt_pct(m['accuracy']):>9} {_fmt_pct(m['precision']):>10} "
            f"{_fmt_pct(m['recall']):>11} {_fmt_pct(m['fpr']):>9} {_fmt_num(m['f1']):>9} {_fmt_num(m['mcc']):>9}"
        )

    best = cls.get("optimal_f1_point")
    if best:
        lines.append(
            f"  {'Optimal F1  (>= ' + str(best['threshold']) + ')':<22} "
            f"{_fmt_pct(best['accuracy']):>9} {_fmt_pct(best['precision']):>10} "
            f"{_fmt_pct(best['recall']):>11} {_fmt_pct(best['fpr']):>9} "
            f"{_fmt_num(best['f1']):>9} {_fmt_num(best['mcc']):>9}"
        )

    pm = cls["at_active_threshold"]
    lines.append("")
    lines.append(f"  Confusion Matrix @ Score >= {pm['threshold']}:")
    lines.append(f"    TP (Threat Caught)   : {pm['tp']:,}")
    lines.append(f"    FN (Threat Missed)   : {pm['fn']:,}")
    lines.append(f"    TN (Benign Cleared)  : {pm['tn']:,}")
    lines.append(f"    FP (False Alarm)     : {pm['fp']:,}")

    lines.append("")
    lines.append("2. SCORE DISTRIBUTIONS & VERDICT TIERS")
    lines.append(thin)
    for group_name, st in (("Threats", dists["threat"]), ("Benign ", dists["benign"])):
        if st.get("count", 0) == 0:
            lines.append(f"  {group_name}: 0 samples")
        else:
            lines.append(
                f"  {group_name} (n={st['count']:,}): mean={st['mean']} | "
                f"p25={st['p25']} | median={st['median']} | p75={st['p75']} | p95={st['p95']} | max={st['max']}"
            )
    lines.append("  Verdict Counts:")
    for group_key in ("threat", "benign"):
        vc = dists["verdict_counts"].get(group_key, {})
        if vc:
            summary = ", ".join(f"{k}: {v:,}" for k, v in sorted(vc.items()))
            lines.append(f"    {group_key.capitalize():<7} -> {summary}")

    lines.append("")
    lines.append("3. PER-CATEGORY BREAKDOWN")
    lines.append(thin)
    lines.append(f"  {'Category':<16} {'Samples':>10} {'Mean':>7} {'Median':>7} {'>=15':>9} {'>=40':>9} {'>=70':>9}")
    lines.append("  " + "-" * 72)
    for cat, info in report["category_breakdown"].items():
        lines.append(
            f"  {cat:<16} {info['count']:>10,} {str(info['mean_score']):>7} {str(info['median_score']):>7} "
            f"{_fmt_pct(info['rate_ge_15']):>9} {_fmt_pct(info['rate_ge_40']):>9} {_fmt_pct(info['rate_ge_70']):>9}"
        )

    lines.append("")
    lines.append("4. DETAILING & ENGINE DIAGNOSTICS")
    lines.append(thin)
    ba = det["brand_attribution"]
    if ba["ground_truth_labeled"] > 0:
        lines.append(
            f"  Brand Impersonation Attribution: {ba['exact_or_partial_brand_match']:,}/"
            f"{ba['ground_truth_labeled']:,} ({ba['brand_accuracy_pct']}%) matched target brand"
        )

    fp_audit = det.get("phiusiil_feature_parity", {})
    if fp_audit:
        lines.append("  PhiUSIIL Structural Feature Parity Audit:")
        for fname, info in fp_audit.items():
            lines.append(f"    {fname:<20}: {info['agreement_pct']:6.2f}% agreement ({info['exact_matches']:,}/{info['compared']:,})")

    eng = det["engine_activations"]
    tp_total = pm["tp"] or 0
    fp_total = pm["fp"] or 0
    lines.append(f"  Engine Signal Hit Rates (TP={tp_total:,}, FP={fp_total:,}):")
    for eng_name in ("heuristics", "typosquatting", "homoglyph", "phishing", "html_content"):
        tp_c = eng["true_positives"].get(eng_name, 0)
        fp_c = eng["false_positives"].get(eng_name, 0)
        if tp_c or fp_c:
            lines.append(f"    {eng_name:<16}: TP hits={tp_c:,} | FP hits={fp_c:,}")

    if det["typosquatting_techniques"]:
        lines.append("  Typosquatting Techniques Triggered on Threats:")
        for tech, cnt in det["typosquatting_techniques"].items():
            lines.append(f"    {tech:<24}: {cnt:,}")

    if det["top_tp_flags"]:
        lines.append("  Top Red Flags Fired on True Threats:")
        for flg, cnt in det["top_tp_flags"][:8]:
            lines.append(f"    [{cnt:>6,}] {flg}")

    if det["top_fp_flags"]:
        lines.append("  Top Noisy Flags Causing False Positives:")
        for flg, cnt in det["top_fp_flags"][:8]:
            lines.append(f"    [{cnt:>6,}] {flg}")

    lsc = report.get("live_spot_check")
    if lsc:
        lines.append("")
        lines.append("5. LIVE ONLINE PIPELINE SPOT-CHECK")
        lines.append(thin)
        lines.append(
            f"  Sample Size: {lsc['sample_size']} | DNS Resolvable: "
            f"{lsc['dns_resolved_count']} ({lsc['dns_resolved_pct']}%)"
        )
        if lsc["threat_count"]:
            lines.append(
                f"  Threats (n={lsc['threat_count']}): Offline Avg={lsc['threat_avg_offline_score']} "
                f"-> Live Avg={lsc['threat_avg_live_score']} | Live Recall@40={_fmt_pct(lsc['threat_live_recall_40'])}"
            )
        if lsc["benign_count"]:
            lines.append(
                f"  Benign  (n={lsc['benign_count']}): Offline Avg={lsc['benign_avg_offline_score']} "
                f"-> Live Avg={lsc['benign_avg_live_score']} | Live FPR@40={_fmt_pct(lsc['benign_live_fpr_40'])}"
            )
        lines.append(f"  Threat Feed Hits -> URLhaus: {lsc['urlhaus_hits']} | Safe Browsing: {lsc['safe_browsing_hits']}")

    if report.get("saved_report_path"):
        lines.append("")
        lines.append(f"  Saved JSON Report  : {report['saved_report_path']}")
    if report.get("saved_errors_csv"):
        lines.append(f"  Saved Misclassified: {report['saved_errors_csv']}")
    lines.append(sep)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="HawkEyes Internal Benchmark Suite — Test Accuracy & Detailing Over Large Phishing Datasets"
    )
    parser.add_argument(
        "--dataset",
        type=str,
        choices=["phreshphish", "kaggle_malicious", "phiusiil", "phishtank", "custom"],
        help="Dataset preset to evaluate",
    )
    parser.add_argument("--all-available", action="store_true", help="Benchmark all locally present datasets")
    parser.add_argument("--file", type=str, help="Explicit path to CSV/TSV/JSONL/ZIP/Parquet dataset file")
    parser.add_argument("--download", action="store_true", help="Download dataset automatically if missing")
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of rows to evaluate (default: all)")
    parser.add_argument("--workers", type=int, default=0, help="Worker processes (0 = auto CPU scaling)")
    parser.add_argument("--threshold", type=int, default=40, help="Risk score threshold for confusion matrix (default: 40)")
    parser.add_argument("--with-html", action="store_true", help="Include raw HTML analysis when present (PhreshPhish)")
    parser.add_argument("--online-sample", type=int, default=0, help="Also run full live network pipeline on K random URLs")
    parser.add_argument("--assume-label", type=int, choices=[0, 1], default=None, help="Fallback label for unlabeled TXT/CSV")
    parser.add_argument("--no-save", action="store_true", help="Do not write JSON/CSV outputs into benchmark_reports/")
    parser.add_argument("--json", action="store_true", help="Print full JSON summary to stdout")
    args = parser.parse_args()

    if not args.dataset and not args.all_available and not args.file:
        parser.print_help()
        print("\nTip: Run 'python dataset_loader.py --list' to inspect dataset status.")
        sys.exit(1)

    if args.file and not args.dataset:
        args.dataset = "custom"

    targets = []
    if args.all_available:
        for key in ("phiusiil", "phreshphish", "kaggle_malicious", "phishtank"):
            if resolve_dataset_path(key) is not None:
                targets.append(key)
        if not targets:
            print("No local datasets found in datasets/. Run 'python dataset_loader.py --download phiusiil' first.")
            sys.exit(1)
    else:
        targets = [args.dataset]

    all_reports = []
    for ds_key in targets:
        if args.download and not resolve_dataset_path(ds_key, custom_path=args.file):
            try:
                dl_target = "phreshphish-sample" if ds_key == "phreshphish" and not _has_parquet_reader() else ds_key
                download_dataset(dl_target)
            except Exception as e:
                print(f"[{ds_key}] Auto-download failed: {e}", file=sys.stderr)
                sys.exit(1)

        try:
            rep = run_benchmark(
                dataset_key=ds_key,
                file_path=args.file,
                limit=args.limit,
                workers=args.workers,
                include_html=args.with_html,
                threshold=args.threshold,
                online_sample=args.online_sample,
                assume_label=args.assume_label,
                save_report=not args.no_save,
                quiet=args.json,
            )
            all_reports.append(rep)
            if not args.json:
                print(format_benchmark_report(rep))
        except Exception as e:
            print(f"[{ds_key}] Benchmark error: {e}", file=sys.stderr)
            sys.exit(1)

    if args.json:
        print(json.dumps(all_reports[0] if len(all_reports) == 1 else all_reports, indent=2))


def _has_parquet_reader() -> bool:
    for mod in ("pyarrow", "duckdb", "pandas", "datasets"):
        try:
            __import__(mod)
            return True
        except ImportError:
            continue
    return False


if __name__ == "__main__":
    main()
