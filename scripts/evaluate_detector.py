"""Evaluate CyberShield's heuristic detector on the labelled test split.

Reports Precision / Recall / F1 / Accuracy / FPR for the combined pipeline
and for ablations (categories-only, patterns-only, URL-only). The dataset
in data/evaluation_dataset.jsonl is a small SYNTHETIC smoke set authored
for this project — indicative only, NOT a real-world benchmark.
Writes docs/EVALUATION_RESULTS.md.
"""
import json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from scoring import (  # noqa: E402
    compute_risk_score, effective_risk_level, extract_urls, inspect_domain,
    match_patterns, normalize_text, score_text_ai, score_urls,
)

def predict(text: str, mode: str) -> bool:
    normalized = normalize_text(text)
    _patterns, pattern_score = match_patterns(normalized)
    findings = [inspect_domain(u) for u in extract_urls(text)]
    url_score, _reasons = score_urls(findings)
    categories = score_text_ai(normalized)
    ai_primary = 1 - categories["safe"]
    if mode == "categories-only":
        return ai_primary * 100 >= 45
    if mode == "patterns-only":
        return pattern_score >= 30
    if mode == "url-only":
        return url_score >= 20
    risk = compute_risk_score(ai_primary, pattern_score, url_score)
    level = effective_risk_level(risk, round(max(ai_primary * 100, risk * 0.9)))
    return level in ("Medium", "High")

def metrics(rows, mode):
    tp = fp = tn = fn = 0
    for r in rows:
        pred = predict(r["text"], mode); actual = r["label"] == "scam"
        if pred and actual: tp += 1
        elif pred and not actual: fp += 1
        elif not pred and not actual: tn += 1
        else: fn += 1
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    acc = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec,
            "recall": rec, "f1": f1, "accuracy": acc, "fpr": fpr}

def main() -> None:
    test = json.loads((ROOT / "data" / "evaluation" / "test.json").read_text())
    all_rows = [json.loads(line) for line in
                (ROOT / "data" / "evaluation_dataset.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    n_scam = sum(r["label"] == "scam" for r in all_rows)
    n_benign = sum(r["label"] == "benign" for r in all_rows)
    modes = ["combined", "categories-only", "patterns-only", "url-only"]
    results = {m: metrics(test, m) for m in modes}
    lines = [
        "# CyberShield Evaluation Results (synthetic smoke dataset)",
        "",
        "> Dataset: `data/evaluation_dataset.jsonl` — small synthetic labelled set",
        f"> authored for this project ({n_scam} scam / {n_benign} benign). Indicative smoke",
        "> evaluation of the heuristic pipeline only; NOT a real-world benchmark",
        "> and NOT a claim about accuracy against wild scams. No external ML",
        "> model was used (heuristic fallback path, `analysis_mode=heuristic-fallback`).",
        "", f"Test split: {len(test)} examples "
             f"({sum(r['label']=='scam' for r in test)} scam / "
             f"{sum(r['label']=='benign' for r in test)} benign). "
             "Decision threshold: Medium-or-above risk = predicted scam.", "",
        "| Mode | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | FPR |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for m in modes:
        x = results[m]
        lines.append(f"| {m} | {x['tp']} | {x['fp']} | {x['tn']} | {x['fn']} | "
                     f"{x['precision']:.3f} | {x['recall']:.3f} | {x['f1']:.3f} | "
                     f"{x['accuracy']:.3f} | {x['fpr']:.3f} |")
    lines += ["",
              "Reproduce: `python scripts/prepare_evaluation_dataset.py && "
              "python scripts/evaluate_detector.py`", ""]
    out = ROOT / "docs" / "EVALUATION_RESULTS.md"
    out.write_text("\n".join(lines))
    print("\n".join(lines))

if __name__ == "__main__":
    main()
