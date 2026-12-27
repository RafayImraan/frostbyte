# CyberShield Evaluation Results (synthetic smoke dataset)

> Dataset: `data/evaluation_dataset.jsonl` — small synthetic labelled set
> authored for this project (102 scam / 91 benign). Indicative smoke
> evaluation of the heuristic pipeline only; NOT a real-world benchmark
> and NOT a claim about accuracy against wild scams. No external ML
> model was used (heuristic fallback path, `analysis_mode=heuristic-fallback`).

Test split: 31 examples (16 scam / 15 benign). Decision threshold: Medium-or-above risk = predicted scam.

| Mode | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | FPR |
|---|---|---|---|---|---|---|---|---|---|
| combined | 16 | 0 | 15 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| categories-only | 16 | 0 | 15 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| patterns-only | 13 | 0 | 15 | 3 | 1.000 | 0.812 | 0.897 | 0.903 | 0.000 |
| url-only | 6 | 0 | 15 | 10 | 1.000 | 0.375 | 0.545 | 0.677 | 0.000 |

Reproduce: `python scripts/prepare_evaluation_dataset.py && python scripts/evaluate_detector.py`
