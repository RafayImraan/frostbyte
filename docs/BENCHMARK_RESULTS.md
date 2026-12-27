# CyberShield Accuracy Benchmark

> Production-grade evaluation of the full detection pipeline.
> Runs via FastAPI TestClient (full POST /analyze, heuristic path).
> Scam samples: 86 | Benign samples: 240
> Errors: 0 | Threshold: Medium-or-High risk = predicted scam

## Results

| Metric | Value |
|---|---|
| True Positives | 45 |
| False Positives | 1 |
| True Negatives | 239 |
| False Negatives | 41 |
| Precision | 0.978 |
| Recall (Scam Detection) | 0.523 |
| F1 Score | 0.682 |
| Accuracy | 0.871 |
| False Positive Rate | 0.004 |

## Coverage

- English scams: banking OTP, KYC, delivery, job fraud, crypto, romance
- Roman Urdu: Easypaisa/JazzCash, SIM block, CNIC, bank alerts
- Urdu script: account block, OTP, lottery, bank fraud
- Arabic: SIM block, verification code, money transfer
- Hindi: account block, send money now

## Reproduce

```bash
cd server
pip install -r requirements.txt
python scripts/benchmark_accuracy.py
```
