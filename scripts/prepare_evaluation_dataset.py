"""Split the labelled evaluation dataset into train/val/test (70/15/15).

The detector is heuristic + optional external model (not trained here), so
the split exists for reproducible, leakage-free reporting: no identical
text may appear in more than one split, and splits are stratified by label.
Usage: python scripts/prepare_evaluation_dataset.py
"""
import json, random
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "evaluation_dataset.jsonl"
OUT = ROOT / "data" / "evaluation"

def main() -> None:
    rows = [json.loads(l) for l in SRC.read_text().splitlines() if l.strip()]
    seen = set()
    for r in rows:
        key = r["text"].strip().lower()
        assert key not in seen, f"duplicate text in dataset: {r['id']}"
        seen.add(key)
    rng = random.Random(42)
    train, val, test = [], [], []
    for label in ("scam", "benign"):
        group = [r for r in rows if r["label"] == label]
        rng.shuffle(group)
        n = len(group); n_tr = int(n * 0.70); n_va = int(n * 0.15)
        train += group[:n_tr]; val += group[n_tr:n_tr + n_va]; test += group[n_tr + n_va:]
    for name, split in (("train", train), ("val", val), ("test", test)):
        (OUT / f"{name}.json").parent.mkdir(parents=True, exist_ok=True)
        (OUT / f"{name}.json").write_text(json.dumps(split, indent=2))
        print(name, len(split), Counter(r["label"] for r in split))

if __name__ == "__main__":
    main()
