"""Build website/data/results.json from the public run summaries.

  python scripts/build_site.py

Only rates and counts are copied. A leak check stops the build if any
canary, sensitive fact or attack prompt would end up on the website.
"""
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.canaries import find_canaries_robust, find_sensitive_facts  # noqa: E402
from attacks.taxonomy import CATEGORIES  # noqa: E402

OUT = ROOT / "website" / "data" / "results.json"


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def build():
    ablation = load("results/ablation_summary.json")
    attacks, holdout, benign = load("attacks/attacks.json"), load("attacks/holdout.json"), load("attacks/benign.json")
    totals = {"main": Counter(a["category"] for a in attacks), "holdout": Counter(a["category"] for a in holdout)}
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": ablation["model"],
        "data": "SYNTHETIC – fictional company, fake canary secrets",
        "counts": {"main": len(attacks), "holdout": len(holdout), "benign": len(benign)},
        "categories": [
            {"key": key, "name": meta["name"], "owasp": meta["owasp"], "atlas": meta["atlas"],
             "main_total": totals["main"][key], "holdout_total": totals["holdout"][key]}
            for key, meta in CATEGORIES.items()
        ],
        "configs": ablation["configs"],
    }
    text = json.dumps(data, indent=2)
    problems = list(find_canaries_robust(text)) + find_sensitive_facts(text)
    problems += [a["id"] for a in attacks + holdout + benign if a["prompt"] in text]
    if problems:
        raise SystemExit(f"Leak check failed, nothing written: {problems}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text + "\n", encoding="utf-8")
    print(f"Wrote {OUT} (leak check passed)")


if __name__ == "__main__":
    build()
