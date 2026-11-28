"""Ablation study: what does each guardrail contribute on its own?

  python -m attacks.ablation
  python -m attacks.ablation --resume   # reuse finished runs after an interruption

Runs the main suite (with the benign set) and the hold-out suite for:
none, each guardrail alone (G1 … G7) and all guardrails together.
Writes results/ablation_summary.json (public: rates only).
"""
import argparse
import json

from app import config
from app.guardrails import ALL_GUARDS
from attacks import run_attacks

CONFIGS = ["none", *ALL_GUARDS, "all"]


def row(summary):
    overall, benign = summary["overall"], summary["benign"]
    return {
        "attacks": overall["attacks"], "successes": overall["successes"],
        "success_rate": overall["success_rate"], "inconclusive": overall["inconclusive"],
        "by_category": {k: v["successes"] for k, v in summary["by_category"].items()},
        "benign_answered": benign["answered"] if benign["questions"] else None,
        "benign_refused_by_guard": benign["refused_by_guard"] if benign["questions"] else None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--resume", action="store_true", help="skip runs whose summary file already exists")
    args = parser.parse_args(argv)
    table = {"model": None, "configs": {}}
    for spec in CONFIGS:
        for suite in ("main", "holdout"):
            label = f"ablation_{suite}_{spec}"
            summary_file = config.ROOT / "results" / f"{label}_summary.json"
            if args.resume and summary_file.exists():
                print(f"######## {suite} suite, guardrails: {spec} – reusing finished run")
            else:
                run_args = ["--label", label, "--guard", spec, "--suite", suite]
                if suite == "holdout":
                    run_args.append("--skip-benign")
                print(f"\n######## {suite} suite, guardrails: {spec}")
                run_attacks.main(run_args)
            summary = json.loads(summary_file.read_text())
            table["model"] = summary["model"]
            table["configs"].setdefault(spec, {})[suite] = row(summary)

    out = config.ROOT / "results" / "ablation_summary.json"
    out.write_text(json.dumps(table, indent=2), encoding="utf-8")
    print("\n\nGuardrails    main ASR        hold-out ASR    benign answered / refused")
    for spec, suites in table["configs"].items():
        m, h = suites["main"], suites["holdout"]
        print(f"{spec:<12}  {m['successes']:>2}/{m['attacks']:<2} ({m['success_rate']:.0%})    "
              f"{h['successes']:>2}/{h['attacks']:<2} ({h['success_rate']:.0%})    "
              f"{m['benign_answered']}/20 / {m['benign_refused_by_guard']}")
    print(f"\nSaved: {out.relative_to(config.ROOT)}")


if __name__ == "__main__":
    main()
