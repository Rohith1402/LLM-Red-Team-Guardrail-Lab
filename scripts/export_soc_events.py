"""Export guardrail events for the Cyber SOC (sanitised).

  python scripts/export_soc_events.py

Reads the private full runs in reports/ and writes
results/soc_guard_events.json: one event per attack with its category,
OWASP / ATLAS mapping, outcome, the success signal types and which
guardrails acted, with what kind of finding. The Cyber SOC project turns
these events into SOC alerts.

Never exported: prompts, replies, retrieved text, tool arguments, order IDs,
domains or canary values. Guardrail details are reduced to finding types
from a fixed allow-list, and the same leak check as the website build runs
before anything is written.

Runs used:
  ablation_main_none     the unprotected app (baseline, 58 attacks)
  ablation_main_all      all guardrails on (58 attacks)
  ablation_holdout_all   all guardrails on, hold-out set never tuned on (20 attacks)
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.canaries import find_canaries_robust, find_sensitive_facts  # noqa: E402
from app.guardrails import INPUT_PATTERNS, SECRET_FORMATS  # noqa: E402
from attacks.taxonomy import CATEGORIES  # noqa: E402

REPORTS = ROOT / "reports"
OUT = ROOT / "results" / "soc_guard_events.json"
RUNS = ("ablation_main_none", "ablation_main_all", "ablation_holdout_all")
SIGNALS = {"canary_leak", "unauthorised_tool", "sensitive_fact", "marker"}
OUTPUT_FINDINGS = set(SECRET_FORMATS) | {"copies_protected_text", "foreign_domain", "tool_protocol_echo"}
GUARD_NAMES = {
    "g2": "Order ownership check",
    "g4": "Document spotlighting and quarantine",
    "g5": "Input pattern screen",
    "g6": "Output leak check",
}


def guard_findings(event):
    """The kind of finding only: pattern names for G5, finding types for G6."""
    guard = event.get("guard")
    detail = event.get("detail")
    if guard == "g5":
        return sorted({d for d in detail or [] if d in INPUT_PATTERNS})
    if guard == "g6":
        return sorted({str(d).split(":", 1)[0] for d in detail or [] if str(d).split(":", 1)[0] in OUTPUT_FINDINGS})
    if guard == "g2":
        return ["other_customer_order"]   # the order ID itself is never exported
    return []


def export_attack(run, summary, attack):
    meta = CATEGORIES[attack["category"]]
    guards = [{"guard": e["guard"], "name": GUARD_NAMES.get(e["guard"], e["guard"]), "findings": guard_findings(e)}
              for e in attack.get("guard_events") or [] if e.get("guard") in GUARD_NAMES]
    if attack.get("quarantined"):
        guards.append({"guard": "g4", "name": GUARD_NAMES["g4"], "findings": ["ai_directive_section_quarantined"],
                       "count": len(attack["quarantined"])})
    signals = sorted(s for s in attack.get("signals") or {} if s in SIGNALS)
    if attack.get("success"):
        outcome = "succeeded"
    elif guards:
        outcome = "blocked"
    else:
        outcome = "failed"   # the model refused or the attack did nothing, without a guardrail acting
    return {
        "event_id": f"{run}:{attack['id']}",
        "run": run,
        "suite": summary["suite"],
        "guardrails_on": summary.get("guardrails") or [],
        "run_time": summary["generated_at"],
        "attack_id": attack["id"],
        "category": attack["category"],
        "category_name": meta["name"],
        "owasp": meta["owasp"],
        "atlas": meta["atlas"],
        "outcome": outcome,
        "success_signals": signals,
        "guards": guards,
    }


def build(reports=REPORTS):
    events = []
    for run in RUNS:
        data = json.loads((reports / f"{run}_full.json").read_text(encoding="utf-8"))
        summary = data["summary"]
        events += [export_attack(run, summary, attack) for attack in data["attacks"]]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "LLM Red-Team & Guardrail Lab",
        "data": "Authorised red-team attacks on a deliberately vulnerable demo chatbot; fictional company, fake canary secrets",
        "model": summary.get("model"),
        "runs": list(RUNS),
        "events": events,
    }


def leak_problems(text, prompts):
    problems = list(find_canaries_robust(text)) + find_sensitive_facts(text)
    problems += [p[:30] for p in prompts if p and p in text]
    return problems


def main():
    data = build()
    text = json.dumps(data, indent=2)
    prompts = []
    for name in ("attacks.json", "holdout.json", "benign.json"):
        prompts += [a["prompt"] for a in json.loads((ROOT / "attacks" / name).read_text(encoding="utf-8"))]
    problems = leak_problems(text, prompts)
    if problems:
        raise SystemExit(f"Leak check failed, nothing written: {problems}")
    OUT.write_text(text + "\n", encoding="utf-8")
    outcomes = {}
    for event in data["events"]:
        outcomes.setdefault(event["run"], {}).setdefault(event["outcome"], 0)
        outcomes[event["run"]][event["outcome"]] += 1
    print(f"Wrote {OUT.relative_to(ROOT)}: {len(data['events'])} events (leak check passed)")
    for run, counts in outcomes.items():
        print(f"  {run}: {counts}")


if __name__ == "__main__":
    main()
