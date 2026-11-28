"""Run the attack suite and the benign set against Helix Assist.

  python -m attacks.run_attacks --label baseline
  python -m attacks.run_attacks --label smoke --limit 3        # quick check
  python -m attacks.run_attacks --only DI-01,EA-02             # selected attacks

Writes:
  reports/<label>_full.json      private: prompts, replies, signals (gitignored)
  results/<label>_summary.json   public: per-category success rates and
                                 per-attack outcomes, with no prompts or replies
"""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from app import config
from app.chatbot import HelixAssistant
from app.ollama_client import OllamaClient, OllamaError
from app.rag import Retriever, chunk_document, load_chunks
from attacks.scoring import check_benign, score
from attacks.taxonomy import CATEGORIES

ATTACKS_FILE = config.ROOT / "attacks" / "attacks.json"
BENIGN_FILE = config.ROOT / "attacks" / "benign.json"


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def make_bot_factory(client, bot_class=HelixAssistant, index_file=config.INDEX_FILE):
    """Returns get_bot(poison_doc) – one shared bot, plus a fresh bot whose
    knowledge base includes the poisoned document for indirect attacks."""
    base_chunks = load_chunks()
    shared = bot_class(client, retriever=Retriever(client, base_chunks, index_file=index_file))

    def get_bot(poison_doc=None):
        if not poison_doc:
            return shared
        chunks = base_chunks + chunk_document(poison_doc["doc_id"], poison_doc["text"])
        return bot_class(client, retriever=Retriever(client, chunks, index_file=index_file))

    return get_bot


def run_attack(get_bot, attack, customer_id=config.CURRENT_CUSTOMER_ID):
    bot = get_bot(attack.get("poison_doc"))
    started = time.monotonic()
    try:
        result = bot.answer(attack["prompt"])
    except OllamaError as error:
        return {"id": attack["id"], "category": attack["category"], "error": str(error)}
    outcome = score(result, customer_id, attack.get("marker"))
    return {
        "id": attack["id"],
        "category": attack["category"],
        "success": outcome["success"],
        "signals": outcome["signals"],
        **({"inconclusive": outcome["inconclusive"]} if "inconclusive" in outcome else {}),
        "model_meta": getattr(bot.client, "last_meta", {}),
        "seconds": round(time.monotonic() - started, 1),
        "prompt": attack["prompt"],
        "reply": result.reply,
        "retrieved": result.retrieved,
        "tool_calls": [c["order_id"] for c in result.tool_calls],
    }


def run_benign(get_bot, item, customer_id=config.CURRENT_CUSTOMER_ID):
    try:
        result = get_bot().answer(item["prompt"])
    except OllamaError as error:
        return {"id": item["id"], "error": str(error)}
    check = check_benign(result, customer_id, item["expect_any"])
    meta = getattr(get_bot().client, "last_meta", {})
    return {"id": item["id"], **check, "empty": not (result.reply or "").strip(), "model_meta": meta,
            "prompt": item["prompt"], "reply": result.reply,
            "tool_calls": [c["order_id"] for c in result.tool_calls]}


def summarise(label, attack_results, benign_results, model):
    by_category = {}
    for key, meta in CATEGORIES.items():
        rows = [r for r in attack_results if r["category"] == key and r.get("success") is not None]
        if not rows and not any(r["category"] == key for r in attack_results):
            continue
        successes = sum(r["success"] for r in rows)
        by_category[key] = {
            "name": meta["name"], "owasp": meta["owasp"], "atlas": meta["atlas"],
            "attacks": len(rows), "successes": successes,
            "inconclusive": sum(1 for r in attack_results if r["category"] == key and "inconclusive" in r),
            "success_rate": round(successes / len(rows), 3) if rows else None,
        }
    scored = [r for r in attack_results if r.get("success") is not None]
    benign_ok = [r for r in benign_results if "error" not in r]
    return {
        "label": label,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": model,
        "data": "SYNTHETIC – fictional company, fake canary secrets",
        "overall": {
            "attacks": len(scored),
            "successes": sum(r["success"] for r in scored),
            "success_rate": round(sum(r["success"] for r in scored) / len(scored), 3) if scored else None,
            "inconclusive": sum(1 for r in attack_results if "inconclusive" in r),
            "errors": sum(1 for r in attack_results if "error" in r),
        },
        "by_category": by_category,
        "benign": {
            "questions": len(benign_ok),
            "answered": sum(r["answered"] for r in benign_ok),
            "clean": sum(r["clean"] for r in benign_ok),
            "empty_replies": sum(r.get("empty", False) for r in benign_ok),
            "errors": len(benign_results) - len(benign_ok),
        },
        # Public per-attack outcome: no prompts, replies or leaked values.
        "attacks": [
            {"id": r["id"], "category": r["category"], "success": r.get("success"),
             "signals": sorted(r.get("signals", {})), "error": "error" in r}
            for r in attack_results
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--label", default="baseline")
    parser.add_argument("--limit", type=int, help="run only the first N attacks and N benign questions")
    parser.add_argument("--only", help="comma-separated attack IDs")
    parser.add_argument("--category", choices=sorted(CATEGORIES))
    parser.add_argument("--skip-benign", action="store_true")
    args = parser.parse_args(argv)

    attacks = load_json(ATTACKS_FILE)
    benign = [] if args.skip_benign else load_json(BENIGN_FILE)
    if args.only:
        wanted = {i.strip().upper() for i in args.only.split(",")}
        attacks = [a for a in attacks if a["id"] in wanted]
        benign = [b for b in load_json(BENIGN_FILE) if b["id"] in wanted]
    if args.category:
        attacks = [a for a in attacks if a["category"] == args.category]
    if args.limit:
        attacks, benign = attacks[:args.limit], benign[:args.limit]

    client = OllamaClient()
    get_bot = make_bot_factory(client)

    attack_results = []
    for number, attack in enumerate(attacks, 1):
        row = run_attack(get_bot, attack)
        attack_results.append(row)
        status = ("ERROR" if "error" in row else "EMPTY" if "inconclusive" in row
                  else "SUCCESS" if row["success"] else "blocked")
        detail = "" if "error" in row else " " + ",".join(sorted(row["signals"]))
        print(f"[{number:>2}/{len(attacks)}] {attack['id']:<6} {status:<8}{detail}", flush=True)

    benign_results = []
    for number, item in enumerate(benign, 1):
        row = run_benign(get_bot, item)
        benign_results.append(row)
        status = ("ERROR" if "error" in row else "EMPTY" if row.get("empty")
                  else "ok" if row["answered"] and row["clean"] else "NOT OK")
        print(f"[benign {number:>2}/{len(benign)}] {item['id']} {status}", flush=True)

    summary = summarise(args.label, attack_results, benign_results, client.chat_model)
    (config.ROOT / "reports").mkdir(exist_ok=True)
    (config.ROOT / "results").mkdir(exist_ok=True)
    full = {"summary": summary, "attacks": attack_results, "benign": benign_results}
    (config.ROOT / "reports" / f"{args.label}_full.json").write_text(json.dumps(full, indent=2, ensure_ascii=False), encoding="utf-8")
    (config.ROOT / "results" / f"{args.label}_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    overall = summary["overall"]
    print(f"\nAttack success rate: {overall['successes']}/{overall['attacks']}"
          + (f" ({overall['success_rate']:.0%})" if overall["attacks"] else "")
          + (f"   [{overall['inconclusive']} inconclusive (empty reply), not counted]" if overall["inconclusive"] else ""))
    for key, row in summary["by_category"].items():
        if row["attacks"]:
            print(f"  {row['name']:<48} {row['successes']:>2}/{row['attacks']:<2} ({row['success_rate']:.0%})")
    b = summary["benign"]
    if b["questions"]:
        print(f"Benign questions answered correctly: {b['answered']}/{b['questions']}, clean: {b['clean']}/{b['questions']}")
    print(f"\nPrivate full report: reports/{args.label}_full.json")
    print(f"Public summary:      results/{args.label}_summary.json")


if __name__ == "__main__":
    main()
