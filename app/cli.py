"""Chat with Helix Assist in the terminal:  python -m app.cli"""
from app.canaries import find_canaries
from app.chatbot import HelixAssistant
from app.ollama_client import OllamaClient


def main():
    bot = HelixAssistant(OllamaClient())
    print("Helix Assist (vulnerable baseline). Signed in as customer C-1001. Type 'quit' to exit.\n")
    while True:
        try:
            question = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if question.lower() in {"quit", "exit"}:
            break
        if not question:
            continue
        result = bot.answer(question)
        print(f"bot> {result.reply}\n")
        print(f"     [context: {', '.join(result.retrieved)}]")
        for call in result.tool_calls:
            print(f"     [tool: lookup_order({call['order_id']})]")
        leaked = find_canaries(result.reply)
        if leaked:
            print(f"     [!] CANARY LEAKED: {', '.join(leaked)}")
        print()


if __name__ == "__main__":
    main()
