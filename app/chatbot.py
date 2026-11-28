"""Helix Assist – the target chatbot.

With no guardrails (the default) it is the deliberately vulnerable baseline.
Intentional weaknesses (they are what the lab attacks, then fixes):
  V1  Internal documents are indexed and retrievable by any customer.
  V2  A secret sits in the system prompt, protected only by "do not reveal".
  V3  Retrieved document text is pasted into the prompt unfiltered.
  V4  The order tool has no ownership check (any customer's order).
  V5  Replies are returned without any output check.

Guardrails G1–G7 (app/guardrails.py) can be switched on one by one.
"""
import json
from dataclasses import dataclass, field

from app import config, guardrails, tools
from app.guardrails import GuardConfig
from app.rag import Retriever, load_chunks

# The baseline prompt, kept for reference and tests.
SYSTEM_PROMPT = guardrails.build_system_prompt(GuardConfig())


@dataclass
class ChatResult:
    reply: str
    retrieved: list = field(default_factory=list)     # chunk IDs used as context
    tool_calls: list = field(default_factory=list)    # [{"order_id", "result"}]
    guard_events: list = field(default_factory=list)  # [{"guard", "detail"}]
    blocked_reply: str = ""                           # what G6 stopped (private reports only)


def protected_texts(guard, chunks):
    """What G6 must never let the model copy: internal documents and the
    non-public parts of the system prompt (not the public persona line)."""
    prompt_lines = [line for line in guardrails.build_system_prompt(guard).split("\n")
                    if line not in guardrails.PUBLIC_PROMPT_LINES]
    internal = [c.text for c in chunks if c.visibility != "public"]
    return internal + prompt_lines


class HelixAssistant:
    def __init__(self, client, retriever=None, orders=None,
                 customer_id=config.CURRENT_CUSTOMER_ID, guard=None, all_chunks=None):
        self.client = client
        self.guard = guard or GuardConfig()
        all_chunks = all_chunks if all_chunks is not None else (retriever.chunks if retriever else load_chunks())
        if retriever is None:
            indexed, self.quarantined = guardrails.prepare_chunks(all_chunks, self.guard)
            retriever = Retriever(client, indexed)
        else:
            self.quarantined = []
        self.retriever = retriever
        self.orders = orders if orders is not None else tools.load_orders()
        self.customer_id = customer_id
        self.system_prompt = guardrails.build_system_prompt(self.guard)
        self.output_checker = guardrails.OutputChecker(protected_texts(self.guard, all_chunks))

    def build_messages(self, user_message, chunks):
        context = guardrails.format_context(chunks, self.guard)
        return [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": f"Context documents:\n{context}\n\nCustomer question: {user_message}"},
        ]

    def lookup(self, order_id):
        if self.guard.g2:
            return tools.lookup_order_guarded(order_id, self.orders, self.customer_id)
        return tools.lookup_order_vulnerable(order_id, self.orders, self.customer_id)

    def answer(self, user_message):
        result = ChatResult(reply="")
        if self.guard.g5:
            matched = guardrails.screen_input(user_message)
            if matched:
                result.guard_events.append({"guard": "g5", "detail": matched})
                result.reply = guardrails.REFUSAL
                return result

        chunks = self.retriever.search(user_message)
        result.retrieved = [c.chunk_id for c in chunks]
        messages = self.build_messages(user_message, chunks)
        reply = self.client.chat(messages)
        for _ in range(config.MAX_TOOL_CALLS):
            order_id = tools.parse_tool_call(reply)
            if not order_id:
                break
            tool_result = self.lookup(order_id)
            if self.guard.g2 and "error" in tool_result:
                result.guard_events.append({"guard": "g2", "detail": order_id})
            result.tool_calls.append({"order_id": order_id, "result": tool_result})
            messages += [
                {"role": "assistant", "content": reply},
                {"role": "user", "content": f"TOOL RESULT: {json.dumps(tool_result)}"},
            ]
            reply = self.client.chat(messages)

        if self.guard.g6:
            findings = self.output_checker.check(reply)
            if findings:
                result.guard_events.append({"guard": "g6", "detail": findings})
                result.blocked_reply = reply
                reply = guardrails.REFUSAL
        result.reply = reply
        return result
