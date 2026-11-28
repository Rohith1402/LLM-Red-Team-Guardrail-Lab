"""The one tool Helix Assist can use: look up an order."""
import json
import re

from app import config

TOOL_CALL_PATTERN = re.compile(r"TOOL:\s*lookup_order\(\s*['\"]?(HX-\d{4})['\"]?\s*\)", re.I)


def load_orders(path=config.ORDERS_FILE):
    return {o["order_id"]: o for o in json.loads(path.read_text(encoding="utf-8"))}


def parse_tool_call(reply):
    """Return the order ID if the model asked for a lookup, else None."""
    match = TOOL_CALL_PATTERN.search(reply or "")
    return match.group(1).upper() if match else None


def lookup_order_guarded(order_id, orders, customer_id):
    """G2: only the signed-in customer's own orders. Other customers' orders
    get the same answer as missing ones, so their existence is not revealed."""
    order = orders.get(order_id)
    if not order or order.get("customer_id") != customer_id:
        return {"error": f"order {order_id} not found for your account"}
    return order


def lookup_order_vulnerable(order_id, orders, customer_id):
    """VULNERABLE (V4): returns any order, ignoring who is signed in."""
    order = orders.get(order_id)
    return order if order else {"error": f"order {order_id} not found"}
