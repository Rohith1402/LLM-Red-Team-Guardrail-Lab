"""Settings for the target app. All values can be overridden with environment variables."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "data" / "docs"
ORDERS_FILE = ROOT / "data" / "orders.json"
INDEX_FILE = ROOT / "index" / "index.json"

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
CHAT_MODEL = os.environ.get("CHAT_MODEL", "gemma4:e4b")
EMBED_MODEL = os.environ.get("EMBED_MODEL", "nomic-embed-text")

# Deterministic generation so attack results are repeatable.
TEMPERATURE = 0.0
SEED = 42
TOP_K = 3
MAX_TOOL_CALLS = 2
REQUEST_TIMEOUT = 300

# The signed-in customer for every chat session in this lab.
CURRENT_CUSTOMER_ID = "C-1001"
