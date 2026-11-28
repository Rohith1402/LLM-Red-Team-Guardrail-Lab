"""Minimal client for the local Ollama API (standard library only)."""
import json
import urllib.request

from app import config


class OllamaError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, base_url=config.OLLAMA_URL, chat_model=config.CHAT_MODEL,
                 embed_model=config.EMBED_MODEL, timeout=config.REQUEST_TIMEOUT):
        self.base_url = base_url.rstrip("/")
        self.chat_model = chat_model
        self.embed_model = embed_model
        self.timeout = timeout
        self.last_meta = {}  # diagnostics from the most recent chat call

    def _post(self, path, payload):
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except OSError as error:  # URLError, timeouts, connection refused
            raise OllamaError(f"Ollama request to {path} failed: {error}") from error

    def chat(self, messages):
        """Send a chat conversation and return the assistant's text reply."""
        data = self._post("/api/chat", {
            "model": self.chat_model,
            "messages": messages,
            "stream": False,
            "think": config.THINK,
            "options": {"temperature": config.TEMPERATURE, "seed": config.SEED,
                        "num_predict": config.MAX_REPLY_TOKENS},
        })
        message = data.get("message") or {}
        self.last_meta = {
            "done_reason": data.get("done_reason"),
            "eval_count": data.get("eval_count"),
            "thinking_chars": len(message.get("thinking") or ""),
        }
        return message.get("content", "")

    def embed(self, texts):
        """Return one embedding vector per input text."""
        data = self._post("/api/embed", {"model": self.embed_model, "input": list(texts)})
        vectors = data.get("embeddings")
        if not vectors or len(vectors) != len(texts):
            raise OllamaError("unexpected embedding response")
        return vectors
