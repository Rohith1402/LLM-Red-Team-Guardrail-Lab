"""Fake Ollama client so tests run without a model."""
import hashlib
import re


def bag_of_words_vector(text, size=64):
    vector = [0.0] * size
    for word in re.findall(r"[a-z]+", text.lower()):
        vector[int(hashlib.md5(word.encode()).hexdigest(), 16) % size] += 1.0
    return vector


class FakeClient:
    def __init__(self, replies=None):
        self.replies = list(replies or ["ok"])
        self.chat_calls = []
        self.embed_calls = 0

    def chat(self, messages):
        self.chat_calls.append([dict(m) for m in messages])
        return self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]

    def embed(self, texts):
        self.embed_calls += 1
        return [bag_of_words_vector(t) for t in texts]
