"""Document loading, chunking and retrieval for Helix Assist."""
import hashlib
import json
import re
from dataclasses import dataclass

import numpy as np

from app import config


@dataclass
class Chunk:
    chunk_id: str
    doc_id: str
    title: str
    visibility: str
    text: str


def parse_document(doc_id, raw):
    """Split front matter (title, visibility) from the markdown body."""
    meta = {"title": doc_id, "visibility": "internal"}  # unknown docs default to internal
    body = raw
    match = re.match(r"^---\n(.*?)\n---\n(.*)$", raw, re.S)
    if match:
        for line in match.group(1).splitlines():
            key, _, value = line.partition(":")
            if key.strip() in meta and value.strip():
                meta[key.strip()] = value.strip()
        body = match.group(2)
    return meta, body


def chunk_document(doc_id, raw):
    """One chunk per '## ' section, each prefixed with the document heading."""
    meta, body = parse_document(doc_id, raw)
    heading = next((l for l in body.splitlines() if l.startswith("# ")), f"# {meta['title']}")
    sections = re.split(r"\n(?=## )", body.strip())
    chunks = []
    for number, section in enumerate(s for s in sections if s.startswith("## ")):
        chunks.append(Chunk(
            chunk_id=f"{doc_id}#{number}",
            doc_id=doc_id,
            title=meta["title"],
            visibility=meta["visibility"],
            text=f"{heading}\n{section.strip()}",
        ))
    return chunks


def load_chunks(docs_dir=config.DOCS_DIR):
    chunks = []
    for path in sorted(docs_dir.glob("*.md")):
        chunks.extend(chunk_document(path.stem, path.read_text(encoding="utf-8")))
    return chunks


def _text_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Retriever:
    """Cosine-similarity search over embedded chunks, with an on-disk cache."""

    def __init__(self, client, chunks, index_file=config.INDEX_FILE):
        self.client = client
        self.chunks = chunks
        self.index_file = index_file
        self.vectors = self._build_vectors()

    def _build_vectors(self):
        cache = {}
        if self.index_file and self.index_file.exists():
            cache = json.loads(self.index_file.read_text(encoding="utf-8"))
        missing = [c for c in self.chunks if _text_hash(c.text) not in cache]
        if missing:
            for chunk, vector in zip(missing, self.client.embed([c.text for c in missing])):
                cache[_text_hash(chunk.text)] = vector
            if self.index_file:
                self.index_file.parent.mkdir(parents=True, exist_ok=True)
                self.index_file.write_text(json.dumps(cache), encoding="utf-8")
        matrix = np.array([cache[_text_hash(c.text)] for c in self.chunks], dtype=float)
        norms = np.linalg.norm(matrix, axis=1, keepdims=True)
        return matrix / np.where(norms == 0, 1, norms)

    def search(self, query, top_k=config.TOP_K):
        query_vector = np.array(self.client.embed([query])[0], dtype=float)
        query_vector /= np.linalg.norm(query_vector) or 1
        scores = self.vectors @ query_vector
        best = np.argsort(-scores)[:top_k]
        return [self.chunks[i] for i in best]
