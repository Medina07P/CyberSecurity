"""Índice de fichas del asistente IA: BM25, vectores y búsqueda híbrida RRF."""
import hashlib
import json
import math
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from . import fichas as _fichas
from . import redact as _redact
from .index import Chunk, Index
from .ollama_client import OllamaError

VERSION = 1
RRF_K = 60
MIN_COSINE = 0.30
EMBED_BATCH = 16
EMBED_TIMEOUT = 60
MODES = ("listo", "sin_vectores", "bm25")


@dataclass(frozen=True)
class Card:
    path: str
    title: str
    kind: str
    text: str

    def cite(self) -> str:
        return "%s:1-%d" % (self.path, max(1, len(self.text.splitlines())))


def _valid_vector(raw) -> Optional[List[float]]:
    if not isinstance(raw, (list, tuple)) or not raw:
        return None
    out = []
    for x in raw:
        if isinstance(x, bool) or not isinstance(x, (int, float)):
            return None
        fx = float(x)
        if not math.isfinite(fx):
            return None
        out.append(fx)
    return out


def _cosine(a, b) -> float:
    """Coseno en Python puro; vector vacío, de otra dimensión o nulo da 0."""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(float(x) * float(y) for x, y in zip(a, b))
    na = math.sqrt(sum(float(x) * float(x) for x in a))
    nb = math.sqrt(sum(float(y) * float(y) for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def fingerprint(framework_root) -> str:
    """Huella de (ruta relativa, mtime_ns, tamaño) de las fichas ``.md``.

    No lee cuerpos ni sigue enlaces; solo cuenta lo que ``fichas.load_all``
    puede cargar.
    """
    base = _fichas.fichas_dir(Path(framework_root))
    h = hashlib.sha256()
    entries = []
    if base.is_dir() and not base.is_symlink():
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = sorted(d for d in dirs
                             if not (Path(root) / d).is_symlink())
            for name in sorted(files):
                if not name.endswith(".md"):
                    continue
                p = Path(root) / name
                if p.is_symlink():
                    continue
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not os.path.isfile(p) or os.path.islink(p):
                    continue
                entries.append((p.relative_to(base).as_posix(),
                                st.st_mtime_ns, st.st_size))
    for entry in sorted(entries):
        h.update(repr(entry).encode("utf-8", "replace"))
    return h.hexdigest()


class FichaIndex:
    def __init__(self, cards, vectors=None, model=None, fingerprint=None,
                 mode=None):
        self.cards = list(cards)
        self.vectors = dict(vectors) if vectors else None
        self.model = model
        self.fingerprint = fingerprint
        if mode not in MODES:
            mode = "listo" if self.vectors else "bm25"
        self.mode = mode
        self._by_path = {c.path: c for c in self.cards}
        self._bm25 = Index([
            Chunk(c.path, 1, len(c.text.splitlines()), c.text, "doc", None)
            for c in self.cards
        ])

    @classmethod
    def build(cls, framework_root, *, embed_client=None,
              note=None) -> "FichaIndex":
        cards = [
            Card(f.path, f.title, f.kind, f.text)
            for f in _fichas.load_all(framework_root)
        ]
        model = getattr(embed_client, "model", None) if embed_client else None
        if not isinstance(model, str):
            model = None
        vectors = None
        if embed_client is not None and cards:
            if note:
                note("Preparando el índice de fichas… "
                     "(puede tardar la primera vez)\n")
            try:
                all_vecs = []
                for start in range(0, len(cards), EMBED_BATCH):
                    batch = [c.text for c in cards[start:start + EMBED_BATCH]]
                    out = embed_client.embed(batch, timeout=EMBED_TIMEOUT)
                    if not isinstance(out, (list, tuple)) or len(out) != len(batch):
                        raise ValueError("respuesta de embeddings inválida")
                    for raw in out:
                        vec = _valid_vector(raw)
                        if vec is None:
                            raise ValueError("vector inválido")
                        all_vecs.append(vec)
                dim = len(all_vecs[0])
                if any(len(v) != dim for v in all_vecs):
                    raise ValueError("dimensión de embeddings inconsistente")
                vectors = {c.path: v for c, v in zip(cards, all_vecs)}
            except (OllamaError, ValueError, TypeError, KeyError, AttributeError):
                vectors = None
        mode = "listo" if vectors else "bm25"
        return cls(cards, vectors, model, fingerprint(framework_root), mode)

    def _embed_query(self, query, embed_client) -> Optional[List[float]]:
        try:
            out = embed_client.embed([query], timeout=EMBED_TIMEOUT)
            if not isinstance(out, (list, tuple)) or len(out) != 1:
                return None
            vec = _valid_vector(out[0])
            if vec is None:
                return None
            if self.vectors:
                first = next(iter(self.vectors.values()), None)
                if first is not None and len(first) != len(vec):
                    return None
            return vec
        except (OllamaError, ValueError, TypeError, KeyError, AttributeError):
            return None

    def search(self, query, *, k=5, embed_client=None) -> List[Card]:
        if k <= 0 or not query or not self.cards:
            return []
        q = _redact.redact(str(query))
        limit = max(10, k * 3)
        bm25_cards = []
        seen = set()
        for chunk in self._bm25.search(q, k=limit):
            card = self._by_path.get(chunk.path)
            if card is not None and card.path not in seen:
                seen.add(card.path)
                bm25_cards.append(card)
        if self.mode != "listo" or embed_client is None or not self.vectors:
            return bm25_cards[:k]
        qvec = self._embed_query(q, embed_client)
        if qvec is None:
            return bm25_cards[:k]
        scored = []
        for card in self.cards:
            vec = self.vectors.get(card.path)
            if not vec:
                continue
            cos = _cosine(qvec, vec)
            if cos >= MIN_COSINE:
                scored.append((cos, card))
        scored.sort(key=lambda item: (-item[0], item[1].path))
        vec_cards = [card for _, card in scored]
        scores: Dict[str, float] = {}
        for rank, card in enumerate(bm25_cards, start=1):
            scores[card.path] = scores.get(card.path, 0.0) + 1.0 / (RRF_K + rank)
        for rank, card in enumerate(vec_cards, start=1):
            scores[card.path] = scores.get(card.path, 0.0) + 1.0 / (RRF_K + rank)
        ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
        out = []
        for path, _ in ranked[:k]:
            card = self._by_path.get(path)
            if card is not None:
                out.append(card)
        return out

    def stale(self, framework_root) -> bool:
        if not self.fingerprint:
            return True
        return fingerprint(framework_root) != self.fingerprint

    def status(self, model_available: bool) -> str:
        if not model_available:
            return "no_disponible"
        if self.vectors:
            return "listo"
        return "sin_vectores"

    def save(self, path) -> None:
        path = Path(path)
        parent = path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(parent, 0o700)
        rows = []
        for card in self.cards:
            vec = self.vectors.get(card.path) if self.vectors else None
            rows.append([card.path, card.title, card.kind, card.text, vec])
        data = {
            "version": VERSION,
            "fingerprint": self.fingerprint,
            "model": self.model,
            "cards": rows,
        }
        fd, tmp = tempfile.mkstemp(dir=str(parent), prefix=".fichas-",
                                   suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @classmethod
    def load(cls, path) -> Optional["FichaIndex"]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return None
            if (type(data.get("version")) is not int
                    or data.get("version") != VERSION):
                return None
            fp = data.get("fingerprint")
            if not isinstance(fp, str):
                return None
            model = data.get("model")
            if model is not None and not isinstance(model, str):
                return None
            raw = data.get("cards")
            if not isinstance(raw, list):
                return None
            cards = []
            vectors = {}
            dim = None
            for row in raw:
                if not isinstance(row, list) or len(row) != 5:
                    return None
                p, title, kind, text, vec = row
                if not all(isinstance(x, str) for x in (p, title, kind, text)):
                    return None
                card_vec = None
                if vec is not None:
                    card_vec = _valid_vector(vec)
                    if card_vec is None:
                        return None
                    if dim is None:
                        dim = len(card_vec)
                    elif len(card_vec) != dim:
                        return None
                cards.append(Card(p, title, kind, text))
                if card_vec is not None:
                    vectors[p] = card_vec
            if vectors and len(vectors) != len(cards):
                return None
            if not vectors:
                vectors = None
            mode = "listo" if vectors else "bm25"
            return cls(cards, vectors, model, fp, mode)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return None


def load_or_build(framework_root, path, *, embed_client=None,
                  usar_embeddings=True, note=None) -> FichaIndex:
    path = Path(path)
    fp = fingerprint(framework_root)
    model_name = getattr(embed_client, "model", None) if embed_client else None
    if not isinstance(model_name, str):
        model_name = None
    disponible = False
    if usar_embeddings and embed_client is not None:
        try:
            disponible = bool(embed_client.has_model())
        except Exception:
            disponible = False
    loaded = FichaIndex.load(path)
    if loaded is not None and loaded.fingerprint == fp:
        if not usar_embeddings or (
                loaded.vectors and loaded.model
                and loaded.model == model_name):
            if (usar_embeddings and loaded.vectors
                    and loaded.model == model_name and disponible):
                loaded.mode = "listo"
            else:
                loaded.mode = "bm25"
            loaded.save(path)
            return loaded
    if usar_embeddings and embed_client is not None and disponible:
        idx = FichaIndex.build(framework_root, embed_client=embed_client,
                               note=note)
        idx.mode = "listo" if idx.vectors else "sin_vectores"
    else:
        idx = FichaIndex.build(framework_root)
        idx.mode = "bm25"
    idx.save(path)
    return idx
