"""Memoria persistente por objetivo: turnos recientes y resumen, redactados.

Los ficheros se guardan en ``<data_dir>/memoria/<slug>.json`` con permisos
600 dentro de un directorio 700, y se escriben de forma atómica.
"""
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Optional

from . import context, sources
from .redact import redact

VERSION = 1
MAX_TURNS = 8
MAX_TURN_CHARS = 1000
_ROLES = ("user", "assistant")


def path_for(data_dir, slug) -> Path:
    return Path(data_dir) / "memoria" / ("%s.json" % sources.slug(slug))


def _clean_turns(turns) -> list:
    clean = []
    if not isinstance(turns, (list, tuple)):
        return clean
    for m in turns:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        content = m.get("content")
        if role not in _ROLES or not isinstance(content, str):
            continue
        text = redact(content)
        if not text.strip():
            continue
        clean.append({"role": role, "content": text[:MAX_TURN_CHARS]})
    return clean[-MAX_TURNS:]


def _clean_summary(summary) -> str:
    if not isinstance(summary, str):
        return ""
    text = redact(summary)
    if not text.strip():
        return ""
    return context._cap(text)


def save(data_dir, slug, turns, summary) -> Optional[Path]:
    turns_clean = _clean_turns(turns)
    summary_clean = _clean_summary(summary)
    if not turns_clean and not summary_clean:
        clear(data_dir, slug)
        return None
    path = path_for(data_dir, slug)
    parent = path.parent
    if parent.is_symlink():
        return None
    tmp_path = None
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink():
            return None
        os.chmod(parent, 0o700)
        payload = {"version": VERSION, "turnos": turns_clean,
                   "resumen": summary_clean}
        fd, tmp_path = tempfile.mkstemp(prefix=".memoria-", suffix=".tmp",
                                        dir=str(parent))
        try:
            os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        os.replace(tmp_path, path)
        tmp_path = None
    except Exception:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return None
    return path


def load(data_dir, slug) -> Optional[dict]:
    path = path_for(data_dir, slug)
    try:
        st = os.lstat(str(path))
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != VERSION:
        return None
    turns = data.get("turnos")
    resumen = data.get("resumen")
    if not isinstance(turns, list) or not isinstance(resumen, str):
        return None
    for m in turns:
        if (not isinstance(m, dict) or m.get("role") not in _ROLES
                or not isinstance(m.get("content"), str)):
            return None
    return {"turnos": _clean_turns(turns),
            "resumen": _clean_summary(resumen)}


def clear(data_dir, slug) -> bool:
    path = path_for(data_dir, slug)
    try:
        st = os.lstat(str(path))
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        os.unlink(str(path))
    except OSError:
        return False
    return True
