"""Generador determinista y lector de las fichas Markdown del asistente IA.

Las fichas versionadas viven en ``00_Config/lib/ai/fichas/`` (``modulos/``,
``scripts/`` y ``opciones/``). Se construyen a partir de las fuentes vivas del
framework (``modules.MODULES``, ``module_intro.bash``, ``dangerous.txt``,
``docs/MENU-OPCIONES.md`` y el árbol de scripts), se redactan antes de
escribirlas o cargarlas y se citan con ``ruta:línea``.
"""
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

from . import modules as _modules
from . import redact as _redact

FICHAS_REL = "00_Config/lib/ai/fichas"
MAX_FICHA_BYTES = 100_000
KINDS = {"modulos": "modulo", "scripts": "script", "opciones": "opcion"}

_MODULE_KEYS = {key for key, _, _ in _modules.MODULES}
_SCRIPT_KEY_RE = re.compile(r"^\d\d_.*\.(sh|py|ps1)$")
_OPTION_MODULE_MAP = {
    "I": "09", "D": "00", "K": "00", "R": "11", "T": "00",
    "Q": "principal", "?": "principal", "lista": "principal",
    "principal": "principal", "99": "todos",
}
_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_MODULE_OPEN_RE = re.compile(r"^\s*(\d\d_[A-Za-z]+)\)")
_INTRO_LINE_RE = re.compile(r"^\s*'((?:[^'\\]|\\.)*)'\s*\\?$")
_USO_RE = re.compile(r"""^[ \t#"]*Uso:[ \t]*(.+?)[ \t]*$""", re.M)
_EJEMPLO_RE = re.compile(r"""^[ \t#"]*Ejemplo:[ \t]*(.+?)[ \t]*$""", re.M)
_GENERATOR_RE = re.compile(r"<<\s*'EOF'|cat\s+>")
_EXCLUDED_DIRS = {"lib", "tests", "__pycache__", ".git"}


@dataclass(frozen=True)
class Ficha:
    path: str
    title: str
    kind: str
    text: str

    def cite(self) -> str:
        return "%s:1-%d" % (self.path, max(1, len(self.text.splitlines())))


def fichas_dir(framework_root: Path) -> Path:
    return Path(framework_root) / FICHAS_REL


def _safe_name(name: str) -> str:
    return _SAFE_CHARS.sub(lambda m: "_%02x" % ord(m.group(0)), name)


def module_file(key: str) -> str:
    return "modulos/%s.md" % _safe_name(key)


def script_file(rel: str) -> str:
    return "scripts/%s.md" % _safe_name(rel.replace("/", "__"))


def option_file(key: str) -> str:
    return "opciones/%s.md" % _safe_name(key)


def _cells(line: str) -> List[str]:
    raw = line.strip()
    if not raw.startswith("|"):
        return []
    return [part.strip() for part in raw.strip("|").split("|")]


def parse_menu(md: str) -> Dict[str, Tuple[str, str, str, str]]:
    """Extrae las filas de tabla con clave entre comillas invertidas.

    Devuelve ``clave -> (finalidad, entrada, efectos, límites)``. Las tablas de
    opciones tienen tres celdas de contenido (Finalidad, Entrada, Efectos y
    límites) y las de hojas de script otras tres (Entrada, Finalidad y efectos,
    Límites/condiciones); el orden se normaliza según la cabecera vigente.
    """
    out: Dict[str, Tuple[str, str, str, str]] = {}
    script_table = False
    for line in md.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        if not stripped.startswith("| `"):
            header = _cells(stripped)
            if len(header) >= 4:
                first = header[0].lower()
                if first.startswith("ruta"):
                    script_table = True
                elif first in ("opción", "opcion", "clave"):
                    script_table = False
            continue
        parts = _cells(stripped)
        if len(parts) < 4:
            continue
        key = parts[0].strip().strip("`")
        if not key:
            continue
        if script_table:
            entrada, finalidad, efectos, limites = parts[1], parts[2], parts[2], parts[3]
        else:
            finalidad, entrada, efectos = parts[1], parts[2], parts[3]
            limites = efectos
        out[key] = (finalidad, entrada, efectos, limites)
    return out


def parse_module_intro(text: str) -> Dict[str, List[str]]:
    bloques: Dict[str, List[str]] = {}
    current = None
    for line in text.splitlines():
        match = _MODULE_OPEN_RE.match(line)
        if match:
            current = match.group(1)
            bloques.setdefault(current, [])
            continue
        if current is None:
            continue
        if line.strip().startswith(";;"):
            current = None
            continue
        match = _INTRO_LINE_RE.match(line)
        if match:
            raw = re.sub(r"\\(.)", r"\1", match.group(1))
            bloques[current].append(raw)
    return bloques


def discover_scripts(framework_root: Path) -> List[str]:
    fw = Path(framework_root)
    found: List[str] = []
    for root, dirs, files in os.walk(fw, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _EXCLUDED_DIRS)
        for name in files:
            if name.endswith((".sh", ".py", ".ps1")):
                path = Path(root) / name
                found.append(path.relative_to(fw).as_posix())
    return sorted(found)


def _read_text(path: Path, limit: int = None) -> str:
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit) if limit is not None else fh.read()
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _intro_field(lines: List[str], prefix: str) -> str:
    for line in lines:
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return ""


def _module_folder(fw: Path, key: str) -> str:
    pattern = re.compile(r"^%s_" % re.escape(key))
    try:
        entries = sorted(fw.iterdir(), key=lambda p: p.name)
    except OSError:
        return ""
    for entry in entries:
        if entry.is_dir() and pattern.match(entry.name):
            return entry.name
    return ""


def _script_module(rel: str) -> str:
    first = rel.split("/", 1)[0]
    match = re.match(r"^(\d\d)_", first)
    return match.group(1) if match else "principal"


def _option_module(key: str) -> str:
    token = key.split(".", 1)[0]
    if token in _OPTION_MODULE_MAP:
        return _OPTION_MODULE_MAP[token]
    if token.upper() in _OPTION_MODULE_MAP:
        return _OPTION_MODULE_MAP[token.upper()]
    if len(key) >= 2 and key[:2].isdigit():
        return key[:2]
    return "principal"


def _render_module(key: str, name: str, resumen: str, lines: List[str]) -> str:
    purpose = _intro_field(lines, "Para qué sirve:") or resumen
    entrada = _intro_field(lines, "Entrada:") or "Consulta la guía del módulo."
    incluye = _intro_field(lines, "Incluye:") or "Consulta la guía del módulo."
    precauciones = (_intro_field(lines, "Precauciones:")
                    or "Revisa la guía del módulo antes de ejecutarlo.")
    return (
        "# Módulo %s — %s\n\n"
        "Tecla: `%s`\n"
        "Para qué sirve: %s\n"
        "Entrada: %s\n"
        "Incluye: %s\n"
        "Precauciones: %s\n"
        % (key, name, key, purpose, entrada, incluye, precauciones)
    )


def _render_script(rel: str, source: str, row, dangerous: bool) -> str:
    mod = _script_module(rel)
    uso_match = _USO_RE.search(source)
    ejemplo_match = _EJEMPLO_RE.search(source)
    uso = uso_match.group(1).strip() if uso_match else ""
    ejemplo = ejemplo_match.group(1).strip() if ejemplo_match else ""
    if uso or ejemplo:
        parts = []
        if uso:
            parts.append("Uso: %s" % uso)
        if ejemplo:
            parts.append("Ejemplo: %s" % ejemplo)
        entrada = " | ".join(parts)
    elif row and row[1]:
        entrada = row[1]
    else:
        entrada = "Consulta la cabecera del script."
    if row and row[0]:
        purpose = row[0]
    else:
        purpose = ("Hoja del módulo %s; consulta su cabecera y la guía del módulo."
                   % mod)
    efectos = (row[3] if row and row[3] else "")
    if not efectos:
        efectos = (row[2] if row and row[2] else "")
    if not efectos:
        efectos = "Revisa la guía del módulo antes de ejecutarlo."
    return (
        "# Script: %s\n\n"
        "Módulo: %s\n"
        "Tipo: script\n"
        "Para qué sirve: %s\n"
        "Entrada: %s\n"
        "Efectos y límites: %s\n"
        "Peligroso: %s\n"
        "Generador: %s\n"
        % (rel, mod, purpose, entrada, efectos,
           "sí" if dangerous else "no",
           "sí" if _GENERATOR_RE.search(source) else "no")
    )


def _render_option(key: str, finalidad: str, entrada: str, efectos: str) -> str:
    mod = _option_module(key)
    return (
        "# Opción: `%s`\n\n"
        "Módulo: %s\n"
        "Tipo: opción\n"
        "Para qué sirve: %s\n"
        "Entrada: %s\n"
        "Efectos y límites: %s\n"
        % (key, mod,
           finalidad or "Consulta el menú del gestor.",
           entrada or "Consulta el menú del gestor.",
           efectos or "Revisa la guía del módulo antes de usarla.")
    )


def build_all(framework_root: Path, repo_root: Path) -> Dict[str, str]:
    fw = Path(framework_root)
    repo = Path(repo_root)
    menu = parse_menu(_read_text(repo / "docs" / "MENU-OPCIONES.md"))
    intro = parse_module_intro(
        _read_text(fw / "00_Config" / "lib" / "module_intro.bash"))
    dangerous = {
        line.strip() for line in
        _read_text(fw / "00_Config" / "lib" / "dangerous.txt").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    fichas: Dict[str, str] = {}
    for key, name, resumen in _modules.MODULES:
        folder = _module_folder(fw, key)
        lines = intro.get(folder, []) if folder else []
        text = _render_module(key, name, resumen, lines)
        fichas[module_file(key)] = _redact.redact(text)
    for rel in discover_scripts(fw):
        source = _read_text(fw / rel, MAX_FICHA_BYTES)
        text = _render_script(rel, source, menu.get(rel), rel in dangerous)
        fichas[script_file(rel)] = _redact.redact(text)
    for key, (finalidad, entrada, efectos, _limites) in menu.items():
        if key in _MODULE_KEYS or _SCRIPT_KEY_RE.match(key):
            continue
        text = _render_option(key, finalidad, entrada, efectos)
        fichas[option_file(key)] = _redact.redact(text)
    return fichas


def write_all(framework_root: Path, repo_root: Path) -> int:
    fw = Path(framework_root)
    base = fichas_dir(fw)
    fichas = build_all(fw, repo_root)
    for rel, content in fichas.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if not content.endswith("\n"):
            content += "\n"
        target.write_text(content, encoding="utf-8")
    return len(fichas)


def load_all(framework_root: Path) -> List[Ficha]:
    fw = Path(framework_root)
    base = fichas_dir(fw)
    if not base.is_dir():
        return []
    results: List[Ficha] = []
    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
        folder = Path(root).name
        kind = KINDS.get(folder, folder)
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            path = Path(root) / name
            if path.is_symlink() or not path.is_file():
                continue
            text = _redact.redact(_read_text(path, MAX_FICHA_BYTES))
            title = ""
            for line in text.splitlines():
                stripped = line.strip()
                if stripped:
                    title = stripped[2:] if stripped.startswith("# ") else stripped
                    break
            results.append(Ficha(
                path=path.relative_to(fw).as_posix(),
                title=title,
                kind=kind,
                text=text,
            ))
    results.sort(key=lambda f: f.path)
    return results
