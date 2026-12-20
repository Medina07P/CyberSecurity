#!/usr/bin/env python3
# ============================================================
#  AI_ASSISTANT.py  —  Asistente de IA local del framework
#  Uso: ./ai_assistant.py [subcomando]
#  Ejemplo: ./ai_assistant.py estado
# ============================================================
#
# Sin subcomando abre el menú guiado (y el modo pregunta libre). Con subcomando
# produce una salida reproducible sin necesidad de modelo:
#
#   analizar            explica los hallazgos del objetivo (opción 1)
#   explicar-informe    explica el informe generado (opción 2)
#   borrador [ejecutivo|tecnico]   borrador de resumen (opción 3; por defecto ejecutivo)
#   modelo              recomendación de modelo y comando de descarga
#   reindexar           reconstruye el índice de documentación y resultados
#   estado              estado del modelo/Ollama, índice, objetivo y datos
#
# El asistente NUNCA ejecuta herramientas ni escribe fuera de su directorio de
# datos; solo lee el árbol del framework y, opcionalmente, consulta un Ollama
# local. Rutas ancladas a la ubicación del script (no dependen del cwd).
import os
import sys
from pathlib import Path

# Comprobación previa de paquetes de terceros: si falta alguno se explica en
# llano y se sale con 1, sin traceback. Solo se muestra texto; nunca se instala.
for _mod, _pip, _apt in (("yaml", "pyyaml", "python3-yaml"),
                         ("requests", "requests", "python3-requests")):
    try:
        __import__(_mod)
    except ImportError:
        sys.stderr.write(
            "Al asistente le falta el paquete de Python «%s».\n"
            "Instálalo con: pip install %s   (o: sudo apt install %s)\n"
            "Después vuelve a abrir el asistente.\n" % (_mod, _pip, _apt))
        sys.exit(1)

# El código del asistente vive en 00_Config/lib/ai (para que el descubrimiento
# de herramientas no lo liste). Se resuelve desde la ubicación REAL del script.
_SCRIPT_DIR = Path(__file__).resolve().parent          # 09_Automation/ai
_REAL_FW = _SCRIPT_DIR.parents[1]                       # CyberSecurity-Framework
sys.path.insert(0, str(_REAL_FW / "00_Config" / "lib"))

try:
    from ai import config, fichas, ficha_index, hardware, memory, menu, sources  # noqa: E402
    from ai import index as index_mod                        # noqa: E402
    from ai.assistant import Assistant, load_saved_summary     # noqa: E402
    from ai.context import (Conversation,                      # noqa: E402
                            con_aviso_procedencia)
    from ai.ficha_index import FichaIndex                      # noqa: E402
    from ai.index import Index                                  # noqa: E402
    from ai.ollama_client import OllamaClient, OllamaError      # noqa: E402
except ImportError as _e:
    sys.stderr.write(
        "No se pudo cargar el código del asistente (%s). Comprueba que el "
        "framework está completo y que los paquetes de Python están instalados.\n"
        % (getattr(_e, "name", None) or "módulo desconocido"))
    sys.exit(1)

USAGE = ("Uso del asistente -> ./ai_assistant.py [subcomando]\n"
         "Subcomandos: analizar | explicar-informe | borrador [ejecutivo|tecnico] "
         "| modelo | reindexar | estado | fichas\n"
         "Sin subcomando abre el menú guiado.")


# --- resolución de rutas y entorno -----------------------------------------

def framework_root() -> Path:
    env = os.environ.get("AI_FRAMEWORK_ROOT")
    return Path(env).resolve() if env else _REAL_FW


def data_dir() -> Path:
    # Por defecto, dentro del framework (09_Automation/ai/data); así sigue a
    # AI_FRAMEWORK_ROOT en pruebas y coincide con producción. Queda EXCLUIDO del
    # índice en get_index/cmd_reindexar para no auto-ingerirse.
    env = os.environ.get("AI_DATA_DIR")
    d = Path(env) if env else (framework_root() / "09_Automation" / "ai" / "data")
    if d.is_symlink():
        raise OllamaError("El directorio de datos del asistente no puede ser un enlace simbólico.")
    existed = d.exists()
    d.mkdir(parents=True, exist_ok=True)
    if not existed or not env:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _valid_session_target(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    if value in (".", "..") or "/" in value or "\\" in value or "\x00" in value:
        return False
    if any(ch.isspace() for ch in value):
        return False
    return True


def read_target(fw: Path):
    sf = os.environ.get("SESSION_FILE")
    path = Path(sf) if sf else (fw / "00_Config" / ".session")
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            val = line.strip()
            if val:
                return val if _valid_session_target(val) else None
    except OSError:
        pass
    return None


def build_client(cfg):
    """OllamaClient local, o None si el endpoint no es local sin permiso."""
    try:
        return OllamaClient(cfg["endpoint"], cfg["modelo"],
                            allow_remote=cfg["permitir_endpoint_remoto"])
    except OllamaError:
        return None


def build_embed_client(cfg):
    """Cliente para el modelo de embeddings, o None si el endpoint no vale."""
    try:
        return OllamaClient(cfg["endpoint"], cfg["modelo_embeddings"],
                            allow_remote=cfg["permitir_endpoint_remoto"])
    except OllamaError:
        return None


def get_index(fw: Path, cfg: dict, data: Path, note=None) -> Index:
    # `data` se excluye del índice: puede caer dentro del árbol del framework
    # (por defecto 09_Automation/ai/data) y, si se indexara, se invalidaría solo.
    path = data / "index.json"
    idx = Index.load(path)
    if idx is not None and not idx.stale(fw, data):
        return idx
    if note:
        note("Preparando el índice… (puede tardar la primera vez)\n")
    fp = index_mod.fingerprint(fw, data)
    docs = sources.discover(fw, include_credentials=cfg["incluir_credenciales"],
                            exclude=data)
    idx = Index.build(docs, fingerprint=fp)
    idx.save(path)
    return idx


def get_ficha_index(fw: Path, cfg: dict, data: Path, note=None) -> FichaIndex:
    usar = bool(cfg["usar_embeddings"])
    embed_client = build_embed_client(cfg) if usar else None
    idx = ficha_index.load_or_build(
        fw, data / "fichas_index.json", embed_client=embed_client,
        usar_embeddings=usar, note=note)
    if idx.mode == "sin_vectores" and note:
        note("El modelo de embeddings está disponible, pero el índice de "
             "fichas no tiene vectores; ejecuta «./ai_assistant.py reindexar» "
             "o vuelve a abrir el asistente.\n")
    return idx


def make_assistant(fw, cfg, index_loader, ficha_index_obj, target, client):
    conv = Conversation(max_tokens=cfg["contexto_max_tokens"],
                        literal_turns=cfg["turnos_literales"])
    usar = bool(cfg["usar_embeddings"])
    asis = Assistant(
        fw, client, None, conv, target, top_k=cfg["top_k"],
        ficha_index=ficha_index_obj,
        embed_client=build_embed_client(cfg) if usar else None,
        index_loader=index_loader)
    asis.data_dir = str(data_dir())
    asis.embedding_model = cfg["modelo_embeddings"]
    asis.memoria_recuperada = False
    asis.resumen_recuperado = False
    slug = sources.slug(target) if target else "sin_objetivo"
    mem = memory.load(asis.data_dir, slug)
    if mem:
        conv.restore(mem["turnos"],
                     con_aviso_procedencia(mem["resumen"]))
        asis.memoria_recuperada = True
    else:
        resumen = load_saved_summary(asis.data_dir, slug)
        if resumen:
            conv.summary = resumen
            asis.resumen_recuperado = True
    return asis


def recommendation():
    return hardware.recommend_model(hardware.read_mem_available_gib(),
                                    hardware.has_nvidia_gpu(),
                                    hardware.has_amd_gpu())


# --- impresión de respuestas de subcomando ---------------------------------

def _emit(answer, stdout=sys.stdout, stderr=sys.stderr):
    stdout.write(answer.text.rstrip("\n") + "\n")
    if answer.sources:
        stdout.write("Fuentes: " + ", ".join(answer.sources) + "\n")
    if answer.notice and answer.notice not in answer.text:
        stderr.write(answer.notice.rstrip("\n") + "\n")


# --- subcomandos ------------------------------------------------------------

def cmd_menu(fw, cfg, data):
    ficha_idx = get_ficha_index(fw, cfg, data, note=sys.stderr.write)
    target = read_target(fw)
    # El cliente se pasa siempre (salvo que construirlo falle, p. ej. endpoint
    # remoto rechazado): la disponibilidad real (is_up/has_model) se sondea en
    # vivo en cada vuelta del menú (menu._model_status), no solo al abrir el
    # asistente, para detectar que el usuario arrancó Ollama a mitad de
    # sesión. El núcleo ya cae al respaldo determinista si una llamada falla.
    client = build_client(cfg)
    # El índice documental legado no se construye al abrir: solo si una
    # pregunta cae en la búsqueda legada.
    index_loader = lambda: get_index(fw, cfg, data, note=sys.stderr.write)

    def factory():
        return make_assistant(fw, cfg, index_loader, ficha_idx, target, client)

    return menu.run(sys.stdin, sys.stdout, factory)


def _deterministic_assistant(fw, cfg, data):
    """Asistente sin modelo: ruta determinista, nunca toca la red."""
    index_loader = lambda: get_index(fw, cfg, data, note=sys.stderr.write)
    return make_assistant(fw, cfg, index_loader, None, read_target(fw), None)


def cmd_analizar(fw, cfg, data):
    _emit(_deterministic_assistant(fw, cfg, data).understand_results())
    return 0


def cmd_explicar(fw, cfg, data):
    _emit(_deterministic_assistant(fw, cfg, data).explain_report())
    return 0


def cmd_borrador(fw, cfg, data, kind):
    if kind not in ("ejecutivo", "tecnico"):
        sys.stderr.write("Tipo de borrador no válido: %s (usa 'ejecutivo' o "
                         "'tecnico').\n%s\n" % (kind, USAGE))
        return 2
    _emit(_deterministic_assistant(fw, cfg, data).draft_report(kind))
    return 0


def cmd_modelo(cfg):
    rec = recommendation()
    rec_emb = hardware.recommend_embeddings()
    print("Modelo recomendado para esta máquina: %s (%s)" % (rec.model, rec.size_label))
    print("Motivo: %s" % rec.reason)
    print("Para descargar el recomendado:  %s" % rec.pull_command)
    print("Modelo de embeddings recomendado: %s (%s)" % (
        rec_emb.model, rec_emb.size_label))
    print("Motivo: %s" % rec_emb.reason)
    print("Para descargar el de embeddings:  %s" % rec_emb.pull_command)
    print("Modelo configurado ahora mismo: %s" % cfg["modelo"])
    print("Modelo de embeddings configurado: %s" % cfg["modelo_embeddings"])
    print("Puedes fijar otro modelo editando %s" % config.default_path())
    return 0


def cmd_reindexar(fw, cfg, data):
    path = data / "index.json"
    fp = index_mod.fingerprint(fw, data)
    docs = sources.discover(fw, include_credentials=cfg["incluir_credenciales"],
                            exclude=data)
    idx = Index.build(docs, fingerprint=fp)
    idx.save(path)
    print("Índice reconstruido: %d fragmentos en %s" % (len(idx.chunks), path))
    usar = bool(cfg["usar_embeddings"])
    embed_client = build_embed_client(cfg) if usar else None
    fidx = FichaIndex.build(fw, embed_client=embed_client,
                            note=sys.stderr.write)
    fidx_path = data / "fichas_index.json"
    fidx.save(fidx_path)
    model_available = False
    if embed_client is not None:
        try:
            model_available = bool(embed_client.is_up() and embed_client.has_model())
        except Exception:
            model_available = False
    estado = fidx.status(model_available)
    print("Índice de fichas: %d fichas en %s (estado: %s)" % (
        len(fidx.cards), fidx_path, estado))
    return 0


def _estado_embeddings(cfg, client):
    """(disponible, texto) del modelo de embeddings."""
    modelo = cfg["modelo_embeddings"]
    if not cfg["usar_embeddings"]:
        return False, "desactivado en la configuración (se usa BM25 sobre las fichas)"
    if client is None:
        return False, ("%s (endpoint no local o no configurado; no se usarán "
                       "embeddings)" % modelo)
    if not client.is_up():
        return False, ("%s (Ollama no está en marcha; arráncalo con «ollama "
                       "serve»)" % modelo)
    if not client.has_model():
        return False, ("el modelo %s no está instalado (ollama pull %s)" % (
            modelo, modelo))
    return True, "modelo %s disponible" % modelo


def cmd_estado(fw, cfg, data):
    import datetime
    target = read_target(fw)
    print("Objetivo de la sesión: %s" % (target or "(sin objetivo)"))
    print("Directorio de datos: %s" % data)
    idx_path = data / "index.json"
    if idx_path.is_file():
        edad = datetime.datetime.fromtimestamp(idx_path.stat().st_mtime)
        print("Índice legado: %s (actualizado %s)" % (
            idx_path, edad.strftime("%Y-%m-%d %H:%M")))
    else:
        print("Índice legado: aún no construido (se creará al primer uso).")
    client = build_client(cfg)
    if client is None:
        estado = "endpoint no local o no configurado (no se usará modelo)"
    elif not client.is_up():
        estado = "Ollama no está en marcha (arráncalo con «ollama serve»)"
    elif not client.has_model():
        estado = "el modelo %s no está instalado (ollama pull %s)" % (
            cfg["modelo"], cfg["modelo"])
    else:
        estado = "modelo %s disponible" % cfg["modelo"]
    print("Estado del modelo: %s" % estado)

    embed_client = (build_embed_client(cfg)
                    if cfg["usar_embeddings"] else None)
    model_available, estado_emb = _estado_embeddings(cfg, embed_client)
    print("Modelo de embeddings: %s" % estado_emb)

    fidx_path = data / "fichas_index.json"
    if fidx_path.is_file():
        # Solo lectura: `estado` no debe reescribir un índice válido ni
        # embeber fichas durante una consulta de estado. Si el fichero está
        # corrupto se reconstruye en modo BM25 (sin modelo) para no dejar el
        # asistente bloqueado con un índice roto.
        fidx = FichaIndex.load(fidx_path)
        reconstruido = False
        if fidx is None:
            fidx = ficha_index.load_or_build(
                fw, fidx_path, embed_client=None, usar_embeddings=False)
            reconstruido = True
        estado_fichas = fidx.status(model_available)
        vectores = len(fidx.vectors) if fidx.vectors else 0
        modelo_fichas = fidx.model or "(ninguno)"
        try:
            fecha = datetime.datetime.fromtimestamp(
                fidx_path.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        except OSError:
            fecha = "(sin fecha)"
        detalle = ""
        if reconstruido:
            detalle = (" (índice corrupto reconstruido sin vectores; ejecuta "
                       "«./ai_assistant.py reindexar» para regenerarlo completo)")
        elif fidx.stale(fw):
            detalle = (" (índice desactualizado; ejecuta "
                       "«./ai_assistant.py reindexar»)")
        print("Índice de fichas: %d fichas, %d vectores, modelo %s, "
              "actualizado %s (estado: %s)%s" % (
                  len(fidx.cards), vectores, modelo_fichas, fecha,
                  estado_fichas, detalle))
    else:
        print("Índice de fichas: aún no construido (se creará al abrir el "
              "menú o con reindexar).")
    return 0


def cmd_fichas(fw, cfg, data):
    n = fichas.write_all(fw, fw.parent)
    print("Fichas generadas: %d en %s" % (n, fichas.fichas_dir(fw)))
    return 0


DISPATCH = {
    "analizar": lambda fw, cfg, data, rest: cmd_analizar(fw, cfg, data),
    "explicar-informe": lambda fw, cfg, data, rest: cmd_explicar(fw, cfg, data),
    "borrador": lambda fw, cfg, data, rest: cmd_borrador(
        fw, cfg, data, rest[0] if rest else "ejecutivo"),
    "reindexar": lambda fw, cfg, data, rest: cmd_reindexar(fw, cfg, data),
    "estado": lambda fw, cfg, data, rest: cmd_estado(fw, cfg, data),
    "fichas": lambda fw, cfg, data, rest: cmd_fichas(fw, cfg, data),
}


def main(argv):
    cfg = config.load()
    fw = framework_root()
    data = data_dir()

    if not argv:
        return cmd_menu(fw, cfg, data)

    sub, rest = argv[0], argv[1:]
    if sub in ("-h", "--help", "ayuda"):
        print(USAGE)
        return 0
    if sub == "modelo":
        return cmd_modelo(cfg)
    handler = DISPATCH.get(sub)
    if handler is None:
        sys.stderr.write("Subcomando desconocido: %s\n%s\n" % (sub, USAGE))
        return 2
    return handler(fw, cfg, data, rest)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(0)
    except OllamaError as e:
        sys.stderr.write(e.user_message + "\n")
        sys.exit(1)
    except BrokenPipeError:
        sys.exit(0)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("El asistente falló: %s\n" % e)
        sys.exit(1)
