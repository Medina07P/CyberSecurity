# Diseño: asistente IA ligero con fichas y RAG híbrido

**Fecha:** 2026-12-16
**Estado:** propuesto, pendiente de aprobación del usuario
**Origen:** conversación del 2026-12-16 sobre el peso del módulo de IA (mucha
RAM y respuestas lentas). El usuario eligió el enfoque 2: fichas Markdown +
modelo generador pequeño + embeddings pequeños con respaldo BM25.

## Intención y por qué

El asistente local (`I` en el gestor) funciona, pero hoy es pesado para la
máquina del usuario:

- Recupera con BM25 sobre **todo** el framework, `docs/` y `scans/`: el índice
  local medido el 2026-12-16 tiene 7.404 fragmentos, ~11,3 MB de texto y
  bloques de 40 líneas (el mayor, un informe, pasa de 1,3 MB).
- Envía al modelo hasta `top_k=4` fragmentos largos más un `system` con reglas
  y la tabla de los 14 módulos.
- El modelo por defecto/recomendado es `qwen2.5:3b` (o `7b`/`14b` según RAM),
  que en esta máquina sin GPU consume ~2 GB de RAM y genera a ~3 tokens/s
  (~97 s medidos para una respuesta de 283 tokens).

La idea del usuario: sustituir el trabajo pesado de un modelo grande por
**fichas Markdown** de módulos, scripts y opciones que un modelo de ~0,5 B
pueda leer según la pregunta, apoyado por un **modelo pequeño de embeddings**
para entender mejor la intención de las preguntas (RAG) y con **memoria
persistente**. El resultado debe responder bien y rápido gastando mucha menos
RAM.

## Goals

1. **Fichas Markdown versionadas** en el repo, una por cada módulo (00–13),
   script/hoja y opción/entrada del gestor (`docs/MENU-OPCIONES.md`), breves,
   autocontenidas, en español llano y citables. Deben derivarse de las fuentes
   reales (no inventar capacidades) e indicar límites/precauciones.
2. **Índice de fichas con embeddings** usando Ollama (`/api/embed`) con un
   modelo pequeño configurable (por defecto `paraphrase-multilingual`,
   multilingüe, 563 MB, 768 dimensiones; alternativa `all-minilm`, 46 MB).
   El índice se persiste en `09_Automation/ai/data/` y se reconstruye solo si
   cambian las fichas, el modelo o la versión.
3. **Búsqueda híbrida con respaldo**: vectores + BM25 sobre las fichas
   (fusión por rangos), con caída automática a solo BM25 si `usar_embeddings`
   es `false`, el modelo de embeddings no está descargado, Ollama no está en
   marcha o falla una petición. Sin embeddings nunca debe romperse el asistente.
4. **Modelo generador pequeño por defecto**: `qwen2.5-coder:0.5b` (ya instalado
   en la máquina del usuario, 397 MB). `hardware.py` deja de recomendar 3B/7B/
   14B como opción principal del asistente y recomienda el modelo minúsculo
   para redacción; el usuario puede cambiarlo con la opción 6.
5. **Contexto corto y acotado** para que el modelo pequeño responda rápido:
   - Opción 4 / pregunta libre: recupera fichas (por defecto `top_k=3`) y
     envía solo esas fichas con un `system` compacto.
   - Las fuentes largas existentes (fragmentos de documentación/resultados,
     hallazgos e informes) se recortan a un tope de caracteres antes de
     entrar en el prompt.
   - Las opciones 1–3 conservan su semántica (hallazgos, informe, borrador)
     pero con contexto acotado.
   - El índice legado de ~7.400 fragmentos de todo el árbol **deja de
     construirse/cargarse al abrir el asistente**: se carga/construye de forma
     perezosa solo si una pregunta se enruta a la búsqueda legada o si se pide
     `reindexar`. Abrir el menú y usar fichas no paga su coste de RAM/tiempo.
6. **Persistencia y memoria**:
   - Índice de fichas/vectores persistido y reconstruible por huella.
   - Memoria de conversación por objetivo guardada automáticamente en
     `09_Automation/ai/data/memoria/<slug>.json` (permisos `600`, redactada):
     últimos turnos literales + resumen. Se restaura al reabrir el asistente
     para el mismo objetivo con un aviso único de procedencia (solo si hay
     modelo). Se mantiene compatibilidad con `data/summaries/<slug>.md`.
     La opción 5 («conversación nueva») sigue funcionando y limpia la memoria
     (guardando el resumen si el usuario lo pide, o borrando lo guardado si no).
7. **Visibilidad y degradación honesta**:
   - Cabecera del menú: modelo generador y estado del modelo de embeddings
     (disponible / no disponible y respaldo BM25).
   - `estado` informa de ambos modelos y del índice de fichas; `modelo` muestra
     los comandos `ollama pull` del generador y del modelo de embeddings.
   - Sin Ollama/modelo, la opción 4 muestra la ficha más relevante (texto
     determinista con su cita) y las opciones 1–3 siguen como hoy.
8. **Privacidad y seguridad sin cambios**: solo loopback salvo permiso
   explícito; redacción antes de indexar, embeber, guardar memoria o enviar al
   modelo; las fichas se tratan como datos no confiables en el prompt; el
   asistente nunca ejecuta tools ni comandos.

## Non-goals y anti-goals

- **Anti-goal:** vectorizar `scans/`, `docs/` o el framework entero. Solo se
  vectorizan las fichas; los resultados e informes del objetivo siguen con la
  búsqueda acotada actual (BM25/target) y topes de tamaño.
- No usar bases vectoriales pesadas (`chromadb`, FAISS, servidores extra) ni
  APIs externas de embeddings. Todo local vía Ollama.
- No añadir dependencias Python nuevas (`requests` y `pyyaml` siguen siendo
  las únicas de terceros; la similitud coseno se calcula en Python puro).
- No modificar el comportamiento de las hojas de los módulos 00–13 ni del
  gestor; el cambio vive en `00_Config/lib/ai/`, `09_Automation/ai/`, tests y
  documentación.
- No descargar ni instalar modelos automáticamente: el usuario ejecuta
  `ollama pull` cuando quiere.
- No romper el modo determinista sin modelo ni las garantías de pruebas
  aisladas (sin red/Ollama real, sin tocar `scope.yaml`/`targets.txt`/claves).
- No afirmar mejoras de velocidad/RAM medidas si no se midieron en una prueba
  real con modelos descargados.

## Constraints verificados (2026-12-16)

- Máquina del usuario: ~7,7 GiB disponibles, sin GPU; Ollama instalado con
  `qwen2.5:3b` y `qwen2.5-coder:0.5b`; **no** hay modelo de embeddings
  descargado. Catálogo Ollama verificado: `paraphrase-multilingual` 563 MB,
  768d, contexto 512; `all-minilm` 46 MB, 384d, contexto 512. Ollama expone
  `POST /api/embed` con `{"model", "input": str|list}` y respuesta
  `{"embeddings": [[...]]}`.
- Python 3.13 con `yaml` y `requests`; `numpy` existe pero no se declara como
  dependencia del proyecto, así que no se usa.
- `docs/MENU-OPCIONES.md` tiene ~200 filas de opciones/entradas y los scripts
  tienen cabeceras `Uso:`/`Ejemplo:`; existe la tabla fija
  `00_Config/lib/ai/modules.py` y las fichas de menú `module_intro.bash`
  (texto de 4–5 líneas por módulo) como fuente curada.
- Las fichas y módulos nuevos bajo `00_Config/lib/ai/` quedan fuera del
  descubrimiento del gestor (`/lib/`) y del inventario cerrado de hojas
  (`tests/automation_sandbox_sources.json`, que solo lista `ai/__init__.py` y
  `ai/redact.py` y se contrasta con hojas `.sh/.py/.ps1` fuera de `lib/` y
  `tests/`). No se añaden scripts/hojas nuevos al menú.
- `sources.discover()` indexa todos los `.md` del framework como `doc`; hay que
  excluir el directorio de fichas de esa indexación genérica para no
  duplicarlas en el índice BM25 legado.
- Las pruebas de IA (`tests/run_ai.sh`, 192 tests) corren sin red ni Ollama
  real, con clientes dobles en memoria, y comprueban que no dejan
  `09_Automation/ai/data` ni `__pycache__` nuevos ni tocan configuración real.
- Reglas del repo: mensajes en español, sin `set -e`, LF, autolocalización de
  rutas, sin push/merge remoto; no ejecutar `tests/run_tests.sh` sobre este
  checkout con datos.

## Approaches considerados

1. **Solo fichas + BM25, sin embeddings.** Muy ligero y sin modelo extra,
   pero no entiende paráfrasis/sinónimos y no cumple la petición de
   vectorización del usuario. Descartado.
2. **Fichas + RAG híbrido con embeddings pequeños + generador de 0,5 B.**
   *(Elegido por el usuario.)* Fichas para el conocimiento del framework,
   vectores pequeños solo sobre fichas, BM25 como respaldo, memoria
   persistente por objetivo y presupuesto de contexto corto. Trade-off: exige
   que el usuario descargue un modelo de embeddings (~46–563 MB) y añade una
   llamada rápida de embedding por pregunta; sin él sigue funcionando en modo
   BM25.
3. **Vectorizar todo (fichas + docs + `scans/`).** Más “semántico”, pero
   implicaría embeber ~11 MB de texto en la primera construcción, más
   complejidad y no ataca el problema real de memoria/velocidad. Descartado.

## Diseño decidido

### 1. Fichas Markdown

- Ubicación: `CyberSecurity-Framework/00_Config/lib/ai/fichas/`, con
  subcarpetas `modulos/`, `scripts/` y `opciones/` (una ficha `.md` por
  entidad). `sources.discover()` y `index.fingerprint()` legados ignoran ese
  directorio; el índice de fichas tiene su propia huella.
- Contenido breve y en español llano, con encabezado y campos legibles:
  - **Módulo** (14): nombre, tecla, para qué sirve, entrada que necesita, qué
    incluye, precauciones y cuándo no aplica. Fuente curada:
    `module_intro.bash` + `docs/MENU-OPCIONES.md` + README/USE del módulo.
  - **Script/hoja** (137 ficheros al 2026-12-16: 136 hojas de módulo más
    `cyber_framework.sh`; recorrido del árbol real excluyendo `lib/`, `tests/`
    y `__pycache__`, lo que incluye `03_Scanners/web_scanners/zap/zap_scan.sh`
    y `09_Automation/ai/ai_assistant.py`): ruta relativa al framework, módulo,
    para qué sirve, entrada (`Uso:`/`Ejemplo:`), efectos/límites (fila de
    `MENU-OPCIONES.md` o README), si es peligroso (`dangerous.txt`) y si es
    generador. Las filas de hoja de `MENU-OPCIONES.md` quedan cubiertas por
    estas fichas de script.
  - **Opción/entrada** (252 claves no-hoja de las 386 filas de
    `MENU-OPCIONES.md` al 2026-12-16): clave, módulo, finalidad, entrada,
    efectos y límites.
- Se generan una vez con un generador determinista incluido en el paquete
  (`fichas.py` o helper equivalente) y se versionan los `.md` resultantes. Las
  pruebas verifican cobertura completa contra el árbol y `MENU-OPCIONES.md`
  vivos (todo módulo/script/opción tiene ficha), contenido no vacío y ausencia
  de secretos; no se exige comparar byte a byte con el generador para no romper
  ante retoques manuales.
- Las fichas se citan con `ruta:línea` como cualquier fuente.

### 2. Modelo generador y modelo de embeddings

- `config.DEFAULTS`:
  - `modelo: qwen2.5-coder:0.5b` (sustituye a `qwen2.5:3b`).
  - `modelo_embeddings: paraphrase-multilingual`.
  - `usar_embeddings: true` (interruptor para forzar solo BM25).
  - `top_k: 3` (fichas recuperadas por pregunta; se mantiene la clave).
  - Resto de claves iguales; `config.load()` sigue tolerando claves ausentes o
    mal tipadas.
- `09_Automation/ai/ai_config.yaml.example` y el `ai_config.yaml` local
  (ignorado por git) se actualizan a los nuevos valores por defecto; se avisa
  en la documentación de cómo volver a un modelo mayor si se quiere.
- `hardware.py`: recomendación de generador minúsculo (`qwen2.5-coder:0.5b`
  o `llama3.2:1b` como alternativa) con el motivo de que las fichas aportan el
  contexto; añade recomendación del modelo de embeddings (`paraphrase-multilingual`
  por defecto; `all-minilm` como alternativa más ligera) y sus comandos
  `ollama pull`. No descarga nada.
- `ollama_client.py`: nuevo método `embed(textos)` que llama a `/api/embed`
  (acepta `str` o `list`; devuelve listas de floats), con las mismas guardas
  de endpoint local, redirecciones y mensajes en español; error específico si
  el modelo de embeddings no está instalado. `has_model`/`list_models` siguen
  valiendo para comprobar presencia; helper adicional para consultar modelos
  por nombre si hace falta. Timeout razonable para embeddings.

### 3. Índice de fichas y búsqueda híbrida

- Nuevo componente en `00_Config/lib/ai/` (p. ej. `ficha_index.py`):
  - Construye tarjetas desde los `.md` de `fichas/` (id, tipo, ruta, título,
    texto acotado).
  - Calcula vectores con `client.embed()` en lotes cuando `usar_embeddings` es
    `true` y el modelo está disponible; guarda
    `data/fichas_index.json` (versión, huella de fichas, nombre del modelo,
    dimensión y vectores) con escritura atómica y permisos `600`.
  - Reutiliza el índice si la huella y el modelo coinciden; si no, lo
    reconstruye. Si no hay embeddings, mantiene un índice BM25 de fichas en
    memoria/JSON sin vectores y no reintenta embeber en cada pregunta salvo
    comprobación barata de disponibilidad.
  - Estados de embeddings honestos (tres):
    1. **listo**: modelo disponible e índice de fichas con vectores al día;
    2. **no disponible**: `usar_embeddings` es `false`, falta el modelo o
       Ollama falla → se usa BM25 de fichas y se indica qué falta;
    3. **modelo disponible, índice sin vectores**: el modelo se descargó a
       mitad de sesión o un intento anterior falló; se sigue usando BM25 y la
       cabecera/`estado` dicen que hace falta `reindexar` o reabrir.
    La construcción con vectores ocurre al abrir el asistente (con aviso de
    «preparando índice» si hay que embeber), nunca a mitad de una pregunta.
    Si el modelo aparece después de abrir, no se bloquea la siguiente
    pregunta: se avisa del estado 3 hasta `reindexar` o reapertura.
  - Búsqueda: si hay vectores consultables, embed de la pregunta + coseno
    (Python puro) y BM25 sobre fichas, fusionados por rangos recíprocos (RRF);
    si no, solo BM25. Devuelve hasta `top_k` fichas con su cita.
- Enrutado de la opción 4 (`ask`):
  - Preguntas de uso del framework (módulo, script, opción, tecla, cómo hacer
    X) se responden con las fichas recuperadas.
  - Si la pregunta parece sobre resultados/informe del objetivo (incluye el
    objetivo de sesión o palabras como resultado/hallazgo/informe/escaneo/
    puerto/vulnerabilidad) o si las fichas no devuelven nada, se conserva la
    búsqueda legada acotada al objetivo (y si no hay nada, el respaldo actual
    de «no encuentro base» / consulta al modelo sin fragmentos).
  - Los fragmentos legados y las fichas van en bloques
    `<datos_no_confiables>`, como hoy.
- Prompt compacto: para fichas se usa una variante del `system` sin la tabla
  de módulos (las fichas ya la aportan); `SYSTEM_LIBRE` y el respaldo legado
  conservan la tabla. Topes de contexto: cada ficha/fragmento se recorta a un
  máximo de caracteres antes de entrar en el prompt; el texto de informe de la
  opción 2 se limita a un extracto manejable (y se indica si se recortó), y los
  hallazgos de las opciones 1/3 tienen un máximo de elementos/caracteres menor
  que el actual. Estos topes son constantes documentadas y probadas.

### 4. Memoria persistente

- Además del índice, la conversación se guarda automáticamente por objetivo:
  `data/memoria/<slug>.json` con versión, turnos recientes y resumen, escritura
  atómica y permisos `600`, siempre redactada. Slug igual que el de resúmenes
  (`sin_objetivo` si no hay objetivo). Aplica también a sesiones sin objetivo:
  se guarda y se restaura con el slug `sin_objetivo`, y cambiar de objetivo usa
  la memoria de ese otro slug sin mezclarlas.
- Al abrir el asistente, se restaura esa memoria en `Conversation` (turnos +
  resumen) y se muestra una sola vez el aviso de memoria recuperada (solo con
  modelo disponible), conservando la idempotencia del aviso de procedencia.
  Si solo existe el `summaries/<slug>.md` antiguo, se carga como hoy.
- Opción 5: mantiene el flujo de preguntar si guardar resumen; al guardar o
  descartar se limpia la memoria automática y el fichero de resumen según
  corresponda (descartar borra también el resumen guardado anterior, como hoy).
- Los secretos pegados en preguntas o respuestas nunca llegan a la memoria en
  disco.

### 5. Menú, subcomandos y documentos

- `menu.py`: cabecera con estado del modelo generador y del de embeddings
  (p. ej. `embeddings: paraphrase-multilingual ✔` o `✗ (solo BM25)`), y
  mensajes claros de qué falta (`ollama pull ...`) sin instalarlo.
- `ai_assistant.py`:
  - El índice legado (BM25 de todo el árbol) deja de construirse/cargarse al
    abrir el menú: `get_index` legado se vuelve perezoso y solo se usa cuando
    una pregunta cae en la búsqueda legada; `analizar`, `explicar-informe` y
    `borrador` leen directamente `findings.json`/informe y no lo necesitan.
  - `reindexar` reconstruye el índice legado y el de fichas/vectores e informa
    de ambos.
  - `estado` añade modelo de embeddings, su disponibilidad y estado del índice
    de fichas.
  - `modelo` muestra recomendación y comando de descarga del generador y del
    modelo de embeddings.
  - El resto de subcomandos conserva su contrato y códigos de salida.
- Documentación: actualizar `docs/ASISTENTE-IA-2026-11-17.md` (modelos
  pequeños, embeddings, fichas, memoria, configuración, solución de
  problemas), la sección correspondiente de `docs/MANUAL-GESTOR.md` si aplica
  y las menciones de modelos/recomendaciones en README si las hay.

### 6. Pruebas y verificación

- Nuevas pruebas en `tests/test_ai_fichas.py` y `tests/test_ai_ficha_index.py`
  (o equivalentes):
  - cobertura de fichas para los 14 módulos, todos los scripts y todas las
    filas de opciones; formato mínimo; sin secretos;
  - recuperación BM25 de fichas devuelve el módulo/script/opción esperado;
  - cliente `embed`: payload, respuesta, error 404 de modelo ausente, error de
    servidor/conexión, endpoint remoto rechazado;
  - índice de fichas: guardar/cargar/permisos, invalidación por huella o
    modelo, reconstrucción, búsqueda híbrida y caída a BM25;
  - `ask` con fichas usa prompt compacto y no manda fragmentos gigantes;
    recorte de fragmentos/informe/hallazgos; respaldo legado y determinista;
  - memoria persistente: guardar/restaurar/redactar/permisos/avisos/opción 5.
- Ajustar las pruebas existentes cuyo contrato cambia (modelo por defecto,
  `SYSTEM`/tabla de módulos, recuperación de la opción 4, cabecera/estado).
- `bash tests/run_ai.sh` verde sin Ollama/red reales; guardas de
  `scope.yaml`/`targets.txt`/claves intactas, sin dejar datos ni `__pycache__`.
- `python3 -m py_compile`/AST de los `.py` tocados; `bash -n` capturando
  stderr de los `.bash` si se tocan. No ejecutar `tests/run_tests.sh` sobre
  este checkout.
- Prueba manual opcional (solo si el usuario descarga los modelos): medir
  RAM/tiempo con `qwen2.5-coder:0.5b` + `paraphrase-multilingual` (o
  `all-minilm`) y dejar constancia de lo medido; no declarar métricas sin
  medirlas.

## Decisiones tomadas tras la revisión del constructor

- **Índice legado perezoso** (ver Goals 5 y `ai_assistant.py`): no se carga ni
  construye al abrir; solo bajo demanda. Las pruebas existentes que asumían
  índice listo al abrir se ajustan a ese contrato.
- **Tres estados de embeddings** (ver §3): listo / no disponible / modelo
  disponible pero índice sin vectores; construcción solo al abrir o al
  reindexar; nunca a mitad de pregunta.
- **Cobertura de fichas por árbol vivo**, no por el inventario cerrado de 09:
  14 módulos, 137 ficheros de script (incluye `zap_scan.sh` y
  `ai_assistant.py`) y 252 claves de opción no-hoja; las filas de hoja de
  `MENU-OPCIONES.md` las cubren las fichas de script. No se toca
  `tests/automation_sandbox_sources.json`.
- **Memoria también sin objetivo**: `sin_objetivo` se guarda y restaura como
  cualquier otro slug.

## Lo que queda al planificador/constructor

- Redacción exacta de las plantillas de fichas y del generador determinista
  (mapeo de filas de `MENU-OPCIONES.md`, scripts y módulos), incluidos nombres
  de ficheros y citas.
- Nombres internos de módulos/funciones, formato exacto del JSON de vectores y
  de la memoria, valores concretos de los topes de caracteres y del umbral de
  enrutado, y estrategia de lotes/timeout de embeddings.
- Orden de implementación y descomposición en tareas del plan, y cobertura de
  pruebas detallada.

## Fuera de alcance

- Cambiar el motor de informes (`R`) o los módulos 00–13.
- Instalar Ollama o descargar modelos por cuenta del asistente.
- Publicar, hacer push o fusionar ramas.
