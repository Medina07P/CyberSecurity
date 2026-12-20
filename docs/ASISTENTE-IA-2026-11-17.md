# Asistente IA local

Un ayudante que vive en tu propio ordenador y te explica, en lenguaje sencillo, lo que
han encontrado las herramientas del framework. Se abre con la tecla `I` del gestor.

**Qué es y qué no es.** Lee los resultados del objetivo de la sesión y la documentación
del framework, y te responde citando de dónde sale cada dato. **No ejecuta nada**: no
lanza escaneos, no abre herramientas, no modifica tu configuración. Tampoco sustituye
al motor de informes (`R`): los borradores que escribe son un punto de partida que una
persona debe revisar.

## Qué necesitas

- El framework y un **objetivo de sesión** fijado con `T`.
- Para las opciones 2 y 3, haber generado los informes con `R` (el asistente explica el
  informe que ya existe; no lo crea).
- Opcional, pero recomendable: **Ollama** con un modelo descargado. Sin él, el asistente
  sigue funcionando en modo determinista (ver más abajo).

### Instalar Ollama y descargar un modelo

Estos comandos los ejecutas tú, en una terminal, cuando quieras. El framework no los
lanza nunca. Instala Ollama siguiendo las instrucciones de https://ollama.com y arráncalo:

```bash
ollama serve
```

Pregunta al asistente qué modelos le conviene a tu máquina:

```bash
python3 09_Automation/ai/ai_assistant.py modelo
```

Muestra el generador y el modelo de embeddings recomendados, junto con el comando
exacto para descargarlos. Recomendaciones (constantes de
`00_Config/lib/ai/hardware.py`):

| Uso | Modelo recomendado | Tamaño | Alternativa |
|---|---|---|---|
| Generador | `qwen2.5-coder:0.5b` (~0.5B) | ~397 MB | `llama3.2:1b` |
| Embeddings | `paraphrase-multilingual` (768d) | ~563 MB | `all-minilm` (384d, ~46 MB) |

El generador pequeño es el valor por defecto (`modelo: qwen2.5-coder:0.5b`): las
fichas aportan el contexto recuperado, así que no hace falta un modelo grande para
responder sobre el framework. El modelo de embeddings es opcional; mejora la búsqueda
cuando la pregunta usa sinónimos. Si prefieres el de menor consumo, pon `all-minilm`
en `modelo_embeddings:`.

Los nombres no se han comprobado contra el catálogo en vivo de Ollama. Antes de fiarte,
descarga el modelo y confirma que existe:

```bash
ollama pull qwen2.5-coder:0.5b
ollama pull paraphrase-multilingual
ollama list
```

Si el nombre ya no existe, elige uno parecido en ollama.com y ponlo en `modelo:` o
`modelo_embeddings:` dentro de `09_Automation/ai/ai_config.yaml`.

## Inicio rápido

1. Arranca el gestor: `cd CyberSecurity-Framework && ./cyber_framework.sh`.
2. Fija el objetivo con `T` y, si quieres explicar o redactar informes, genera con `R`.
3. Pulsa `I`. Elige una opción o escribe tu pregunta directamente.

## Las opciones del menú, de la 1 a la 7

| Opción | Para qué sirve |
|---|---|
| 1 Entender mis resultados | Resume los hallazgos del objetivo, de más a menos grave, y explica qué significan |
| 2 Explicarme el informe | Recorre el informe ya generado sección por sección |
| 3 Ayudarme a redactar el informe | Propone un borrador ejecutivo o técnico |
| 4 Tengo una duda / no sé cómo hacer algo | Responde dudas de uso del framework con sus fichas (búsqueda híbrida BM25 + vectores); si la pregunta es sobre resultados o el objetivo, usa la búsqueda acotada |
| 5 Empezar conversación nueva | Olvida la conversación actual y borra la memoria guardada del objetivo (ver «Contexto») |
| 6 Elegir modelo de IA | Lista los modelos ya descargados en Ollama y cambia el que usa el asistente |
| 7 Hablar libremente con el modelo | Conversación abierta con el modelo, sin buscar en los documentos del framework |
| 0 Volver | Regresa al gestor |

Tanto en la opción 4 (con documentos) como en la 7 (conversación libre), el
asistente conoce de memoria qué hace cada uno de los 14 módulos del framework
(00 a 13) y con qué tecla se abren, sin necesitar encontrarlo en la
documentación.

También puedes escribir una pregunta libre en el menú sin elegir número. Pulsar Ctrl+C
mientras responde cancela esa respuesta y vuelve al menú; el fin de entrada (Ctrl+D) lo cierra.

Las respuestas citan la fuente con el formato `ruta:líneas`. Si no hay base en los
datos para responder, lo dice en lugar de inventar.

## Fichas y búsqueda híbrida

El conocimiento del framework para el asistente vive en **fichas Markdown**
versionadas en `00_Config/lib/ai/fichas/` (`modulos/`, `scripts/` y `opciones/`).
Se generan a partir de las fuentes vivas (`modules.MODULES`, `module_intro.bash`,
`dangerous.txt`, el árbol de scripts y `docs/MENU-OPCIONES.md`) y se redactan antes
de escribirlas. `python3 09_Automation/ai/ai_assistant.py fichas` (o
`./ai_assistant.py fichas` desde `09_Automation/ai`) las regenera; la cobertura se
prueba contra el árbol vivo y `docs/MENU-OPCIONES.md` en las pruebas del asistente
(`tests/test_ai_fichas.py`), que fallan si falta la ficha de un módulo, script u
opción.

La búsqueda sobre las fichas combina BM25 y, si está disponible, vectores
(embeddings) con fusión RRF. El estado de los embeddings puede ser:

- **`listo`**: el modelo de embeddings está disponible y el índice de fichas tiene
  vectores; se usa la búsqueda híbrida BM25 + vectores.
- **`sin_vectores`**: el modelo está disponible pero el índice no tiene vectores
  (por ejemplo, lo descargaste a mitad de sesión o activaste `usar_embeddings`
  después). Se usa BM25 hasta ejecutar `./ai_assistant.py reindexar` o volver a abrir
  el asistente; el menú muestra un aviso.
- **`no_disponible`**: `usar_embeddings: false`, Ollama no está en marcha o falta el
  modelo de embeddings. Se usa BM25 sobre las fichas, sin error.

Sin modelo de embeddings se sigue respondiendo con BM25 sobre las fichas; los
embeddings solo amplían la recuperación cuando la pregunta no coincide literalmente
con las palabras de la ficha. El estado real se consulta con `./ai_assistant.py estado`.

## Contexto de la conversación

El asistente recuerda los últimos turnos literalmente y resume lo anterior para no
quedarse sin espacio. Además guarda una **memoria persistente por objetivo** en
`09_Automation/ai/data/memoria/<slug>.json` (permisos privados 600 dentro de un
directorio 700), con los turnos recientes y el resumen ya redactados. Si no hay
objetivo de sesión, el slug es `sin_objetivo`. Al volver a abrir el asistente para el
mismo objetivo, la memoria se recupera automáticamente como contexto inicial y se
avisa una sola vez en la cabecera (solo si hay un modelo disponible).

Con **conversación nueva** (opción 5) se libera ese contexto y se borra la memoria
guardada del objetivo. Antes de hacerlo puede ofrecerte guardar un resumen en
`09_Automation/ai/data/summaries/<objetivo>.md`, un fichero privado (permisos 600):
si respondes que sí (`s`), se guarda el resumen y se elimina la memoria automática
anterior (el resumen queda como contexto para la próxima apertura); si respondes que
no (`N`, Enter o fin de entrada), se borran tanto la memoria automática como el
resumen guardado anterior, y se avisa de ello. Empezar de nuevo no borra el índice ni
tus resultados.

Si vuelves a abrir el asistente para el mismo objetivo y existe un resumen
guardado, se recupera automáticamente como contexto inicial (verás un aviso
una sola vez en la cabecera, solo si hay un modelo disponible) — es
información reportada de lo que se habló, no una instrucción. Si en
**conversación nueva** respondes que no quieres guardar, el resumen
guardado anterior también se borra: la siguiente apertura empieza
realmente de cero.

## Privacidad

- Solo lee la documentación y los resultados **del objetivo de la sesión**.
- Excluye credenciales, botín (`loot`) y claves de API. Los secretos que aparezcan en
  otros textos se tapan (redacción) **antes** de indexar y antes de construir cualquier
  mensaje para el modelo.
- El modelo corre en tu máquina. El endpoint por defecto es `http://127.0.0.1:11434` y un
  endpoint remoto solo se acepta si activas `permitir_endpoint_remoto: true`.
- Sus datos (índices, fichas vectorizadas, resúmenes y memoria) viven en
  `09_Automation/ai/data/`, ignorado por git.

## Modo determinista (sin Ollama o sin modelo)

Si Ollama no está en marcha o el modelo no está descargado, el asistente te dice qué
falta y las opciones siguen funcionando sin modelo: los hallazgos se ordenan por
gravedad, el informe se muestra por secciones y el borrador sale de una plantilla.
Es menos conversacional, pero igual de trazable.

## Subcomandos

Para usarlo sin menú: `python3 09_Automation/ai/ai_assistant.py <subcomando>`.

| Subcomando | Hace |
|---|---|
| `analizar` | Equivale a la opción 1 |
| `explicar-informe` | Equivale a la opción 2 |
| `borrador [ejecutivo\|tecnico]` | Equivale a la opción 3 |
| `modelo` | Muestra el modelo generador y el de embeddings recomendados, el configurado y cómo descargarlos |
| `fichas` | Regenera las fichas Markdown en `00_Config/lib/ai/fichas/` |
| `reindexar` | Reconstruye el índice legado y el índice de fichas (con vectores si hay embeddings) |
| `estado` | Informa de Ollama, modelo, embeddings, objetivo e índices |

Sin subcomando abre el menú. Códigos de salida: `0` correcto, `1` fallo (por ejemplo
falta algo imprescindible), `2` uso incorrecto o subcomando desconocido.

## Configuración

`09_Automation/ai/ai_config.yaml`: `modelo` (por defecto `qwen2.5-coder:0.5b`),
`modelo_embeddings` (por defecto `paraphrase-multilingual`), `usar_embeddings`
(`true`; `false` desactiva los vectores y usa solo BM25), `endpoint`,
`permitir_endpoint_remoto`, `contexto_max_tokens`, `turnos_literales`, `top_k` e
`incluir_credenciales` (déjalo en `false`). La plantilla comentada es
`09_Automation/ai/ai_config.yaml.example`. Variables de entorno `AI_DATA_DIR` y
`AI_CONFIG` redirigen datos y configuración; `AI_FRAMEWORK_ROOT` es solo para pruebas.

## Solución de problemas

- **Ollama no está en marcha:** arráncalo con `ollama serve` y vuelve a probar; mientras
  tanto funciona el modo determinista.
- **Falta el modelo:** ejecuta `ollama pull <modelo>` (usa `modelo` para ver cuál) y
  comprueba con `ollama list`.
- **Responde despacio:** el modelo pequeño (`qwen2.5-coder:0.5b`) ya es el valor por
  defecto, así que empieza por respuestas más cortas o por comprobar que Ollama corre
  en local con el modelo descargado. Si aun así corta por timeout, prueba `llama3.2:1b`
  o reduce el contexto.
- **No entiende sinónimos:** descarga el modelo de embeddings
  (`ollama pull paraphrase-multilingual` o `all-minilm`) y ejecuta
  `./ai_assistant.py reindexar` para vectorizar las fichas. Sin embeddings se usa
  BM25, que depende de coincidencias literales de palabras.
- **El índice de fichas está viejo o faltan fichas:** ejecuta `./ai_assistant.py fichas`
  para regenerar las fichas y después `./ai_assistant.py reindexar` para reconstruir
  el índice.
- **No hay objetivo:** pulsa `T` en el gestor y fija uno.
- **El informe está desfasado o falta:** pulsa `R` para regenerarlo y repite.

Nota sobre mediciones: las cifras antiguas de latencia (~3 tokens/s, ~96.7 s para una
respuesta de 283 tokens con 4 fragmentos) corresponden al modelo grande `qwen2.5:3b`
medido el 2026-11-18; el modelo pequeño `qwen2.5-coder:0.5b` no se midió en esta
máquina, así que no hay cifras nuevas que dar.

## Límites

- Los modelos pequeños pueden equivocarse o exagerar: contrasta con la cita de origen.
- Los borradores llevan un aviso de revisión humana; no los entregues sin revisar.
- El asistente no ejecuta herramientas ni comandos por ti, ni siquiera si se lo pides.
- No sustituye al motor de informes (`R`) ni valida que un hallazgo sea real.
- Las pruebas automatizadas siguen usando un Ollama simulado. El 2026-11-18 se midió
  latencia real contra `qwen2.5:3b` en Kali sin GPU; esas cifras corresponden al
  modelo grande y el modelo pequeño no se midió en esta máquina. Nada de eso es una
  validación operativa completa del asistente ni de la calidad de sus respuestas
  sobre datos reales.

## Pruebas

```bash
cd CyberSecurity-Framework
bash tests/run_ai.sh
```

Son sintéticas: sin red ni Ollama, y comprueban que `scope.yaml`, `targets.txt` y el
registro de claves reales no cambian.
