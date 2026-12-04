# Gestor interactivo robusto: entrada, salidas y errores

- **Fecha:** 2026-12-04
- **Estado:** diseño propuesto, pendiente de aprobación
- **Ámbito:** `CyberSecurity-Framework/cyber_framework.sh`, sus bibliotecas de
  `00_Config/lib/` y las pruebas/documentación del gestor.
- **Enfoque elegido:** A — capa común de entrada y errores (ver «Enfoques»),
  alojada en `00_Config/lib/prompt.bash` y no en una biblioteca nueva (decisión
  del 2026-12-04 explicada en 8.1).

## 1. Contexto y problema

`cyber_framework.sh` es el único punto de entrada del framework. Carga 18
bibliotecas, descubre scripts por módulo y ejecuta cualquier hoja con los
parámetros que deduce de su línea `Uso:`. Hoy el manejo de entrada y errores
está repartido entre el gestor y cada menú: hay 73 lecturas interactivas y
varias formas de cancelar, pausar y salir. Esa dispersión produce fallos que el
usuario describió y que se confirmaron en esta sesión:

| # | Síntoma | Evidencia |
|---|---------|-----------|
| 1 | Ctrl+C saca del gestor en vez de cancelar la acción | Prueba en PTY: el proceso termina con señal 2 en el menú principal, en la lista de un módulo y durante una acción. No hay `trap` de SIGINT. |
| 2 | Una tecla pulsada antes de que el prompt esté listo se consume | Prueba en PTY: enviar `05` mientras el menú se dibuja abre el módulo 05 sin que el prompt aparezca. |
| 3 | Un parámetro inválido puede expulsar al usuario | `prompt_for_slots` cancela y vuelve tras 3 intentos; `validate_target` acepta `99` y `a.-b.com` como dominio; un número fuera de rango en «cambiar objetivo» cae en «nuevo objetivo» y puede guardarse. |
| 4 | Salidas y errores inconsistentes | `execute_script` oculta `stderr` de `.ps1`, ignora fallos de `chmod`, puede hacer `exit 1` si no vuelve al directorio; hay doble `pause` en menús; `full_workflow` dice «✔ completado» aunque fallen fases; `quick_report` no avisa si falla el JSON. |
| 5 | Posible fuga de secretos en pantalla | `script_arguments_summary` imprime los argumentos de scripts genéricos; probado con `S3cr3t-Pass`. `ps_exec` ya está oculto, pero la política no es general. |
| 6 | Carga y contadores frágiles | Solo se comprueba `prompt.bash` antes de cargar; los contadores usan `find` con precedencia incorrecta (`-type f` solo aplica al primer `-name`) y recorren datos generados. |

El usuario pidió correcciones y mejoras de automatización centradas en estos
puntos, no rehacer los módulos ni sus herramientas.

## 2. Objetivo

Convertir la interacción del gestor en un flujo predecible: ninguna pulsación
inesperada lanza acciones, Ctrl+C cancela sin cerrar, los errores se explican y
permiten reintentar, los secretos no se muestran y el resultado de cada
ejecución se informa con su estado real. Mantener la interfaz de texto, el
contrato `Uso:`/`Ejemplo:` y el modo «source» que usan las pruebas.

## 3. Goals

1. **Ctrl+C = cancelar, nunca salir.** En el menú principal redibuja; en un
   submenú vuelve al nivel anterior; en un prompt cancela la acción actual. Solo
   `Q`/EOF cierran el gestor.
2. **Ignorar teclas anteriores al prompt.** En terminal real se descarta el
   *type-ahead* justo antes de mostrar cada prompt y cada pausa. En tuberías
   (pruebas) no se descarta nada.
3. **Entrada sin expulsiones.** Un valor inválido explica el motivo y vuelve a
   preguntar; `!` cancela de forma explícita. No hay cancelación automática tras
   tres intentos. Los secretos no se recortan ni se transforman.
4. **Sin fugas en pantalla.** `script_arguments_summary` redacta contraseñas,
   tokens y claves por tipo/nombre de hueco; mantiene el ocultado total de
   `ps_exec` y el resumen especial de Burp.
5. **Estado de ejecución real.** `execute_script` registra y comunica
   `ok`/`fallo`/`cancelado`/`interrumpido`, devuelve el código de la hoja cuando
   se ejecutó y no convierte un fallo en éxito. `full_workflow` resume fases y
   devuelve código distinto de cero si algo falló.
6. **Una sola pausa por acción.** `execute_script` es dueño de la pausa final;
   los menús dejan de añadir pausas redundantes. En secuencias de varias hojas
   se pausa una vez al final.
7. **Errores visibles y accionables.** Nada de `2>/dev/null` en el transporte de
   `.ps1`; mensajes claros si faltan `python3`, `pwsh`, una biblioteca o un
   ejecutable; si no se puede volver al directorio, se usa el del framework en
   vez de salir.
8. **Contadores correctos y baratos.** Contar solo hojas del módulo (mismas que
   lista el menú), excluyendo `lib/`, `tests/` y árboles generados, con caché
   por proceso.
9. **Objetivo validado.** `validate_target` rechaza cadenas solo numéricas que
   no sean IPv4 y etiquetas DNS inválidas; «cambiar objetivo» repregunta en vez
   de caer en otra rama.
10. **Automatizar mejor sin quitar control.** Valores por defecto ya existentes,
    reintento tras error, resumen de rutas de salida y una opción de repetir la
    última hoja no peligrosa volviendo a pedir los datos (nunca reutilizando
    secretos).
11. **Pruebas de terminal real.** Suite PTY para Ctrl+C, *type-ahead* y pausas,
    además de las regresiones existentes con datos sintéticos.
12. **Documentación.** `docs/MANUAL-GESTOR.md` y la nota de `AGENTS.md`
    actualizadas con el nuevo contrato.

## 4. Non-goals

- Cambiar el comportamiento interno de las hojas de los módulos, sus `Uso:` o
  sus herramientas.
- Reescribir la interfaz con `dialog`, `whiptail`, `ncurses` o una TUI nueva.
- Soportar Bash 3/macOS ni Windows/Git Bash como entorno de ejecución del
  gestor. Se exigirá Bash ≥ 4 al arrancar.
- Persistir secretos, historial de valores o telemetría.
- Convertir el gestor en un runner no interactivo (`--yes`, `--target` global).
- Arreglar los pendientes propios de 05/06/07/08/09/10/11 (Task9, revisión
  global de evidencias, integración operacional, etc.).
- Ejecutar escaneos, fuerza bruta, adquisiciones o suites destructivas sobre
  este checkout.

## 5. Anti-goals

Un cambio que consiga «no salir» tragándose errores, ocultando la salida de las
herramientas o dejando de mostrar el código de salida es un fallo, no un
arreglo. También lo es:

- Que Ctrl+C cierre el gestor o deje el terminal sin eco.
- Que una tecla anterior al prompt ejecute un módulo o una hoja.
- Que un valor inválido cancele la acción sin preguntar.
- Que una contraseña aparezca en el resumen, en un log o en el scrollback.
- Que `full_workflow` anuncie éxito con fases fallidas.
- Añadir una dependencia externa o romper el contrato `source` de las pruebas.
- Tocar `scope.yaml`, `targets.txt`, `scans/` o evidencia real durante pruebas.

## 6. Constraints

- **Bash del sistema:** Kali con Bash ≥ 4. Se usarán `mapfile`, `${var^^}` y
  `read -t`, ya presentes en el código actual. Se añadirá una comprobación
  temprana de versión.
- **Contrato de `source`:** `cyber_framework.sh` no debe arrancar `main` cuando
  se carga con `source`; las pruebas extraen funciones concretas
  (`ask_confirm`, `script_arguments_summary`, `execute_script`,
  `run_module_scripts`). Hay que preservar esos límites y las líneas que
  `tests/test_cross_local.py` y `tests/test_cross_consent.py` verifican:
  - `values=$(prompt_for_slots "$rel_path" "$script_path")`
  - `script_arguments_summary "$script_path" "${argv[@]}"`
  - `./"$rel_path" "${argv[@]}"`
  - ausencia de `${argv[*]}` en el despacho.
- **Fragmentos ancla que no se pueden perder** (los verifica por texto
  `tests/automation_menu_inventory.py`): en `change_target`, `sel >= 1`,
  `sel <= ${#lista[@]}`, `entry="${lista[$((sel - 1))]}"`,
  `session_set_target "${entry%%|*}"`, `IFS= read -r nuevo` y
  `session_set_target "$nuevo"`; en `run_module_scripts`, `choice >= 1`,
  `choice <= ${#scripts[@]}`, `local idx=$((choice - 1))` y
  `"${scripts[$idx]}"`; en `main`, `[0-9]) choice="0$choice" ;;` y
  `"") : ;;`. Se puede añadir código alrededor; no se reescriben esas líneas.
- **Código ejecutado aislado:** `tests/cross_module_fixture.py` extrae
  `ask_confirm`, `script_arguments_summary`, `execute_script` y
  `run_module_scripts` y los corre en un shell que solo carga `params.bash`.
  `tests/test_evidence_menu.py` extrae `run_module_scripts` y
  `execute_script` y los corre cargando solo `evidence_menu.bash`. Esas cuatro
  funciones no pueden depender de funciones nuevas sin un interruptor.
- **Cabecera de `tests/run_tests.sh`:** `tests/test_global_http_runtime.py`
  reutiliza literalmente todo lo anterior a `export SESSION_FILE=` (servidor
  HTTP y sus `trap`). Las modificaciones de esa suite van solo por debajo de
  esa línea.
- **Contrato de `prompt.bash`:** la interfaz va a `stderr`; por `stdout` solo
  salen valores, uno por línea. No se puede romper.
- **Pruebas aisladas:** `SESSION_FILE`, `SESSION_SCOPE_FILE`,
  `SESSION_TARGETS_FILE`, `HOME`, `KEYS_FILE` y rutas de IA se sobrescriben en
  las suites. No se ejecutará `tests/run_tests.sh` sobre este checkout (borra
  `scans/` y logs); solo en copia limpia.
- **Fixtures sensibles:** no se modifica `tests/automation_fixture.py` sin
  autorización expresa del controlador (regla de AGENTS.md). Si un cambio de
  firmas obliga a tocar `tests/cross_module_fixture.py`, se hará de forma
  mínima y revisada.
- **Idioma y estilo:** mensajes en español, símbolos Unicode monocromos, sin
  emojis de color; mismas convenciones de cabecera y `Uso:`.
- **Sin red ni sudo:** las pruebas nuevas no envían tráfico ni escalan
  privilegios.

## 7. Enfoques considerados

### A. Capa común de entrada y errores (elegida)

Una sección nueva de `00_Config/lib/prompt.bash` con lectura, pausa,
confirmación, descarte de *type-ahead*, `trap` de SIGINT y códigos de retorno
uniformes. Se migran el gestor y las lecturas interactivas de los menús. La
lógica de cada menú y su texto se conservan.

- **Ventaja:** ataca la raíz; un menú nuevo hereda el comportamiento correcto.
- **Coste:** toca ~10 archivos; hay que migrar con cuidado y probar.
- **Riesgo:** el `trap` y el descarte de entrada pueden interferir con las
  tuberías de prueba; se mitiga con `[[ -t 0 ]]` y pruebas PTY.
- **Ubicación:** el diseño inicial la ponía en un `ui_input.bash` aparte. Se
  descarta porque los inventarios cerrados de `tests/` copian y verifican una
  lista fija de bibliotecas; `prompt.bash` ya está en esa lista.

### B. Parche mínimo solo en `cyber_framework.sh`

`trap` de INT, descarte de *type-ahead*, `validate_target`, `full_workflow` y
contadores. Rápido y de bajo riesgo, pero deja los menús y `prompt.bash` con sus
propias lecturas; el fallo reaparece al añadir una opción.

### C. Reescribir con `dialog`/`whiptail`

Entrada robusta y menús más «bonitos», pero añade dependencia, cambia la
estética, rompe las pruebas de navegación y no aporta al problema real.

**Decisión:** A. El repositorio ya organiza el gestor en bibliotecas y las
pruebas cargan funciones; centralizar es coherente y evita regresiones futuras.

## 8. Diseño

### 8.1 Capa de entrada dentro de `00_Config/lib/prompt.bash`

**Dónde vive y por qué.** El diseño inicial proponía una biblioteca nueva
`ui_input.bash`. Se descarta: `tests/automation_fixture.py` y
`tests/automation_sandbox_sources.json` mantienen inventarios cerrados de las
bibliotecas que el gestor carga, y un `source` nuevo los rompe (haría falta
autorización expresa y editar fixtures que congelan el código). `prompt.bash`
ya está en todos esos inventarios, ya se carga antes que los menús y ya es la
biblioteca de interacción; la capa se añade ahí en una sección delimitada
(`# ─── Capa de entrada ───`). No se crea ningún fichero y no se modifica
ningún fixture cerrado.

API mínima, sin dependencias externas y sin colores propios (los prompts los
construye el llamador):

| Función | Contrato |
|---|---|
| `ui_install_int_trap` | Instala `trap` de INT: marca `UI_INTERRUPTED=1`, imprime un salto de línea y restaura el eco si estaba desactivado. Solo se llama desde `main`. |
| `ui_reset_interrupt` | Pone `UI_INTERRUPTED=0`. |
| `ui_interrupted` | Devuelve 0 si hay interrupción pendiente. |
| `ui_flush_typeahead` | Si `stdin` es un TTY, consume bytes pendientes con `read -t 0.01 -n 1` en bucle. Si no es TTY, no hace nada. |
| `ui_read_line <var> [--secret]` | Descarta *type-ahead* antes de leer (el prompt ya se imprimió), lee una línea literal, sin recortar. Devuelve `0` línea, `1` EOF, `130` interrumpido. Con `--secret` usa `read -s` y emite un salto de línea a `stderr`. |
| `ui_ask <var> <prompt> [--secret]` | Descarta *type-ahead*, imprime el prompt completo a `stderr` y lee como `ui_read_line`. Es la forma preferida para no olvidar el descarte. |
| `ui_pause [texto]` | Descarta *type-ahead*, imprime «Presiona Enter para continuar...» (o el texto) y espera una línea. Devuelve `0`, `1` EOF o `130`. |
| `ui_confirm <pregunta> [--defecto-no]` | Descarta *type-ahead*, imprime `(s/N)`, lee; `0` sí, `1` no/EOF, `130` interrumpido. Mantiene la semántica actual de `ask_confirm`. |

Reglas:

- Ninguna función de la biblioteca llama a `exit`; solo devuelve códigos.
- `ui_ask` imprime el prompt después del descarte, para que una tecla pulsada
  mientras se dibujaba el menú no se convierta en respuesta.
- Los prompts con formato dinámico se construyen antes de llamar a `ui_ask`
  (por ejemplo, `default` entre corchetes); `ui_ask` no interpreta colores.
- `ui_read_line` usa el nombre de variable recibido (`IFS= read -r "$var"`), no
  `nameref`, para mantener compatibilidad con Bash 4.0.
- Si `read -s` se interrumpe, se ejecuta `stty echo 2>/dev/null` cuando hay TTY.
- **Interruptor de capacidad.** La sección termina con `UI_READY=1`. Las cuatro
  funciones que las pruebas ejecutan aisladas (`ask_confirm`,
  `script_arguments_summary`, `execute_script`, `run_module_scripts`) nunca
  llaman a `ui_*` a ciegas: usan `[[ ${UI_READY:-0} == 1 ]] && ui_…`. En el
  gestor real `UI_READY` vale 1; en los shells sintéticos de las fixtures no
  existe y la llamada se omite sin error, sin tocar un solo fixture.
- **Ctrl+C dentro de `$( )`.** Un subshell creado por `values=$(…)` no hereda
  el `trap` y muere con SIGINT, así que el padre recibe `130`. Ese `130` se
  clasifica como *interrumpido*, nunca como «Entrada cerrada» (que es el `2`
  de EOF). El `trap` del padre cubre solo las lecturas de su propio shell.

### 8.2 Modelo de interrupción y EOF

- `main()` instala el `trap` una vez. Las funciones no lo reinstalan.
- `read` interrumpido devuelve `130`; el llamador decide:
  - **Menú principal:** limpia la bandera y redibuja.
  - **Lista de módulo / submenú:** limpia la bandera y vuelve al nivel anterior.
  - **Prompt o acción:** limpia la bandera, imprime «Cancelado» y vuelve al menú
    que lo invocó.
  - **Hoja en ejecución:** el hijo recibe SIGINT y termina; el gestor imprime
    «Interrumpido por el usuario» (sin pausa adicional), conserva los artefactos
    parciales y vuelve al menú. No borra nada.
- EOF (`read` devuelve `1`) conserva la semántica actual: en el menú principal
  sale con 0; en un submenú vuelve al padre; en un prompt cancela la acción.
- Si SIGINT llega mientras corre un comando que no es `read` (por ejemplo
  `find`), el `trap` deja la bandera; el bucle comprueba `ui_interrupted` antes
  de leer o ejecutar y actúa como cancelación.

### 8.3 Descarte de *type-ahead*

`ui_flush_typeahead` se llama justo antes de imprimir cada prompt y cada pausa.
En terminal real consume lo que el usuario hubiera tecleado mientras se
dibujaba el menú o corría la hoja. En tuberías no consume nada, así que
`run_smoke.sh`, `run_e2e.sh` y las fixtures siguen funcionando.

No se descarta después de imprimir el prompt: una tecla escrita al ver el
prompt sí cuenta. El coste es un timeout máximo de 10 ms por prompt.

### 8.4 Migración de lecturas

Se migran solo las **lecturas interactivas de stdin**. Los bucles que leen
ficheros (`session.bash`, `report_profile.bash`, `phase_status.bash`, parsers)
se quedan como están.

| Archivo | Cambio |
|---|---|
| `cyber_framework.sh` | `pause` y `ask_confirm` delegan en `ui_pause`/`ui_confirm` **bajo el interruptor `UI_READY`** (un stub de `pause` o un shell sin `prompt.bash` sigue funcionando); `change_target`, `quick_report`, `keys_menu`, `dependencies_menu` y `main` usan `ui_ask`; `run_module_scripts` conserva su `IFS= read -r nuevo` y solo añade el descarte previo si `UI_READY` está activo; `main` instala el `trap` y comprueba versión/bibliotecas. |
| `00_Config/lib/prompt.bash` | `prompt_for_slots`, `_prompt_stable_tool` y `_prompt_read_literal` usan `ui_ask`/`ui_read_line`; se mantiene el contrato stdout/stderr. |
| `scanners_menu.bash`, `enumeration_menu.bash`, `exploitation_menu.bash`, `postexploitation_menu.bash`, `wireless_menu.bash` | Lecturas de opción y de datos con `ui_ask`; contraseña de `ps_exec` con `--secret`. |
| `forensics_menu.bash`, `evidence_menu.bash` | `forensics_read`/`evidence_read` delegan en `ui_read_line`; conservan sus validaciones. |
| `dependencies.bash`, `dependencies_models.bash` | Confirmaciones y respuestas con `ui_confirm`/`ui_read_line`. |
| `ai_menu.bash` | Si lee opciones, usa `ui_ask`. |
| Bibliotecas con `exit 1` en funciones interactivas | Se sustituye por `return 1`; `exit` queda reservado a `main` y a scripts externos. |

Orden de carga en `cyber_framework.sh`: `prompt.bash` (que ya incluye la capa
de entrada) antes de los menús, como hoy. Se comprueba la existencia y carga de
cada biblioteca requerida; si falta o no define sus funciones clave
(`params_slots`, `session_target`, `prompt_for_slots`, `ui_read_line`), se
muestra un error claro y se sale con 1.

### 8.5 Prompts, validación y secretos

- **Recorte:** se recortan espacios al principio y al final solo en tipos no
  secretos (`TEXTO`, `FICHERO`, `URL`, `IP`, `DOMINIO`, `PUERTO`, `USUARIO`,
  `INTERFAZ`). `CONTRASENA` y `COMANDO` se conservan literalmente.
- **Guion inicial:** se sigue rechazando un valor que empieza por `-` en tipos
  no secretos, para no convertirlo en una opción de la herramienta; en
  `CONTRASENA` y `COMANDO` se permite. El mensaje explica el motivo.
- **Cancelación explícita:** `!` cancela en cualquier hueco. Tras un valor
  inválido se explica el error y se vuelve a preguntar; tras tres errores se
  añade «Escribe ! para cancelar» y se sigue preguntando. No se abandona la
  acción automáticamente.
- **Validación por tipo:** se mantiene la de `PUERTO`; `DOMINIO` valida sus
  etiquetas y `URL` exige esquema `http`/`https` sin espacios. **El tipo `IP`
  no se vuelve IPv4 estricto:** `params_type_of` mapea `IP`, `HOST`, `TARGET`,
  `RHOST` y `LHOST` al mismo tipo, y muchas hojas aceptan un dominio ahí
  (`<TARGET>` en Nmap, `<HOST>` en enumeración). Se queda como «IPv4 o nombre
  de host válido»; la IPv4 estricta se aplica solo al objetivo de sesión
  (`validate_target`, 8.10). `<red>`, `<IP/RANGO>` y similares siguen siendo
  `TEXTO`.
- **Contraseñas:** no se muestran, no se recortan y no se incluyen en el
  resumen. `prompt_for_slots` no imprime el valor en ningún mensaje de error.
  Los valores por defecto que se derivan de `Ejemplo:` no se aplican **ni se
  muestran** en un hueco `CONTRASENA`: un ejemplo de contraseña en la línea
  `Uso:` acabaría en pantalla y en el historial de la terminal.

### 8.6 Redacción en `script_arguments_summary`

- `ps_exec.sh`: se mantiene el ocultado total (credenciales).
- `burp_launcher.sh`: se mantiene el resumen actual sin ruta/query.
- Resto: se leen los huecos de `params_slots`; se redacta la posición
  correspondiente si el tipo es `CONTRASENA` o el nombre coincide con
  `PASS`, `PASSWORD`, `PASSWD`, `CONTRASENA`, `CONTRASEÑA`, `CLAVE`, `TOKEN`,
  `API_KEY`, `SECRET`. Se muestra `[oculto]`.
- En argumentos `--prepared`, la única credencial conocida es `ps_exec`; si en
  el futuro otro menú prepara un secreto, deberá marcar la posición o ampliar
  esta política. Se documenta en el propio código.
- Se redactan también valores de query con nombres sensibles (`token`,
  `password`, `key`, `secret`) en huecos de tipo `URL`, para que un resumen no
  publique una credencial de una URL capturada.

### 8.7 Ejecución y estado

`execute_script` conserva su firma y sus líneas de despacho, pero añade estado:

- Variables globales: `UI_LAST_STATUS` (`ok`, `fail`, `cancel`, `eof`,
  `interrupt`, `skip`), `UI_LAST_RC`, `UI_LAST_SCRIPT`, `UI_LAST_KIND`.
- Retorno: código de la hoja cuando se ejecutó; `0` en cancelación/EOF/skip
  (compatibilidad con `run_e2e`); `130` si se interrumpió.
- Antes de ejecutar, crea un fichero marcador temporal. Después, si se ejecutó,
  busca archivos nuevos o modificados bajo `scans/` y el directorio del módulo
  (`find -newer`), y muestra hasta 20 rutas. No falla si no hay permisos.
- Imprime una línea de resultado: `✔ completado (rc=0)`, `✖ falló (rc=N)`,
  `⚠ interrumpido`, `Cancelado`. No llama a `exit` si no puede volver al
  directorio: usa `FRAMEWORK_DIR`.
- Transporte:
  - `.py`: `python3` y, si no, `python`; si no hay ninguno, error claro y
    retorno 127.
  - `.ps1`: `pwsh` y, si no, `powershell.exe`; sin `2>/dev/null`; si no hay
    ninguno, error claro y retorno 127.
  - `.sh`: si no es ejecutable, intenta `chmod +x`; si falla, error claro y
    retorno 126.
- **Rutas 08/10.** `evidence_execute_script` y `forensics_execute_script` se
  invocan antes del código genérico. También fijan `UI_LAST_STATUS`,
  `UI_LAST_RC` y `UI_LAST_SCRIPT` antes de retornar, para que `full_workflow`
  no los cuente como éxito por defecto. Son asignaciones de variables: no
  añaden llamadas nuevas y no rompen sus fixtures.
- Pausa: exactamente una por acción. En secuencias que ejecutan varias hojas
  seguidas se usa una opción interna `--no-pause` y se pausa una vez al final.
  Los menús dejan de añadir `pause` después de `execute_script`.
- Interrupción: no se añade pausa; se vuelve al menú y se conserva lo parcial.

### 8.8 `full_workflow`

- Ejecuta las fases existentes en el mismo orden.
- Para cada fase consulta `UI_LAST_STATUS`; guarda `ok`/`fail`/`skip`/`cancel`.
- **Cancelar, interrumpir y fallar no son lo mismo.** `fail` (la hoja devolvió
  rc≠0) pregunta «¿Continuar con la siguiente fase? (s/N)», con `N` por
  defecto, y si se dice que no se detiene el flujo conservando lo ejecutado.
  `cancel` (el usuario pulsó `!` o respondió que no en un prompt) y `eof`
  cuentan como *omitidas* y **detienen** el flujo sin preguntar: no ha habido
  fallo técnico, pero tampoco se sigue adelante. `interrupt` (Ctrl+C) detiene
  el flujo sin preguntar y se resume como interrumpido.
- **Código de salida:** 0 solo si todas las fases terminaron en `ok`; 1 si hubo
  algún `fail`, o si el flujo se detuvo por `cancel`, `eof` o `interrupt` antes
  de completar todas las fases.
- Al final imprime un resumen: `N OK · M fallidas · K omitidas` (y, si aplica,
  `interrumpido en <fase>`). Nunca imprime «✔ Flujo de auditoría completado» si
  algo falló o el flujo se detuvo antes de tiempo.
- `run_recon_phase` devuelve y registra su estado igual que `execute_script`.

### 8.9 Contadores y arranque

- `count_scripts` usa paréntesis: `find "$1" -type f \( -name '*.sh' -o -name
  '*.py' -o -name '*.ps1' \)` y excluye `*/lib/*`, `*/tests/*`, `*/scans/*` y
  los árboles generados del módulo (resultados, evidencia, capturas, loot,
  informes, dns, dominios, etc.).
- Se comparte la misma noción de «hoja listada» que `run_module_scripts` para
  que el número coincida con la lista; si no es posible sin refactorizar, se
  documenta la exclusión y se prueba con fixtures.
- `count_files` usa la misma lista de exclusiones y no sigue enlaces.
- El cálculo se cachea por proceso; se invalida al pulsar `R` (recargar) o tras
  ejecutar una hoja que pueda escribir resultados. Si no hay caché, el menú
  sigue funcionando.
- Al arrancar se comprueba `BASH_VERSINFO[0] >= 4` y se cargan las bibliotecas
  requeridas con mensajes claros. Si `python3` falta, las funciones que lo usan
  muestran un aviso y el resto del menú sigue operativo.

### 8.10 Validación del objetivo

- `validate_target`:
  - IPv4 estricta (0–255, sin ceros ambiguos).
  - Dominio: longitud total ≤ 253; etiquetas de 1–63; sin etiquetas vacías; sin
    guion al principio o al final; se conserva la allowlist actual de
    caracteres (`A-Z a-z 0-9 . _ -`) para no romper objetivos existentes.
  - Rechaza cadenas solo numéricas que no sean IPv4 (`99`, `999`).
- `change_target`: si hay lista, acepta `1..N`, `0` o Enter para escribir otro,
  `!` para cancelar; un número fuera de rango o una opción desconocida muestra
  el error y vuelve a preguntar, sin caer en «nuevo objetivo». El objetivo
  nuevo se valida en bucle hasta que sea correcto o se cancele.

### 8.11 Informe rápido, claves y dependencias

- `quick_report`: comprueba `python3`; captura el error del parser JSON y
  muestra el mensaje y el código del motor; no deja la pantalla vacía. Si
  `report_profile_set` falla, avisa. `xdg-open` solo se intenta si hay entorno
  gráfico; si no, muestra la ruta.
- `keys_helper`/`keys_resumen_line`: si no hay `python3`, aviso claro y el menú
  sigue navegable; nunca imprimen valores de claves.
- `dependencies_menu`: comprueba que la función de instalación existe antes de
  invocarla; los fallos de `apt`/descarga se muestran y no se convierten en
  éxito.

### 8.12 Mejoras de automatización incluidas

1. **Reintento sin salir:** los errores de validación repreguntan; `!` cancela.
2. **Resumen de salidas:** tras ejecutar, se listan hasta 20 archivos nuevos o
   modificados en `scans/` y en el módulo, además del estado y el código.
3. **Repetir la última hoja:** en la lista genérica de un módulo, si
   `UI_LAST_SCRIPT` existe y la hoja no es peligrosa ni maneja secretos, una
   opción `E` vuelve a ejecutarla **repitiendo los prompts** (nunca reutiliza
   valores ni secretos). Si es peligrosa o preparada, `E` no aparece.
4. **Defectos ya existentes:** objetivo de sesión, `Ejemplo:` y
   `http://<objetivo>` se siguen proponiendo como hoy; no se añaden fuentes
   nuevas de valores por defecto.

### 8.13 Pruebas

- **Nueva `tests/run_manager_ui.sh`** (Bash + `python3` estándar, PTY):
  1. Ctrl+C en el menú principal: el proceso sigue vivo, redibuja y `Q` sale 0.
  2. Ctrl+C en la lista de un módulo: vuelve al menú principal sin morir.
  3. *Type-ahead*: enviar `05` antes de que aparezca el prompt no abre el módulo
     05; después, `Q` sale limpio.
  4. Pausa: una tecla enviada durante la ejecución no salta la pausa.
  5. Entrada inválida tres veces: no expulsa; `!` cancela y vuelve a la lista.
  6. Secreto: un hueco `CONTRASENA` (o `ps_exec`) no aparece en stdout/stderr ni
     en el resumen.
  7. `validate_target`: rechaza `99` y `a.-b.com`; acepta IPv4 y dominios
     válidos.
  8. `full_workflow` con stubs que fallan: resumen con fallo y retorno 1; no
     imprime «✔ completado».
  9. Contadores: con un árbol generado de fixture, el número no incluye
     `lib/`, `tests/` ni resultados.
  10. Arranque sin una biblioteca requerida: error claro y salida 1 (copia
      temporal).
- **Extender `tests/run_smoke.sh`:** navegación, `?`, opción inválida, `K`, `D`,
  `I`, sin cambios de comportamiento; comprobar que una entrada en blanco no
  rompe.
- **Extender `tests/run_e2e.sh`:** EOF/cancelación siguen sin ejecutar; el
  valor tecleado llega limpio; el resumen no imprime secretos.
- **Actualizar `tests/run_tests.sh`:** el caso «puerto inválido 3 veces devuelve
  1» pasa a probar la cancelación explícita con `!` (o el nuevo contrato); el
  resto de asserts de `prompt_for_slots` se conserva.
- **No se toca ningún fixture cerrado:** ni `tests/automation_fixture.py`, ni
  `tests/automation_sandbox_sources.json`, ni `tests/cross_module_fixture.py`,
  ni `tests/test_evidence_menu.py`. El interruptor `UI_READY` es lo que lo
  permite; si una tarea descubre que necesita editarlos, se para y se pide
  autorización en vez de improvisar.
- Todas las pruebas usan sesión/HOME/claves temporales y no ejecutan hojas
  reales ni red.

### 8.14 Documentación

- `docs/MANUAL-GESTOR.md`: Ctrl+C, `!`, *type-ahead*, resultados, resumen de
  salidas, `E`, comprobación de Bash y bibliotecas.
- `docs/MENU-OPCIONES.md`: nueva fila `lista.E` (repetir la última hoja),
  porque `tests/automation_menu_inventory.py` deriva las filas del propio
  código y `test_every_leaf_explained` exige que la tabla las explique todas.
  No se toca ningún inventario de pruebas: la fila se deriva sola.
- `AGENTS.md`: nota de cierre al integrar (decisiones y suites ejecutadas).
- Este spec y su plan en `docs/superpowers/`.

## 9. Fases de implementación

1. **Núcleo:** sección de entrada en `prompt.bash` (con `UI_READY`), `trap`,
   descarte de *type-ahead*, códigos de retorno, comprobación de
   Bash/bibliotecas, pruebas unitarias/PTY básicas.
2. **Migración:** `cyber_framework.sh`, `prompt.bash` y menús; pausa única;
   eliminar `pause` redundantes; pruebas de navegación.
3. **Validación y secretos:** `validate_target`, `change_target`, recorte,
   `!`, redacción y pruebas de fuga.
4. **Ejecución y flujo:** estado de `execute_script`, transporte `.py`/`.ps1`,
   resumen de salidas, `full_workflow`, contadores/caché, `quick_report`,
   claves/dependencias.
5. **Automatización y cierre:** opción `E`, documentación, regresiones seguras y
   revisión final.

Cada fase debe dejar el gestor arrancable y las pruebas de fases anteriores en
verde; no se acumulan cambios rotos.

## 10. Criterios de aceptación

- Ctrl+C en menú principal, submenú y prompt no termina el proceso; el
  comportamiento es el definido en 8.2.
- Una tecla enviada antes del prompt no abre módulos ni ejecuta hojas.
- Tres valores inválidos no expulsan; `!` cancela y vuelve al menú.
- Un secreto no aparece en stdout, stderr, resumen ni log de la sesión.
- `validate_target` rechaza `99`, `999` y `a.-b.com`; acepta `192.168.1.10` y
  `example.com`.
- `full_workflow` con una fase fallida devuelve 1 y muestra el resumen; no
  anuncia éxito.
- Los contadores no incluyen `lib/`, `tests/` ni árboles generados y no cambian
  entre redibujados sin cambios.
- `bash -n` de todos los `.sh`/`.bash` modificados sin errores; sin emojis
  nuevos.
- `tests/run_manager_ui.sh`, `run_smoke.sh`, `run_e2e.sh`,
  `run_config_menu.sh` y las suites seguras que toque el cambio pasan con datos
  sintéticos. `run_tests.sh` solo en copia limpia.
- `scope.yaml`, `targets.txt`, `scans/` y evidencia real intactos.

## 11. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| El `trap` de INT impide que Ctrl+C mate una hoja colgada | El hijo sigue recibiendo SIGINT; el gestor solo gestiona su retorno. Se prueba con un hijo que duerme y otro que ignora INT. |
| `read -t 0.01` no está disponible o se comporta distinto | Comprobación de Bash ≥ 4; si `read -t` falla, se desactiva el descarte con un aviso y se conserva el resto. |
| El descarte se come una entrada legítima | Solo se ejecuta antes de imprimir el prompt y solo con `[[ -t 0 ]]`; las tuberías no se tocan. |
| Cambiar el retorno de `execute_script` rompe pruebas | Se conserva 0 en cancelación/EOF; el estado real va en `UI_LAST_*`; se actualizan solo los asserts afectados. |
| `full_workflow` para en la primera fase fallida y cambia el flujo actual | Se documenta y se ofrece continuar explícitamente; el valor por defecto es no seguir. |
| Los fixtures extraen funciones por texto y las líneas cambian | Se preservan las líneas ancla; si no es posible, se actualiza el fixture en una tarea revisada. |
| Las pruebas PTY son frágiles | Timeouts, limpieza de procesos, `TERM=xterm`, sin depender de tiempos exactos; se ejecutan en CI/local con `python3`. |
| Los contadores cambian números visibles | No hay asserts de cifras exactas; se prueba con fixtures y se documenta la exclusión. |
| Secretos en `argv` visibles con `ps` | Fuera de alcance (comportamiento actual); se documenta y no se empeora. |

## 12. Decisiones tomadas (revisables)

- La capa de entrada vive en `prompt.bash` (sección delimitada), no en una
  biblioteca nueva: los inventarios cerrados de pruebas no se tocan.
- `UI_READY=1` actúa de interruptor: las funciones que las pruebas extraen no
  llaman a `ui_*` cuando no está cargado.
- Tipo `IP` = «IPv4 o nombre de host»; la IPv4 estricta se aplica solo al
  objetivo de sesión (`validate_target`).
- Ctrl+C durante `$(prompt_for_slots …)` llega como `130` y se trata como
  *interrumpido*, no como «Entrada cerrada».
- Descarte de *type-ahead* solo en TTY, antes de imprimir el prompt.
- Ctrl+C: menú principal redibuja; submenú sube un nivel; prompt/acción cancela.
- EOF conserva la semántica actual.
- `!` es el cancelador universal de huecos; tras tres errores se sigue
  preguntando, no se abandona.
- `CONTRASENA` y `COMANDO` no se recortan y permiten guion inicial.
- `execute_script` devuelve el rc de la hoja cuando ejecuta y 0 en
  cancelación/EOF; el estado va en `UI_LAST_*`.
- Una pausa por acción; `--no-pause` para secuencias.
- Contadores basados en hojas listadas, con caché.
- Pruebas PTY con Python estándar, sin `expect`.
- `full_workflow` para por defecto ante un fallo y pide confirmación para seguir.
- La opción `E` (repetir) no reutiliza secretos ni se ofrece para hojas
  peligrosas.

## 13. Lo que queda al builder

- Redacción exacta de los mensajes nuevos y su formato (sin cambiar el sentido).
- Reparto fino de funciones dentro de la sección de entrada de `prompt.bash` y
  nombres internos.
- Implementación de la caché de contadores (TTL o invalidación por eventos).
- Formato y límite del resumen de archivos de salida.
- Detalle de la opción `E` si alguna hoja no encaja en «no peligrosa/no secreta».
- Elección de los casos PTY concretos y tolerancias de tiempo.
- Actualización mínima de fixtures si alguna línea ancla cambia.
- Orden exacto de las tareas dentro de cada fase.
