# Gestor interactivo robusto: plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Que el gestor no se cierre con Ctrl+C, no ejecute nada por una tecla pulsada antes del prompt, no expulse al usuario por un dato inválido, no muestre secretos y comunique el estado real de cada ejecución.

**Architecture:** Una sección nueva «Capa de entrada» al final de `00_Config/lib/prompt.bash` (funciones `ui_*` y `UI_READY=1`). El gestor y los menús migran sus lecturas interactivas a esa capa; las cuatro funciones que las pruebas extraen y ejecutan aisladas conservan su forma y solo llaman a `ui_*` si `UI_READY` vale 1. No se crea ningún fichero de biblioteca nuevo ni se edita ningún fixture cerrado.

**Tech Stack:** Bash ≥ 4, `read -r`/`read -s`/`read -t`, `trap` de SIGINT, Python 3 estándar (`unittest`, `pty`) para las pruebas, `find -newer` para el resumen de salidas.

**Spec:** `docs/superpowers/specs/2026-12-04-gestor-entrada-errores-design.md`

## Global Constraints

- Bash ≥ 4; se comprueba `BASH_VERSINFO[0]` al arrancar. Sin dependencias nuevas.
- Todos los `.sh`/`.bash` en LF. `bash -n` con stderr vacío en cada fichero tocado.
- Mensajes en español, símbolos Unicode monocromos (`✔ ✖ ⚠ ● ▪ ⚙ ◎ ℹ`), sin emojis de color.
- `prompt.bash` mantiene su contrato: interfaz por `stderr`, valores por `stdout` uno por línea.
- No se editan `tests/automation_fixture.py`, `tests/automation_sandbox_sources.json`, `tests/cross_module_fixture.py` ni `tests/test_evidence_menu.py`.
- No se tocan `00_Config/scope.yaml`, `00_Config/targets.txt`, `00_Config/.session`, `scans/` ni evidencia real.
- Las pruebas usan `SESSION_FILE`, `SESSION_SCOPE_FILE`, `SESSION_TARGETS_FILE`, `HOME` y `KEYS_FILE` temporales; nunca red, sudo ni hojas reales.
- `tests/run_tests.sh` solo se ejecuta en copia limpia; su cabecera (todo lo anterior a `export SESSION_FILE=`) no se modifica porque `tests/test_global_http_runtime.py` la reutiliza.
- Un commit por tarea, en `develop`, sin push.

## Review Focus

1. **stdin cerrado (EOF) durante una pausa:** debe devolver 1 y volver al menú, no quedarse en bucle.
2. **Sin `TERM` o con `stdout` redirigido a fichero:** los `ui_*` no deben fallar ni colgarse.
3. **Entrada muy larga (10 000 caracteres) o bytes no UTF-8:** no debe truncarse ni corromperse.
4. **Ctrl+C durante un comando externo (`find`, `sleep`), no durante `read`:** no debe dejar la bandera pegada ni matar el gestor.
5. **`scans/` ausente o sin permisos al resumir salidas:** no debe fallar ni inventar rutas.

---

### Task 1: Capa de entrada en `prompt.bash`

**Files:**
- Modify: `CyberSecurity-Framework/00_Config/lib/prompt.bash` (añadir sección al final, después de `prompt_for_slots`, línea 304)
- Create: `CyberSecurity-Framework/tests/test_manager_ui_input.py`
- Create: `CyberSecurity-Framework/tests/run_manager_ui.sh`

**Interfaces:**
- Consumes: nada.
- Produces:
  - `UI_READY=1` (variable global, al final de la sección)
  - `ui_install_int_trap()` → sin salida; instala `trap '…' INT`, inicializa `UI_INTERRUPTED=0`
  - `ui_reset_interrupt()` → `UI_INTERRUPTED=0`
  - `ui_interrupted()` → 0 si `UI_INTERRUPTED` no vacío y ≠ 0
  - `ui_flush_typeahead()` → siempre 0; si `[[ -t 0 ]]`, consume bytes con `read -t 0.01 -n 1` en bucle hasta que falle
  - `ui_read_line <var> [--secret] [--no-flush]` → 0 línea leída, 1 EOF, 130 interrumpido
  - `ui_ask <var> <prompt> [--secret]` → igual, imprimiendo `<prompt>` a `stderr` después del descarte
  - `ui_pause [texto]` → 0, 1 EOF, 130; texto por defecto `Presiona Enter para continuar...`
  - `ui_confirm <pregunta> [--defecto-no]` → 0 sí, 1 no/EOF, 130

- [ ] **Step 1: Escribir la prueba que falla**

`tests/test_manager_ui_input.py`, con `unittest` y un helper que ejecuta `/bin/bash -c` con `input=`:

```python
FW = Path(__file__).resolve().parents[1]

def run(body, stdin='', env_extra=None):
    script = f'source "{FW}/00_Config/lib/prompt.bash" || exit 91\n' + body
    env = {**os.environ, 'TERM': 'xterm'}
    if env_extra: env.update(env_extra)
    return subprocess.run(['/bin/bash', '-c', script], input=stdin,
                          text=True, capture_output=True, env=env, timeout=10)
```

Casos (nombres exactos):

- `test_ui_ready_marker`: `declare -p UI_READY` → rc 0 y salida `declare -- UI_READY="1"`.
- `test_read_line_keeps_literal_value`: `ui_read_line v; printf '%s' "$v"` con `'  a b  \n'` → stdout `  a b  ` (sin recortar).
- `test_read_line_eof_returns_1`: sin stdin → `ui_read_line v; echo $?` → `1`.
- `test_read_line_secret_writes_no_value_to_stdout`: `ui_read_line v --secret; printf '<%s>' "$v"` con `'abc\n'` → stdout `<abc>` y `stderr` termina en `\n`.
- `test_ask_prints_prompt_to_stderr_only`: `ui_ask v 'Dime: '` con `'x\n'` → stdout exactamente `x`; `stderr` contiene `Dime: `.
- `test_confirm_answers`: cuatro ejecuciones con `s\n`, `n\n`, `\n`, `''` → `0`, `1`, `1`, `1`.
- `test_pause_eof_returns_1` (Review Focus 1): `ui_pause; echo $?` sin stdin → `1` en menos de 2 s.
- `test_flush_is_noop_without_tty`: `ui_flush_typeahead; IFS= read -r v; printf '%s' "$v"` con `'05\n'` → stdout `05`.
- `test_works_without_term` (Review Focus 2): mismo cuerpo con `env_extra={'TERM': ''}` → rc 0 y stdout `05`.
- `test_read_line_keeps_long_and_non_utf8_input` (Review Focus 3): 10 000 `a` + `\n` → longitud 10000; entrada `b'\xe9\xff\n'` con `text=False` → `v` no vacía y rc 0.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_ui_input -v` desde `CyberSecurity-Framework`
Expected: FAIL con `ui_read_line: command not found` / `UI_READY` sin definir.

- [ ] **Step 3: Implementar la sección en `prompt.bash`**

Al final del fichero, con cabecera `# ─── Capa de entrada ───` y estas firmas exactas. Reglas de implementación:

- `ui_flush_typeahead`: `[[ -t 0 ]] || return 0`; bucle `while IFS= read -r -t 0.01 -n 1 _; do :; done; return 0`. No usar `2>/dev/null`.
- `ui_read_line`: `local var=$1 secret=0; [[ ${2:-} == --secret ]] && secret=1`; `ui_flush_typeahead`; si `secret`, `IFS= read -rs "$var"`, `printf '\n' >&2`; si no, `IFS= read -r "$var"`; capturar `$?`; `[[ $rc -gt 128 ]] && return 130`; devolver `$rc` (0 o 1).
- `ui_ask`: `ui_flush_typeahead; printf '%s' "$2" >&2; ui_read_line "$1" "${3:-}"` sin volver a descartar (el descarte ya ocurrió). Para no duplicar, `ui_read_line` acepta un tercer argumento interno `--no-flush` que solo usa `ui_ask`.
- `ui_pause`: `ui_ask _ "${1:-Presiona Enter para continuar...} "` y propagar el código.
- `ui_confirm`: `ui_ask answer "$1 (s/N): "`; `case` igual que `ask_confirm`; `130` se propaga.
- `ui_install_int_trap`: `UI_INTERRUPTED=0; trap 'UI_INTERRUPTED=1; printf "\n" >&2; [[ -t 0 ]] && stty echo 2>/dev/null' INT`.
- Ninguna función llama a `exit`.
- Última línea del fichero: `UI_READY=1`.

- [ ] **Step 4: Escribir el runner**

`tests/run_manager_ui.sh` copiando la forma de `tests/run_ai.sh`: calcula `FW`, exporta `PYTHONDONTWRITEBYTECODE=1`, ejecuta un bloque `python3` que:

1. toma huellas SHA-256 de `00_Config/scope.yaml`, `00_Config/targets.txt`, `00_Config/credentials/api-keys.yaml` y de la lista ordenada de `scans/` (ruta+tamaño+mtime no; solo ruta y hash si es fichero ≤ 1 MiB, si no tamaño);
2. lanza `unittest discover -s tests -p 'test_manager_*.py' -v`;
3. compara las huellas y falla con `FALLO: se alteró …` si cambiaron;
4. falla si aparecieron `__pycache__` nuevos.

- [ ] **Step 5: Ejecutar y ver que pasa**

Run: `bash tests/run_manager_ui.sh`
Expected: todos los casos OK y la última línea `Guardas de scope, targets y scans: intactas`; rc 0.

- [ ] **Step 6: Comprobar que no rompe lo existente**

Run: `bash -n 00_Config/lib/prompt.bash && bash tests/run_e2e.sh`
Expected: sin errores de sintaxis; `run_e2e.sh` en verde.

- [ ] **Step 7: Commit**

```bash
git add 00_Config/lib/prompt.bash tests/test_manager_ui_input.py tests/run_manager_ui.sh
git commit -m "feat(gestor): capa de entrada ui_* en prompt.bash con pruebas"
```

---

### Task 2: `trap` de SIGINT y descarte de *type-ahead* en el gestor

**Files:**
- Modify: `CyberSecurity-Framework/cyber_framework.sh:116-130` (`pause`, `ask_confirm`), `:464-468` (lectura de la lista), `:1171-1180` (`main`)
- Modify: `CyberSecurity-Framework/tests/test_manager_pty.py` (creado en esta tarea)
- Create: `CyberSecurity-Framework/tests/test_manager_pty.py`

**Interfaces:**
- Consumes: `ui_pause`, `ui_confirm`, `ui_flush_typeahead`, `ui_install_int_trap`, `ui_reset_interrupt`, `ui_interrupted`, `UI_READY` (Task 1).
- Produces: `pause()` y `ask_confirm()` con la misma firma y códigos que hoy; `main()` con el `trap` instalado y redibujado tras Ctrl+C.

- [ ] **Step 1: Escribir la prueba PTY que falla**

`tests/test_manager_pty.py` con `pty`, `select`, `os`, `time`, `signal`. Helper `spawn(argv)` que hace `pty.fork()`, y `wait_for(fd, needle, timeout=8)` que acumula hasta ver el texto o agotar el plazo. Todos los casos matan el proceso en `finally` con `SIGKILL` + `waitpid`.

- `test_ctrl_c_main_menu_keeps_process_alive`: arranca `bash ./cyber_framework.sh`; espera `Selecciona un módulo`; envía `\x03`; espera de nuevo `Selecciona un módulo`; `poll() is None`; envía `Q\n`; `waitpid` → rc 0.
- `test_ctrl_c_module_list_returns_to_main`: entra `00\n`, espera `Selecciona un script`, `\x03`, espera `Selecciona un módulo`, sigue vivo.
- `test_typeahead_before_prompt_is_discarded`: arranca, `time.sleep(0.15)`, envía `05\n`, espera 1 s, y afirma que `MÓDULO 05_Exploitation` **no** aparece en la salida; después `Q\n` → rc 0.
- `test_ctrl_c_during_external_command_does_not_kill_manager` (Review Focus 4): en un framework temporal con `03_Scanners/run_all_scanners.sh` que hace `sleep 5`, entra `03\n1\n`, espera `Ejecutando`, `\x03`, espera `Selecciona un módulo` y comprueba que el proceso sigue vivo.
- `test_ui_pause_ignores_early_key`: `bash -c 'source lib/prompt.bash; sleep 0.2; ui_pause'`; envía `x` al arrancar; tras 1 s el proceso sigue vivo (la `x` no saltó la pausa); envía `\n` → rc 0.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_pty -v`
Expected: FAIL; el proceso muere con señal 2 y el type-ahead abre el módulo.

- [ ] **Step 3: Implementar**

En `cyber_framework.sh`:

- `pause()`: `if [[ ${UI_READY:-0} == 1 ]]; then ui_pause; else` cuerpo actual `fi`; `return 0` siempre (los llamadores no comprueban su código; un EOF lo detecta la siguiente lectura).
- `ask_confirm()`: `if [[ ${UI_READY:-0} == 1 ]]; then ui_confirm "$1"; else` cuerpo actual `fi`.
- `main()`: primera línea `ui_install_int_trap` (bajo `[[ ${UI_READY:-0} == 1 ]]`), y en el bucle: `ui_reset_interrupt` antes de `main_menu`; tras `IFS= read -r choice`, si `$? -gt 128` → `ui_reset_interrupt; continue`.
- Lectura de la lista (`:464-468`): antes del `echo -ne` del prompt, `[[ ${UI_READY:-0} == 1 ]] && ui_flush_typeahead`; el `IFS= read -r choice` se conserva literal; después, `[[ $? -gt 128 ]] && { ui_reset_interrupt; return; }`.
- No se toca ninguna otra lectura todavía (eso es Task 9).

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_pty -v && bash tests/run_smoke.sh`
Expected: PTY en verde y smoke sin cambios de comportamiento.

- [ ] **Step 5: Commit**

```bash
git add cyber_framework.sh tests/test_manager_pty.py
git commit -m "fix(gestor): Ctrl+C cancela y el type-ahead previo se descarta"
```

---

### Task 3: `execute_script` con estado real, transporte visible y pausa única

**Files:**
- Modify: `CyberSecurity-Framework/cyber_framework.sh:256-362`
- Create: `CyberSecurity-Framework/tests/test_manager_execute.py`

**Interfaces:**
- Consumes: `ask_confirm`, `pause`, `prompt_for_slots`, `script_arguments_summary`, `params_is_dangerous`, `params_is_generator`, `FRAMEWORK_DIR`.
- Produces:
  - globales `UI_LAST_STATUS` ∈ {`ok`,`fail`,`cancel`,`eof`,`interrupt`,`skip`}, `UI_LAST_RC`, `UI_LAST_SCRIPT` (ruta relativa al framework), `UI_LAST_KIND`
  - retorno: rc de la hoja si se ejecutó; `0` en `cancel`/`eof`/`skip`; `130` en `interrupt`
  - `execute_script <script_path> <module_dir> [--prepared ARGS…]`
  - pausa: si `UI_NO_PAUSE=1` (variable de entorno de la llamada), no pausa. No se añade ningún argumento nuevo a la firma, para no confundirlo con argumentos de la hoja.

- [ ] **Step 1: Escribir la prueba que falla**

`tests/test_manager_execute.py`: helper `harness(tmp, body)` que crea `tmp/CyberSecurity-Framework`, copia `00_Config/lib`, escribe hojas sintéticas y extrae `execute_script` del gestor con el mismo corte que usa el proyecto (`split('\nexecute_script() {\n',1)[1].partition('\n}')`), anteponiendo stubs:

```bash
FRAMEWORK_DIR=$FW
CYAN= RED= GREEN= YELLOW= DIM= WHITE= BOLD= NC=
params_is_generator() { return 1; }
params_is_dangerous() { return 1; }
script_arguments_summary() { :; }
ask_confirm() { return 0; }
pause() { printf 'PAUSE\n'; }
prompt_for_slots() { printf '%s\n' "${SLOT_VALUE:-}"; return "${SLOT_RC:-0}"; }
```

Casos:

- `test_ok_leaf_sets_status_and_pauses_once`: `ok.sh` con `exit 0` → rc 0, `UI_LAST_STATUS=ok`, `UI_LAST_RC=0`, `PAUSE` aparece 1 vez, `UI_LAST_SCRIPT` = ruta relativa.
- `test_failing_leaf_returns_its_rc`: `fail.sh` con `exit 3` → rc 3, status `fail`, `UI_LAST_RC=3`, stdout con `✖ falló`.
- `test_cancel_returns_zero_without_pause`: `SLOT_RC=1` → rc 0, status `cancel`, sin `PAUSE`, stdout con `Cancelado`.
- `test_eof_returns_zero_and_is_distinct`: `SLOT_RC=2` → rc 0, status `eof`, stdout con `Entrada cerrada`.
- `test_interrupt_returns_130_without_pause`: `SLOT_RC=130` → rc 130, status `interrupt`, sin `PAUSE`.
- `test_ps1_without_pwsh_reports_127_and_keeps_stderr`: `x.ps1`, `PATH` sin `pwsh`/`powershell.exe` → rc 127, stderr no vacío, mensaje `no disponible`.
- `test_sh_without_exec_bit_reports_126_when_chmod_fails`: hoja `0o400` y un stub `chmod` en `PATH` que sale 1 → rc 126 y mensaje claro.
- `test_no_pause_flag_suppresses_pause`: `UI_NO_PAUSE=1` en el entorno de la llamada → sin `PAUSE`.
- `test_output_summary_survives_missing_scans_dir` (Review Focus 5): sin `scans/`, hoja que crea `resultado.txt` en su módulo → rc 0 y stdout contiene `resultado.txt`.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_execute -v`
Expected: FAIL en `UI_LAST_STATUS` vacío y en el conteo de `PAUSE`.

- [ ] **Step 3: Implementar**

Reescribir el cuerpo manteniendo literalmente las tres líneas ancla (`values=$(prompt_for_slots "$rel_path" "$script_path")`, `script_arguments_summary "$script_path" "${argv[@]}"`, `./"$rel_path" "${argv[@]}"`). Cambios concretos:

- Al entrar: `UI_LAST_STATUS='' UI_LAST_RC='' UI_LAST_SCRIPT="$script_path" UI_LAST_KIND=script`.
- Rutas 08/10: `evidence_execute_script "$@"` / `forensics_execute_script "$@"` con `local rc=$?` y `return $rc` (Task 4 fija allí el estado).
- `cd "$module_dir" || { mensaje; UI_LAST_STATUS=fail; UI_LAST_RC=1; return 1; }`.
- `chmod +x`: si falla, mensaje `✖ No se pudo hacer ejecutable …` y `return 126` con `UI_LAST_STATUS=fail`.
- Cancelación de la confirmación de peligrosa: `UI_LAST_STATUS=cancel`, `UI_LAST_RC=0`, `return 0`, sin pausa.
- `rc` de `prompt_for_slots`: `1`→`cancel`, `2`→`eof`, `130`→`interrupt`; los tres con `return 0` salvo `130` que devuelve `130`.
- Tras ejecutar: `UI_LAST_RC=$rc_run`; `UI_LAST_STATUS=ok` si 0, `fail` si no; imprimir `✔ completado (rc=0)` o `✖ falló (rc=N)`.
- Transporte `.ps1`: sin `2>/dev/null`; si no hay `pwsh` ni `powershell.exe`, `return 127`.
- Resumen de salidas: `local marca; marca=$(mktemp)`; tras ejecutar, `find "$FRAMEWORK_DIR/scans" "$module_dir" -type f -newer "$marca" -not -path '*/lib/*' -not -path '*/tests/*' 2>/dev/null | head -20`; imprimir cada ruta relativa con `▪`; `rm -f "$marca"`. Si `scans/` no existe, el `find` no debe producir error visible (el `2>/dev/null` es aceptable aquí porque es un listado, no el resultado de la hoja).
- Pausa: `[[ ${UI_NO_PAUSE:-0} == 1 ]] || pause` al final, solo si hubo ejecución (no en `cancel`/`eof`/`interrupt`). `UI_NO_PAUSE` se lee del entorno de la llamada y no se propaga a la hoja.
- Sustituir los `cd "$original_dir" || exit 1` por `cd "$original_dir" 2>/dev/null || cd "$FRAMEWORK_DIR"`.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_execute -v`
Expected: PASS.

- [ ] **Step 5: Comprobar que las fixtures cerradas siguen verdes**

Run: `python3 -m unittest tests.test_cross_local tests.test_evidence_menu -v`
Expected: PASS sin haber tocado esos ficheros.

- [ ] **Step 6: Commit**

```bash
git add cyber_framework.sh tests/test_manager_execute.py
git commit -m "feat(gestor): estado real, transporte visible y pausa única al ejecutar"
```

---

### Task 4: Rutas 08/10 y `full_workflow` honesto

**Files:**
- Modify: `CyberSecurity-Framework/00_Config/lib/evidence_menu.bash` (`evidence_execute_script`)
- Modify: `CyberSecurity-Framework/00_Config/lib/forensics_menu.bash` (`forensics_execute_script`)
- Modify: `CyberSecurity-Framework/cyber_framework.sh:664-746` (`run_recon_phase`, `full_workflow`)
- Create: `CyberSecurity-Framework/tests/test_manager_workflow.py`

**Interfaces:**
- Consumes: `UI_LAST_STATUS`, `UI_LAST_RC`, `UI_LAST_SCRIPT` (Task 3); `ui_confirm` (Task 1).
- Produces: `full_workflow` devuelve 0 solo si todas las fases terminaron en `ok`; 1 si hubo `fail` o se detuvo por `cancel`/`eof`/`interrupt`. Los dos ejecutores de 08/10 dejan `UI_LAST_STATUS` y `UI_LAST_RC` antes de retornar.

- [ ] **Step 1: Escribir la prueba que falla**

`tests/test_manager_workflow.py`:

- `test_evidence_executor_sets_status`: shell con `FRAMEWORK_DIR` temporal, `source 00_Config/lib/evidence_menu.bash`, `evidence_execute_script 10_Evidence/proofs/evil.sh 10_Evidence` (ruta no canónica, retorno 2) → `UI_LAST_STATUS=fail`, `UI_LAST_RC=2`.
- `test_forensics_executor_sets_status`: equivalente con `08_Forensics/analysis/../../evil.sh` → status `fail`.
- `test_full_workflow_reports_failure_and_returns_1`: framework temporal con `00_Config/run_all_config.sh` (exit 0) y `01_OSINT/run_all_osint.sh` (exit 4), `execute_script` stub que fija `UI_LAST_STATUS`/`UI_LAST_RC` y registra la fase; `ask_confirm` devuelve 1 → rc 1, stdout con `1 OK`, `1 fallida`, y **sin** `Flujo de auditoría completado`.
- `test_full_workflow_cancel_stops_without_asking`: stub que fija `cancel` en la primera fase → solo se invoca 1 fase, rc 1, y `ask_confirm` no se llama para continuar.
- `test_full_workflow_all_ok_returns_0`: todas `ok` → rc 0 y resumen `N OK`.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_workflow -v`
Expected: FAIL (status vacío; `full_workflow` imprime «completado»).

- [ ] **Step 3: Implementar**

- En `evidence_execute_script` y `forensics_execute_script`: al principio `UI_LAST_SCRIPT=$1`; en cada `return N` previo, fijar `UI_LAST_RC=$N` y `UI_LAST_STATUS=fail` (o `cancel` en el `return 0` de cancelación). Solo asignaciones; ninguna llamada nueva.
- `full_workflow`: sustituir el `for` por un `for` que acumule `ok`, `fail`, `omitidas`, `interrumpido_en`; tras `execute_script`, `case "$UI_LAST_STATUS"`:
  - `ok` → `ok=$((ok+1))`
  - `fail` → `fail=$((fail+1))`; si `! ui_confirm "¿Continuar con la siguiente fase?" --defecto-no` → `break`
  - `cancel`/`eof` → `omitidas=$((omitidas+1)); break`
  - `interrupt` → `interrumpido_en=$phase; break`
  - vacío/`skip` → `omitidas=$((omitidas+1))`
- Resumen final con `printf` y `return 1` si `fail>0` o `interrumpido_en` no vacío o quedaron fases sin ejecutar.
- `run_recon_phase`: fijar `UI_LAST_STATUS`/`UI_LAST_RC` según el rc de `run_all_recon.sh`.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_workflow -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add 00_Config/lib/evidence_menu.bash 00_Config/lib/forensics_menu.bash cyber_framework.sh tests/test_manager_workflow.py
git commit -m "fix(gestor): flujo completo informa fallos y 08/10 exponen estado"
```

---

### Task 5: Objetivo validado y `change_target` sin ramas sorpresa

**Files:**
- Modify: `CyberSecurity-Framework/00_Config/lib/session.bash:19-60` (`validate_target`)
- Modify: `CyberSecurity-Framework/cyber_framework.sh:148-201` (`change_target`)
- Create: `CyberSecurity-Framework/tests/test_manager_target.py`

**Interfaces:**
- Consumes: `ui_ask`, `ui_confirm` (Task 1); `session_set_target`, `targets_from_config`.
- Produces: `validate_target <valor>` → 0/1 con las reglas nuevas; `change_target` repregunta en vez de caer en «nuevo objetivo».

- [ ] **Step 1: Escribir la prueba que falla**

`tests/test_manager_target.py`:

- `test_validate_accepts_ipv4_and_domains`: `192.168.1.10`, `10.0.0.1`, `example.com`, `sub.example.com`, `a_b.example.com` → 0.
- `test_validate_rejects_bare_numbers`: `99`, `999`, `0` → 1.
- `test_validate_rejects_dotted_numbers_that_are_not_ipv4`: `256.1.1.1`, `1.2.3` → 1.
- `test_validate_rejects_bad_labels`: `a.-b.com`, `-a.com`, `a..b`, `a-.com`, `a b.com`, `a.com/path` → 1.
- `test_change_target_reprompts_on_out_of_range`: `targets_from_config` devuelve 2 entradas; entrada `9\n` y luego `2\n` → stdout con `Elige un número` dos veces, sin `Nuevo objetivo`, y `session_set_target` recibe la segunda entrada.
- `test_change_target_bang_cancels`: entrada `!\n` → no llama a `session_set_target` y vuelve.

Los casos de `change_target` extraen la función con el mismo corte de texto y stubs de `clear_screen`, `pause`, `session_target`, `targets_from_config`, `session_set_target`, `ui_ask`.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_target -v`
Expected: FAIL en `99` y `a.-b.com`.

- [ ] **Step 3: Implementar**

- `validate_target`: conservar la allowlist de caracteres; añadir antes del `case` de dominio:
  - si encaja `^[0-9.]+$`: aceptar solo si es IPv4 estricta (4 octetos 0–255, sin ceros a la izquierda salvo `0`), si no `return 1`;
  - para dominio: `[[ ${#t} -le 253 ]]`, cada etiqueta `^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`, sin etiqueta vacía.
- `change_target`: bucle `while :; do` para la selección; `!` → `return 0`; número fuera de rango → mensaje `✖ Opción fuera de rango` y `continue`; vacío → salir del bucle a «nuevo objetivo». El nuevo objetivo se valida en bucle hasta que `session_set_target` funcione o `!`.
- Mantener las anclas: `sel >= 1`, `sel <= ${#lista[@]}`, `entry="${lista[$((sel - 1))]}"`, `session_set_target "${entry%%|*}"`, `IFS= read -r nuevo`, `session_set_target "$nuevo"`.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_target -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add 00_Config/lib/session.bash cyber_framework.sh tests/test_manager_target.py
git commit -m "fix(gestor): valida objetivo y evita ramas sorpresa al elegirlo"
```

---

### Task 6: Slots sin expulsión, `!` explícito y secretos intactos

**Files:**
- Modify: `CyberSecurity-Framework/00_Config/lib/prompt.bash:180-304` (`prompt_for_slots`)
- Modify: `CyberSecurity-Framework/tests/run_tests.sh` (solo el bloque de `prompt_for_slots`, líneas ~325-345)
- Create: `CyberSecurity-Framework/tests/test_manager_slots.py`

**Interfaces:**
- Consumes: `ui_read_line`, `UI_READY` (Task 1).
- Produces: `prompt_for_slots <script> <rel>` → 0 con valores, 1 cancelado (`!` o vacío obligatorio cancelado), 2 EOF, 130 interrumpido. Sin límite de intentos.

- [ ] **Step 1: Escribir la prueba que falla**

`tests/test_manager_slots.py`: helper que escribe un script sintético con la línea `Uso:` pedida en un framework temporal y ejecuta `prompt_for_slots` con stdin dado.

- `test_three_invalid_values_then_valid_returns_value`: `Uso: ./x.sh <IP>`, entrada `no\nno\nno\n192.168.1.10\n` → rc 0 y stdout `192.168.1.10`.
- `test_bang_cancels_immediately`: `!\n` → rc 1, stdout vacío.
- `test_secret_keeps_spaces_and_never_prints`: `Uso: ./x.sh <PASSWORD>`, entrada `  s3cr3t  \n` → stdout `  s3cr3t  ` y ni stdout ni stderr contienen `s3cr3t`.
- `test_secret_accepts_leading_dash`: `-Clave\n` → rc 0 y stdout `-Clave`.
- `test_example_default_never_applied_to_password`: `Uso: ./x.sh <PASSWORD>` + `Ej.: ./x.sh 1234` → stderr no contiene `1234` y sin entrada (EOF) → rc 2.
- `test_text_trims_and_rejects_leading_dash`: `Uso: ./x.sh <TEXTO>`, `'  hola  '` → `hola`; `-x` → mensaje de error y repregunta.
- `test_optional_empty_keeps_position`: `Uso: ./x.sh <IP> [DOMINIO] <PUERTO>` con `1.1.1.1`, vacío, `80` → 3 líneas con la segunda vacía.
- `test_interrupt_propagates_130`: con `ui_read_line` stub que devuelve 130 → `prompt_for_slots` devuelve 130.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_slots -v`
Expected: FAIL en «tres inválidos» (hoy cancela) y en el secreto (hoy recorta).

- [ ] **Step 3: Implementar**

- Recorte: solo si `type` no es `CONTRASENA` ni `COMANDO` (usar `params_type_of`); `CONTRASENA` conserva literal.
- Guion inicial: rechazar en tipos no secretos con mensaje `✖ No puede empezar por «-»: la herramienta lo leería como una opción.`; permitir en `CONTRASENA`/`COMANDO`.
- `!` (y `0` solo en el menú, no aquí): en cualquier hueco, `return 1` con `Cancelado.` en stderr.
- Quitar el bloque `attempt >= 3`; a partir del tercer error añadir una vez `  Escribe ! para cancelar.` (bandera local `avisado`).
- `def` de `Ejemplo:`: si `type` es `CONTRASENA`, forzar `def=""` y no imprimir `[...]`.
- Lectura: `ui_read_line` si `UI_READY`, si no `IFS= read -r` (las pruebas antiguas siguen).
- `130` se propaga tal cual.

- [ ] **Step 4: Actualizar el assert heredado de `run_tests.sh`**

Sustituir el caso «puerto inválido 3 veces devuelve 1» por «tres inválidos y luego válido devuelve el válido» y «`!` devuelve 1». No tocar nada por encima de `export SESSION_FILE=`.

- [ ] **Step 5: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_slots -v && bash tests/run_e2e.sh`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add 00_Config/lib/prompt.bash tests/test_manager_slots.py tests/run_tests.sh
git commit -m "feat(gestor): slots reintentan, ! cancela y los secretos no se tocan"
```

---

### Task 7: Redacción de argumentos en pantalla

**Files:**
- Modify: `CyberSecurity-Framework/cyber_framework.sh:206-254` (`script_arguments_summary`)
- Create: `CyberSecurity-Framework/tests/test_manager_summary.py`

**Interfaces:**
- Consumes: `params_slots` (params.bash).
- Produces: `script_arguments_summary <script_path> <args…>` sin cambios de firma; imprime `[oculto]` en las posiciones sensibles.

- [ ] **Step 1: Escribir la prueba que falla**

`tests/test_manager_summary.py` extrae la función y la ejecuta con `params_slots` stub.

- `test_password_slot_is_redacted`: `params_slots` devuelve `1|PASSWORD|obligatorio|CONTRASENA`; args `10.0.0.1 root S3cr3t-Pass` → stdout sin `S3cr3t-Pass` y con `[oculto]`.
- `test_token_slot_is_redacted_by_name`: hueco `API_TOKEN` tipo `TEXTO` → redactado.
- `test_url_query_secret_is_redacted`: hueco `URL` con `http://h/x?token=abc` → sin `abc`.
- `test_ps_exec_stays_fully_hidden`: ruta `06_PostExploitation/lateral_movement/ps_exec.sh` → solo `[ocultos: contienen credenciales]`.
- `test_burp_summary_unchanged`: `--verificar http://h:8080` → `GET | Proxy:` sin ruta.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_summary -v`
Expected: FAIL; `S3cr3t-Pass` aparece.

- [ ] **Step 3: Implementar**

En la rama `*)`: leer `params_slots "$script_path"`, recorrer posiciones, y sustituir el valor por `[oculto]` si el tipo es `CONTRASENA` o el nombre (en mayúsculas) está en `PASS PASSWORD PASSWD CONTRASENA CONTRASEÑA CLAVE TOKEN API_KEY SECRET API_TOKEN`. Para `URL`, redactar los valores de query cuyos nombres coincidan con `token|password|passwd|key|secret|apikey|api_key` (sustituir el valor por `[oculto]`, conservar el nombre). Conservar intactas las ramas de `ps_exec` y Burp.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_summary -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cyber_framework.sh tests/test_manager_summary.py
git commit -m "fix(gestor): redacta credenciales en el resumen de argumentos"
```

---

### Task 8: Contadores correctos con caché y arranque verificado

**Files:**
- Modify: `CyberSecurity-Framework/cyber_framework.sh:77-112` (`show_module_status`, `count_*`)
- Modify: `CyberSecurity-Framework/cyber_framework.sh` (bloque de carga de bibliotecas, líneas 11-49)
- Create: `CyberSecurity-Framework/tests/test_manager_counts.py`

**Interfaces:**
- Consumes: nada.
- Produces: `count_scripts <dir>` y `count_files <dir>` con la misma firma, excluyendo `lib/`, `tests/`, `scans/` y árboles generados; caché `_COUNTS_CACHE` invalidable con `counts_invalidate`.

- [ ] **Step 1: Escribir la prueba que falla**

- `test_count_scripts_ignores_lib_tests_and_generated`: módulo temporal con `a.sh`, `b.py`, `c.ps1`, `lib/x.sh`, `tests/y.sh`, `scans/z.sh`, `results/r.json` → `count_scripts` = 3, `count_files` = 3.
- `test_count_scripts_matches_listed_leaves`: el número coincide con las hojas que lista `run_module_scripts` (los `.sh/.py/.ps1` fuera de `lib/`, `tests/`, `scans/` y `results/`, incluidos los `run_all_*.sh`).
- `test_cache_avoids_second_scan`: tras la primera llamada, crear un fichero nuevo y comprobar que la segunda devuelve el valor cacheado; `counts_invalidate` y volver a llamar devuelve el nuevo.
- `test_startup_fails_clearly_without_required_library`: copia temporal del framework sin `session.bash` → `bash cyber_framework.sh` rc 1 y stderr con `Falta la biblioteca`.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_counts -v`
Expected: FAIL (cuenta `lib/` y `tests/`).

- [ ] **Step 3: Implementar**

- `count_scripts`: `find "$1" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.ps1' \) -not -path '*/lib/*' -not -path '*/tests/*' -not -path '*/scans/*' -not -path '*/results/*' 2>/dev/null | wc -l`.
- `count_files`: misma expresión sin los `-name`.
- Caché: `declare -gA _COUNTS_CACHE=()`; clave `"$modo:$1"`; `counts_invalidate() { _COUNTS_CACHE=(); }`. `run_module_scripts` la llama al pulsar `R` y tras ejecutar una hoja.
- Sacar `count_*` de dentro de `show_module_status` (hoy están anidadas) para que sean comprobables; `show_module_status` las sigue llamando igual.
- Arranque: bucle sobre la lista de bibliotecas requeridas comprobando `-f` y `declare -F` de una función centinela por fichero; mensaje `✖ Falta la biblioteca <ruta>` o `✖ La biblioteca <ruta> no define <función>` y `exit 1`. Añadir `[[ ${BASH_VERSINFO[0]:-0} -ge 4 ]] || { …; exit 1; }`.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_counts -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cyber_framework.sh tests/test_manager_counts.py
git commit -m "fix(gestor): contadores sin lib/tests/generados y arranque verificado"
```

---

### Task 9: Menús migrados a la capa de entrada y una sola pausa

**Files:**
- Modify: `00_Config/lib/scanners_menu.bash`, `enumeration_menu.bash`, `exploitation_menu.bash`, `postexploitation_menu.bash`, `wireless_menu.bash`, `forensics_menu.bash`, `evidence_menu.bash`, `ai_menu.bash`, `dependencies.bash`, `dependencies_models.bash`
- Modify: `cyber_framework.sh` (quitar `pause` redundantes tras `execute_script`)
- Test: `tests/test_manager_pty.py` (ampliar)

**Interfaces:**
- Consumes: `ui_ask`, `ui_read_line`, `ui_confirm`, `ui_pause`, `UI_READY`.
- Produces: ninguna función nueva; los menús conservan sus nombres y códigos de retorno.

- [ ] **Step 1: Ampliar la prueba PTY**

- `test_module_list_accepts_number_and_zero`: `00\n` → `1\n` (acción inocua de comprobación) → `0\n` → `0\n` → `Q\n`; rc 0 y sin mensajes de error.
- `test_single_pause_after_action`: la acción que ejecuta una hoja produce exactamente un `Presiona Enter`.
- `test_empty_option_does_not_crash`: `\n` en el prompt de la lista → sigue vivo.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_pty -v`
Expected: FAIL en el conteo de pausas.

- [ ] **Step 3: Migrar**

- En cada biblioteca, sustituir `printf '…' >&2` + `IFS= read -r var` por `ui_ask var '…'` cuando el texto es estático; cuando el texto lleva `$variable`, construir la cadena antes (`local p="Usuario [$user]: "; ui_ask var "$p"`).
- Contraseña de `ps_exec` y cualquier hueco `PASSWORD`: `ui_ask var "$p" --secret`.
- Los `return 0` de cancelación (`0` o `!`) se conservan.
- `forensics_read`/`evidence_read`: delegar en `ui_read_line` conservando sus validaciones.
- Eliminar los `pause` que siguen a `execute_script` cuando la hoja ya pausa; en secuencias de varias hojas, llamar a todas menos la última como `UI_NO_PAUSE=1 execute_script …` y dejar un único `pause` al final.
- No tocar las lecturas de fichero ni los bucles `while IFS= read -r` que recorren listas.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_pty -v && bash tests/run_smoke.sh && python3 -m unittest tests.test_evidence_menu tests.test_cross_local -v`
Expected: todo en verde sin editar las fixtures.

- [ ] **Step 5: Commit**

```bash
git add 00_Config/lib/*menu*.bash 00_Config/lib/dependencies*.bash cyber_framework.sh tests/test_manager_pty.py
git commit -m "refactor(gestor): menús usan la capa de entrada y una sola pausa"
```

---

### Task 10: Opción `E` para repetir la última hoja

**Files:**
- Modify: `CyberSecurity-Framework/cyber_framework.sh:460-480` (`run_module_scripts`)
- Modify: `CyberSecurity-Framework/docs/MENU-OPCIONES.md` (tabla de opciones de lista)
- Test: `CyberSecurity-Framework/tests/test_manager_pty.py`, `tests/test_manager_execute.py`

**Interfaces:**
- Consumes: `UI_LAST_SCRIPT` (Task 3), `params_is_dangerous`, `params_is_stable_identity`.
- Produces: opción `E` en la lista genérica, que reejecuta `UI_LAST_SCRIPT` con `execute_script "$UI_LAST_SCRIPT" "$module_dir"` (volviendo a pedir todos los datos).

- [ ] **Step 1: Escribir la prueba que falla**

- `test_repeat_option_reruns_and_reprompts`: tras ejecutar una hoja no peligrosa, `E` la vuelve a ejecutar y `prompt_for_slots` se llama otra vez (contador de invocaciones = 2).
- `test_repeat_option_hidden_for_dangerous`: tras ejecutar una hoja de `dangerous.txt`, la salida no contiene `E.` y `E` responde `Opción no válida`.
- `test_repeat_option_hidden_for_secret_tool`: tras `ps_exec`, `E` no aparece.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_pty tests.test_manager_execute -v`
Expected: FAIL (no existe `E`).

- [ ] **Step 3: Implementar**

- Tras la línea de `R.`, imprimir `${GREEN}E.${NC} ${YELLOW}Repetir: <rel>${NC}` solo si `[[ -n ${UI_LAST_SCRIPT:-} ]]`, `[[ ${UI_LAST_SCRIPT#$module_dir/} != "$UI_LAST_SCRIPT" ]]`, `! params_is_dangerous "$UI_LAST_SCRIPT"` y `! params_is_stable_identity "$UI_LAST_SCRIPT"`.
- En el despacho, antes del `elif` numérico: `elif [[ "$choice" == E || "$choice" == e ]]` → si es repetible, `execute_script "$UI_LAST_SCRIPT" "$module_dir"`; si no, `Opción no válida`.
- Mantener las anclas `choice >= 1`, `choice <= ${#scripts[@]}`, `local idx=$((choice - 1))`, `"${scripts[$idx]}"`.
- Añadir la fila `E` a la tabla de `docs/MENU-OPCIONES.md` con el texto «Repetir la última hoja no peligrosa (vuelve a pedir los datos)».

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_pty tests.test_manager_execute -v && python3 -m unittest tests.test_automation_contract -v`
Expected: PASS; el inventario deriva `lista.E` y la documentación lo explica.

- [ ] **Step 5: Commit**

```bash
git add cyber_framework.sh docs/MENU-OPCIONES.md tests/test_manager_pty.py tests/test_manager_execute.py
git commit -m "feat(gestor): opción E repite la última hoja sin reutilizar secretos"
```

---

### Task 11: Informe rápido, claves y dependencias sin fallos mudos

**Files:**
- Modify: `CyberSecurity-Framework/cyber_framework.sh:749-870` (`quick_report`), `:979-1084` (`keys_helper`, `keys_resumen_line`, `dependencies_menu`)
- Test: `CyberSecurity-Framework/tests/test_manager_pty.py`, `tests/test_manager_counts.py`

**Interfaces:**
- Consumes: `ui_ask`, `ui_confirm`, `ui_pause`.
- Produces: `keys_resumen_line` devuelve `registro no disponible` sin `python3`; `quick_report` muestra el error del motor y no deja la pantalla vacía.

- [ ] **Step 1: Escribir la prueba que falla**

- `test_keys_line_without_python3`: `PATH` sin `python3` → stdout `registro no disponible`, rc 0.
- `test_quick_report_reports_engine_failure`: `python3` stub que escribe `boom` en stderr y sale 3 → stdout/stderr contienen `boom` y el código, y no aparece `✔` de éxito.
- `test_quick_report_without_display_prints_path`: `DISPLAY`/`WAYLAND_DISPLAY` vacíos y motor que genera HTML → stdout contiene la ruta y no se invoca `xdg-open` (stub que falla si se llama).

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_pty tests.test_manager_counts -v`
Expected: FAIL.

- [ ] **Step 3: Implementar**

- `keys_helper`: si no hay `python3`, `echo 'python3 no disponible: registro de claves no consultable' >&2; return 127`.
- `keys_resumen_line`: comprobar `command -v python3` antes del pipe; si no, `printf 'registro no disponible\n'`.
- `quick_report`: capturar `stderr` del motor en una variable y mostrarla con `✖ El motor de informes falló (rc=N)` + el texto; comprobar `command -v xdg-open` y `DISPLAY`/`WAYLAND_DISPLAY` antes de abrir; si no, imprimir la ruta.
- `dependencies_menu`: antes de invocar una función de instalación, `declare -F` y mensaje `✖ Esta instalación no está disponible en esta versión`; propagar el rc.

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_pty tests.test_manager_counts -v && bash tests/run_smoke.sh`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cyber_framework.sh tests/test_manager_pty.py tests/test_manager_counts.py
git commit -m "fix(gestor): informe rápido, claves y dependencias informan sus fallos"
```

---

### Task 12: Documentación y cierre

**Files:**
- Modify: `docs/MANUAL-GESTOR.md`
- Modify: `docs/MENU-OPCIONES.md` (si no se hizo en Task 10)
- Modify: `AGENTS.md` (nota de cierre al final de la sección de estado)
- Test: `tests/test_cross_documentation.py`, `tests/test_manager_pty.py`

**Interfaces:**
- Consumes: todo lo anterior.
- Produces: documentación que describe el comportamiento real.

- [ ] **Step 1: Escribir la comprobación**

En `tests/test_manager_ui_input.py` añadir:

- `test_manual_documents_ctrl_c_and_bang`: `docs/MANUAL-GESTOR.md` contiene `Ctrl+C` y `!` en la sección del gestor.
- `test_menu_options_explains_repeat_row`: `docs/MENU-OPCIONES.md` contiene una fila con `Repetir la última hoja`.

- [ ] **Step 2: Ejecutar y ver que falla**

Run: `python3 -m unittest tests.test_manager_ui_input -v`
Expected: FAIL.

- [ ] **Step 3: Documentar**

- `docs/MANUAL-GESTOR.md`: sección «Entrada y cancelación» con Ctrl+C (redibuja/vuelve/cancela), `!`, *type-ahead*, EOF, reintentos sin expulsión, secretos, resumen de salidas y `E`.
- `docs/MENU-OPCIONES.md`: fila `E` si no está.
- `AGENTS.md`: nota fechada al principio del bloque de estado con lo hecho, las suites ejecutadas y los límites (sin push, sin pruebas sobre datos reales).

- [ ] **Step 4: Ejecutar y ver que pasa**

Run: `python3 -m unittest tests.test_manager_ui_input -v && python3 -m unittest tests.test_cross_documentation -v`
Expected: PASS.

- [ ] **Step 5: Verificación final**

Run, desde `CyberSecurity-Framework`:

```bash
for f in cyber_framework.sh 00_Config/lib/*.bash; do bash -n "$f" || echo "SINTAXIS: $f"; done
bash tests/run_manager_ui.sh
bash tests/run_smoke.sh
bash tests/run_e2e.sh
bash tests/run_config_menu.sh
python3 -m unittest tests.test_cross_local tests.test_evidence_menu tests.test_automation_contract -v
git status --short
```

Expected: sin errores de sintaxis; suites en verde; `git status` solo con los ficheros de la tarea.

- [ ] **Step 6: Commit**

```bash
git add docs/MANUAL-GESTOR.md docs/MENU-OPCIONES.md AGENTS.md tests/test_manager_ui_input.py
git commit -m "docs(gestor): documenta entrada, cancelación y opción E"
```

---

## Self-Review

**Cobertura del spec:**

| Spec | Tarea |
|---|---|
| 8.1 capa de entrada + `UI_READY` | 1 |
| 8.2 interrupción/EOF | 1, 2, 4 |
| 8.3 *type-ahead* | 2 |
| 8.4 migración de lecturas | 2, 9 |
| 8.5 slots, `!`, secretos, `Ejemplo:` | 6 |
| 8.6 redacción | 7 |
| 8.7 ejecución y estado | 3 |
| 8.8 `full_workflow` | 4 |
| 8.9 contadores y arranque | 8 |
| 8.10 objetivo | 5 |
| 8.11 informe/claves/dependencias | 11 |
| 8.12 mejoras (`E`, resumen, reintento) | 3, 6, 10 |
| 8.13 pruebas | 1-12 |
| 8.14 documentación | 10, 12 |

**Review Focus:** los cinco puntos tienen prueba en 1 (EOF en pausa, sin `TERM`, entrada larga/no UTF-8), 2 (Ctrl+C en comando externo) y 3 (`scans/` ausente).

**Tipos y nombres:** `UI_LAST_*` se definen en Task 3 y se consumen en 4 y 10; `ui_*` se definen en Task 1 y se consumen en 2, 6 y 9; `counts_invalidate` se define y usa en Task 8. Sin nombres divergentes.
