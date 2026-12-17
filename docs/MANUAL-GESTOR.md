# Manual del Gestor Interactivo

Guía de uso de `cyber_framework.sh`, el punto de entrada interactivo del framework de auditoría de seguridad.

Inventario de [todas las opciones, módulos 00–13 y entradas originales](MENU-OPCIONES.md):
propósito, entradas, efectos y límites; un archivo presente no acredita integración operacional.

---

## Requisitos e instalación

### Sistema

- **Kali Linux 2024+** (recomendado) o cualquier distribución Linux con Bash 4.0+
- 8 GB RAM mínimo
- 50 GB espacio en disco

### Dependencias

```bash
sudo apt update
sudo apt install -y nmap masscan hydra ffuf sqlmap nikto whatweb \
    aircrack-ng wireshark tshark john hashcat \
    python3 python3-pip git tree
```

**Nota:** El gestor funciona sin herramientas de pentesting instaladas; cada script avisa si falta la suya.

### Instalación del framework

```bash
git clone https://github.com/Medina07P/CyberSecurity.git
cd CyberSecurity/CyberSecurity-Framework
find . -name "*.sh" -exec chmod +x {} \;
find . -name "*.py" -exec chmod +x {} \;
```

---

## Arranque

```bash
cd CyberSecurity-Framework
./cyber_framework.sh
```

Al arrancar, el gestor pregunta el **objetivo de sesión** (host o dominio). Puedes escribirlo o elegirlo de `00_Config/targets.txt`. Se guarda en `00_Config/.session` y se propone como valor por defecto en todos los scripts que piden un host.

La cabecera muestra:
- El objetivo actual
- Qué módulos tienen ya resultados (fases completadas)

### Teclas principales

| Tecla | Acción |
|---|---|
| `00`–`13` | Entrar en un módulo (también vale `0`–`9`) |
| `T` | Cambiar el objetivo de la sesión |
| `R` | Generar informes (técnico, cliente o ambos) |
| `I` | Asistente IA local (explica resultados e informes) |
| `99` | Flujo completo (ejecuta todas las fases en orden) |
| `?` | Ayuda, con el orden recomendado de fases |
| `Q` | Salir |

Cada script declara sus parámetros en su propia línea `Uso:`, así que el gestor pregunta exactamente los que necesita —también en los que piden dos o más— y ofrece el valor del `Ejemplo:` como defecto al pulsar Enter.

---

## Entrada y cancelación

El menú principal, los menús guiados de módulo, los huecos de las hojas y
las herramientas de identidad estable (`enum_smb.sh`, `ps_exec.sh`) comparten
la misma capa de lectura:

- **`Ctrl+C` no cierra el gestor.** Cancela solo la pregunta en curso: en el
  menú principal lo redibuja; en la lista genérica de scripts de un módulo
  sale de la lista y vuelve al menú que la abrió (el principal, o el menú
  guiado si la lista se abrió desde él); en un menú guiado, `Ctrl+C` en su
  opción principal vuelve al menú principal y en una pregunta secundaria
  cancela esa acción y redibuja el menú. Al pedir los datos de una hoja no
  se ejecuta nada y se muestra `⚠ Interrumpido: no se ha ejecutado nada.`.
- **`Ctrl+C` mientras corre una hoja externa interrumpe esa ejecución**, y el
  gestor sigue vivo: si la hoja muere por la señal, anuncia
  `⚠ Interrumpido por el usuario` y redibuja la lista o el menú sin pedir
  otro Enter (en 08 y 10 el aviso es `Interrumpido por el usuario`, por
  `stderr`). Si la hoja atrapa la señal y sale por su cuenta, muestra
  `✔ completado (rc=0)` o `✖ falló (rc=N)` con el código que devolvió y
  tampoco pide otro Enter.
- **`!` a solas cancela la acción en curso**, igual que `0` donde el menú
  ofrece ambas. En las confirmaciones (`s/N`) cualquier respuesta que no sea
  afirmativa cuenta como no.
- **Lo tecleado antes de que aparezca el prompt se descarta en una terminal
  real** (*type-ahead*): escribir mientras se dibuja un menú no se convierte
  en la respuesta siguiente. Sin terminal (tubería o fichero), la entrada no
  se descarta.
- **El fin de entrada (`EOF`: `Ctrl+D` o una tubería agotada) nunca es una
  respuesta válida.** Se trata como cancelación de esa pregunta: no ejecuta
  nada, las confirmaciones responden «no» y los menús salen por su opción de
  volver. En los datos de una hoja se anuncia
  `Entrada cerrada: no se ha ejecutado nada.`, también en las herramientas
  estables. Solo en el menú
  principal el fin de entrada cierra el gestor, con el aviso
  «Entrada cerrada. ¡Hasta luego!».
- **Los errores de validación repreguntan sin expulsar del menú y sin límite
  de intentos** en los huecos genéricos. Un hueco obligatorio vacío vuelve a
  preguntar (solo `!` cancela); a partir del tercer error se avisa una vez de
  que `!` cancela.
- **Los secretos no se muestran.** Los huecos de contraseña se teclean sin
  eco y nunca se rellenan desde el `Ejemplo:`. Antes de ejecutar, el resumen
  de argumentos sustituye el valor por `[oculto]` cuando lo decide su
  posición (hueco de contraseña o nombre sensible), su bandera
  (`--token valor` o `--token=valor`) o un parámetro de URL (la contraseña
  del userinfo o un parámetro sensible de la query); nunca por el contenido
  de un valor suelto. En hojas de credenciales completas (p. ej.
  `ps_exec.sh`) el resumen lo anuncia directamente como oculto.
- **Tras ejecutar una hoja** se muestra su estado y su código de salida
  (`✔ completado (rc=0)` o `✖ falló (rc=N)`, o `⚠ Interrumpido por el
  usuario` si murió por `Ctrl+C`), precedidos por el resumen de los
  ficheros nuevos o modificados en `scans/` o en el árbol del módulo,
  excluidos los de cualquier `lib/` o `tests/` (hasta 20, con el símbolo
  `▪`). Hay una sola pausa por acción; pulsarla vuelve a la lista o al menú
  que lanzó la hoja; tras una interrupción no se pide Enter.
- **`E` repite la última hoja.** La lista genérica muestra `E. Repetir:` solo
  si la última hoja ejecutada pertenece a ese módulo y no es peligrosa ni una
  identidad estable (`ps_exec.sh`, `enum_smb.sh`); al elegirla vuelve a pedir
  **todos** los datos, incluidos los secretos — no reutiliza ningún valor.
  Sin hoja repetible, `E` responde como opción no válida aunque el prompt de
  selección siga anunciando `[0-N, R]`.
- **Si falta una biblioteca del gestor, el arranque lo dice** con
  `✖ Falta la biblioteca …` o `✖ La biblioteca … no define …`, en vez de
  fallar después con un `command not found`. Al arrancar se verifican las
  cuatro bibliotecas del primer menú (`params`, `session`, `phase_status` y
  `prompt`); el resto se comprueba donde se usa por primera vez (menús de
  `03` a `10`, `D`, `I`, informes) y, si falta, esa entrada avisa y vuelve en
  lugar de romperse. Si el fichero no existe, bash puede mostrar antes el
  error crudo de su `source`; el mensaje `✖` es el que identifica la
  biblioteca.

En el flujo completo (`99`), cancelar o cerrar la entrada al pedir los datos
de una fase detiene el flujo, interrumpir esa petición lo deja marcado como
interrumpido en esa fase y, si una fase falla, el gestor pregunta si continuar
antes de seguir; el resumen final cuenta las fases OK, fallidas, omitidas y
no ejecutadas.

---

## Fichas de entrada: elegir sin ejecutar

Los catorce módulos (`00`–`13`) muestran bajo su cabecera y antes de las opciones
una ficha breve: **Para qué sirve**, **Entrada**, **Incluye** y **Precauciones**.
La ficha vuelve a aparecer al redibujar el menú, sin pausas ni preguntas nuevas.
Entrar y leerla no lanza pruebas ni selecciona herramientas automáticamente;
las opciones, confirmaciones y argumentos de cada acción se mantienen.
Las herramientas mencionadas no están necesariamente instaladas o disponibles,
y una entrada conservada no implica un flujo operacional integrado.

No necesitas recorrer todos los módulos: elige los que correspondan al trabajo
autorizado. Por ejemplo, para una **Metasploitable propia en una red de laboratorio**
con IP privada `192.168.56.101`, normalmente puedes saltar `01_OSINT`: sus fuentes
públicas no describen esa IP privada. Tras comprobar alcance y autorización en
`00`, usa `02` para reconocimiento, `03` para puertos/servicios y `04` para
profundizar en los servicios encontrados. Esas acciones generan tráfico y debes
seleccionarlas y confirmarlas; leer la ficha no las ejecuta. La IP es un ejemplo,
no un objetivo que debas copiar sin verificar tu laboratorio.

**`99` no es una comprobación rápida**: encadena fases activas, incluida fuerza
bruta y explotación; no añade Burp ni limpieza/persistencia/lateral excluidos por
sus coordinadores. No lo uses para explorar el menú ni
como prueba de funcionamiento.

## Objetivo de sesión

El objetivo se guarda en `00_Config/.session` (git-ignored) y se usa para:

1. **Atribución de archivos**: el motor de informes solo incluye resultados atribuibles a ese host.
2. **Valor por defecto**: los scripts que piden un host lo proponen automáticamente.
3. **Filtrado**: evita mezclar resultados de distintos objetivos o laboratorios.

Al fijar el objetivo (`T` o el que escribes al arrancar), el gestor lo **registra solo** en dos sitios:

- `00_Config/scope.yaml`: el host en `targets.ips`, o el dominio **y** su comodín `*.dominio`
  en `targets.domains`. Se crea `scope.yaml.bak` y se valida el YAML; si algo falla, se avisa y
  el objetivo de la sesión sigue valiendo.
- `00_Config/targets.txt`: una línea `<host>|—|—|Registrado al fijar el objetivo|B` bajo una
  cabecera fechada. El `—` significa "puerto y protocolo desconocidos" y es lo que entiende
  `parse_targets.py`; `B` es prioridad baja.

Con eso el objetivo aparece en la lista de `T` la próxima vez y el flujo completo ya no te
dirá que está fuera de alcance. Para deshacerlo no hay comando: borra a mano las líneas de
`scope.yaml` y `targets.txt` (o restaura `scope.yaml.bak`).

> Ojo: como el gestor registra lo que fijas, la comprobación de alcance pasa a ser un
> **registro** de lo que has usado, no una barrera. La autorización real es el documento de
> `authorization.document` en `scope.yaml`.
>
> Y ojo también con git: `scope.yaml` y `targets.txt` **están versionados**, así que el dominio
> real de un cliente aparecerá en `git status` en cuanto lo fijes. No hagas `git add -A` a
> ciegas en este repo.

Si defines varios objetivos en `00_Config/targets.txt`, el gestor te los ofrece como lista. Puedes cambiarlo en cualquier momento con `T`.

### Sin objetivo

Si no defines un objetivo de sesión, el motor de informes:
- Avisa y se comporta como `--todos` (incluye todo lo que haya en `scans/`)
- O puedes usar `--incluir-sin-objetivo` para añadir fuentes no atribuibles, marcadas como tales

---

## Recorrido por fases

El orden recomendado es:

1. **00_Config**: valida el alcance (`scope.yaml`) y los objetivos (`targets.txt`)
2. **01_OSINT**: inteligencia de fuentes abiertas (dominios, empresas y archivos locales)
3. **02_Recon**: descubrimiento de hosts vivos
4. **03_Scanners**: escaneo de puertos y vulnerabilidades
5. **04_Enumeration**: enumeración de servicios
6. **05_Exploitation** y **06_PostExploitation**: solo si tienes autorización explícita
7. **07_Wireless**: menú de mantenimiento local; no acredita auditoría inalámbrica
8. **08_Forensics**: análisis forense
9. **09_Automation**: automatización y workflows
10. **10_Evidence**: gestión de evidencias
11. **11_Reports**: generación de informes
12. **12_Knowledge_Base**: base de conocimiento
13. **13_Labs**: laboratorios de práctica

### Flujo rápido

```bash
# Ejecutar todas las fases en orden (pide confirmación)
99
```

El flujo completo comprueba el alcance de `scope.yaml` y pide confirmación antes de ejecutar scripts intrusivos.

---

## Módulo 03: escáneres guiados

Al entrar en **03** aparece un menú específico:

1. **Comprobar herramientas**: consulta disponibilidad local; no escanea,
   instala ni actualiza nada.
2. **Puertos y servicios básicos**: 100 puertos TCP con Nmap y detección ligera
   de servicios, sin NSE ni detección de SO. Propone el objetivo de sesión;
   sin sesión no usa una IP de ejemplo.
3. **Analizar una URL**: elige Nikto o Nuclei e introduce una URL HTTP(S)
   completa con esquema, puerto y ruta. No se adivina el esquema desde la sesión.
4. **Burp manual**: abre el lanzador y explica la captura; Community no escanea
   ni guarda proyectos.
5. **Avanzado**: conserva los diez scripts. Smart completo, NSE, Nmap agresivo,
    Masscan, RustScan y run_all son intensivos y piden confirmación adicional.
6. **Control Burp**: 1 estado local sin conectar/crear salidas; 2 verificación
   con URL HTTP(S), puerto explícito y permiso propio de enviar un GET; 3 parar
   instancia propia por ID con consentimiento de TERM/posible KILL; 0 volver.
   Abrir en03.4 no autoriza red posterior. No/EOF/0 cancelan sin aplicar/enviar.

La apertura no ejecuta curl; Burp puede generar tráfico propio de la aplicación.
Puerto ocupado y respuesta HTTP no acreditan dueño/captura. Parar tiene efectos,
requiere recibo nuevo e identidad/pidfd; no adopta PID legacy. Config/log/recibos
privados por instancia en `scans/burp/instances/<ID>/`; anteriores intactos.
CLI: `--verificar URL --proxy-port N --execute --confirm-network` (en TTY, frase
`ENVIAR GET` puede sustituir solo el último flag); `--parar --instance ID --execute`.
Curl usa `--disable` primero, un GET max-time5, sin redirects/retries ni `-k`.
No deriva URL/permiso de sesión ni añade Burp a coordinadores/99. Ver guía03 para
migración de CLI y límites de Community/daemonización.

Antes del análisis básico o web se muestra herramienta, objetivo e intensidad.
Solo una confirmación afirmativa ejecuta. `0` o `!` cancela la pregunta de
objetivo; EOF no inicia herramientas. El menú nunca eleva privilegios.

Los fallos de herramientas son **NO DETERMINADO**, no «sin vulnerabilidades».
El orquestador resume ejecutadas, fallidas y omitidas; los logs conservan el
historial fechado. Una omisión no equivale a una evaluación limpia.

Nuclei se limita a plantillas HTTP con tasa 10/s y concurrencia 2, sin
Interactsh ni comprobaciones de actualización. El flujo web no reemplaza una
prueba autenticada con petición capturada en Burp.

Detalles y verificación aislada en `CyberSecurity-Framework/03_Scanners/README.md`.

## Módulo 04: enumeración guiada sin perder capacidades

`04` permite comprobar herramientas, elegir SSH/FTP/SMB/LDAP/bases de datos/web/API,
ejecutar el flujo completo original, ver resultados del objetivo y acceder a
las **16 entradas**, incluidos auxiliares y ambos generadores.

El menú muestra las operaciones y pide confirmación. Se conservan accesos
anónimos, credenciales por defecto, usuarios, todos los métodos HTTP y fuzzing:
**no son comprobaciones pasivas**. En particular POST/PUT/DELETE/PATCH pueden
modificar datos, NSE `ftp-*` puede ser intrusivo y Redis `KEYS *` puede ser costoso.

Web/API pide URL completa; conserva esquema, puerto, ruta y query. El visor no
atribuye archivos antiguos a la sesión por suposición. Los nuevos resultados
llevan host/puerto y metadata; un fallo no se presenta como «sin hallazgos» ni
reutiliza un resultado previo como actual. Los diagnósticos se conservan fechados.

`0`/`!` cancela la pregunta de objetivo/puerto; EOF o confirmación negativa no
ejecuta herramientas. La CLI histórica sigue disponible y no añade prompts
interactivos nuevos. No se instala nada ni se eleva privilegios automáticamente.

Detalles, riesgos y ejemplos: `CyberSecurity-Framework/04_Enumeration/README.md`.

## Módulo 05: explotación guiada

`05` ofrece un menú guiado con las capacidades de explotación ya disponibles:

1. **Herramientas**: fuerza bruta SSH/FTP, Kerberos, CVE, WiFi, payloads y shells.
2. **Web capturada**: `http_inject.sh`, `sqlmap_request.sh`, `rate_limit_probe.sh` sobre una petición capturada en Burp.
3. **Web por URL/host**: `xss.sh`, `sql_injection.sh`, `web_attack.sh` (fuzzing).
4. **SSH/FTP**: fuerza bruta con hydra.
5. **Bases de datos**: MySQL, PostgreSQL, Redis.
6. **Kerberos**: ataque con kinit aislado.
7. **CVE**: sonda de versión (sin payload).
8. **Payload/shell**: generación de reverse shells.
9. **WiFi**: escaneo con iwlist (requiere interfaz).
10. **Plantillas**: plantillas de explotación.
11. **Flujos completos**: `run_all_attacks.sh`, `run_all_exploits.sh`.
12. **Resultados**: visor de evidencia (`show_results.sh`).
13. **Lista completa**: todas las entradas (reutiliza `run_module_scripts`).
14. **Volver**.

Todas las opciones piden confirmación antes de ejecutar y no elevan privilegios automáticamente. Las hojas capturadas mantienen sus contratos y permisos independientes (`SQLMAP_SI`, `SQLMAP_ENUMERAR`, `SQLMAP_TABLA`).

**Login/rate (2026-11-14):** capturas con ruta relativa necesitan
`BRUTE_ESQUEMA=http|https` o `RATE_LIMIT_ESQUEMA=http|https`; no hay sondeo previo
ni inferencia por puerto. Una URL absoluta capturada aporta esquema solo con
autoridad idéntica a `Host:`; override definido manda y vacío/inválido rechaza.
El modo manual usa `BRUTE_URL` explícita y cuerpo crudo, no el compositor `.req`.
WM1 tuvo RED observado; el arreglo literal de una pasada está implementado,
pendiente de revisión y GREEN autorizado. No se acredita su cuerpo por el antiguo
smoke. Campos ambiguos se rechazan localmente; `.req`
codifica valores nuevos una vez, con presupuesto total1MiB de composición.
Login conserva default200/tope1000 y produce candidatos heurísticos, no prueba
de credencial válida. Rate conserva20/tope200 y `wrong-N`:403 sin señal explícita
corta con NO DETERMINADO/rc1 aunque sea lento; Retry-After/cuota0 y429/503 tienen
precedencia, sin nuevo reintento ni espera de Retry-After. Rechazo/EOF no autoriza
transporte ni descargar diccionario. Las variables `*_SI=1` son consentimientos
específicos existentes por hoja, no autorización global. Límites de tiempo,
codificación, artefactos sensibles y diferencias del modo manual en la guía05.

Detalles, riesgos y ejemplos: `CyberSecurity-Framework/05_Exploitation/README.md` y `docs/EXPLOTACION-2026-11-10.md`.

## Módulo 06: limpieza LOCAL separada

Las entradas originales de post-explotación se conservan. **06.7** muestra
preview (Enter/1), aplicación (2) y cancelar (0/!); EOF no aplica. Solo después
de explicar LOCAL, UID y efectos y obtener consentimiento específico pasa
`--execute --confirm-local-cleanup`. La IP de sesión no es destino ni permiso.
La hoja sin argumentos/`--preview`/`--help` es inerte; `--execute` en TTY requiere
frase exacta `LIMPIAR LOCAL` si no se pasó el flag específico. Desconocidos o
consentimiento solo retornan2 antes de efectos. No sirve un sí global.

Cuatro logs fijos y `.bash_history` se truncan con credenciales actuales, sin
sudo automático: fallos por permisos son parciales veraces/rc1. `history -c`
solo afecta al hijo, nunca a la memoria del shell padre. Snapshot nuevo privado
en `scans/cleanup/<uuid>/last_access.txt`; enlaces/objetos especiales rechazados,
salidas anteriores y `/tmp/last_access.txt` legacy conservados sin migración.
`run_all_post`/99 no adquieren limpieza. Nunca ejecutar cleanup como smoke.
Guía: `CyberSecurity-Framework/06_PostExploitation/README.md`.

## Módulo 07: mantenimiento inalámbrico

Al entrar en **07** aparece un menú específico:

- **1 — Comprobar herramientas**: consulta `command -v` sin ejecutar binarios.
  Informa presencia o ausencia de sudo, ip, iw, airodump-ng, aireplay-ng,
  aircrack-ng, hcitool, bluetoothctl, sdptool y gatttool. No instala nada.
- **2 — Guía y límites**: texto local, sin leer capturas ni validar evidencia.
- **11 — Lista original**: conserva las diez entradas y las confirmaciones del
  listado genérico; abrirlo no ejecuta automáticamente hojas o flujos.
- **0 — Volver**: regresa al menú principal. EOF vuelve sin despachar acciones;
  una opción inválida muestra aviso. Las opciones 1 y 2 pausan al terminar.

La comprobación no eleva privilegios, cambia interfaces/servicios ni transmite
por radio. Presencia en PATH no acredita adaptador compatible, permisos,
funcionamiento operacional o auditoría realizada. El acceso a las operaciones
originales no las convierte en pasivas ni sustituye autorización y revisión
específica; no ejecutar el flujo completo como smoke test.

`wifi_handshake.sh` imprime una guía: **no captura ni verifica automáticamente
un handshake**. El mantenimiento no modifica ni valida operacionalmente las
diez hojas/flujo, y no implementa el plan operacional integral de 07.

Detalles e inventario: `CyberSecurity-Framework/07_Wireless/README.md` y
`USE.md` en ese módulo. Regresión aislada y límites:
`docs/WIRELESS-MANTENIMIENTO-2026-11-11.md`.

## Marcas en la lista de scripts

Las marcas avisan antes de ejecutar:

- **`[intrusiva]`** — escaneo intensivo, fuerza bruta, explotación, persistencia o limpieza: pide confirmación aparte. Ejemplos: `nmap_aggressive.sh`, `hydra_brute.sh`, `rate_limit_probe.sh`.
- **`[manual]`** — usa banderas o subcomandos: escribes la línea de argumentos completa. Ejemplos: `nmap_smart.sh` (si tiene `--flags`), `interface_manager.sh`.
- **`[generador]`** — escribe otro script, no escanea nada. Ejemplos: `enum_smb.sh`, `deepseeenum_web.sh` (escriben el script real en su primera ejecución; `ps_exec.sh` y `linpeas.sh` hacen lo propio).

---

## Informes

### Menú `R`

Desde el menú principal, pulsa `R` para acceder al submenú de informes:

```
1. Informe técnico
2. Informe de cliente
3. Ambos informes
```

El gestor:
1. Pide **cliente** y **auditor** la primera vez y los guarda en `11_Reports/.report_profile` (git-ignored). Enter conserva el valor.
2. Usa el objetivo de la sesión.
3. Ejecuta el motor de informes (`11_Reports/report_engine.py`).
4. Muestra solo los archivos escritos en esa ejecución, respetando salidas personalizadas.
5. Ofrece abrir el HTML del tipo elegido; nunca uno histórico tras error.

El motor lee evidencias existentes: no vuelve a ejecutar los módulos ni
empaqueta evidencias automáticamente. Integra fuentes soportadas de `scans/`
y contexto/metadata de 01, 02, 07, 08 y 10. No mezcla objetivos sin `--todos`
explícito. Sin objetivo ni sesión falla, en lugar de agregar otros clientes.
La sección **Cobertura de evidencias** indica fuentes evaluadas, contexto,
no evaluables y no soportadas. Capturas, etiquetas y referencias CVE no son
por sí solas vulnerabilidades. Detalles en `11_Reports/USE.md`.

### Los dos informes

- **Técnico** (`informe_tecnico.md` y `.html`): hallazgos con severidad, activo, técnica, evidencia (`archivo:línea`), reproducción, recomendación y referencias.
- **Cliente** (`informe_cliente.md` y `.html`): resumen ejecutivo, riesgo de negocio, plan de acción, sin payloads ni rutas internas.

Ambos se generan en `11_Reports/generated/<objetivo>/runs/<id>/`. Cada ejecución
conserva sus documentos y recibo `run.json`, sin sobrescribir informes anteriores.
`--todos` usa raíz `_todos`, sin tratar el host de sesión como alcance agregado.
`--salida`/`REPORT_OUT_DIR` seleccionan raíz: se añade `runs/<id>/` dentro.
Las automatizaciones deben usar `salida`/`archivos` del recibo `--json`.
En09 cada paso de informe reserva `report-<id_paso>/report-profile` y `reports/`
privados; el motor crea otra generación en `reports/runs/<id>/`.09 valida el
recibo stdout y `run.json` concordante antes de consumir/publicar documentos;
no busca HTML plano antiguo ni `latest`. El shim obsoleto conserva nombres
externos fijos al publicar y los rc raw0/3 del motor. No implica que el input
histórico proceda del plan actual. Véase `09_Automation/USE.md` para el estado
acotado de la combinación. **Historia Phase B previa al GREEN:** ficha09
implementada, GREEN aún NOT RUN en aquella entrega.

**Observación acotada del controlador,2026-11-14, sobre82663d7
(`82663d746e1b9347a74c7f7836fa6722f04c92a1`):** selector `--suite` rc0;
60sandbox units,0fallos0errores0SKIP;179integration,0fallos0errores1SKIP.
SKIP explícito: `test_automation_powershell.PowerShellTests.test_ps_mock_contract_and_ast`,
pwsh dinámico ausente del runtime; no acredita Windows. Recibos existentes:
`/tmp/opencode/automation-isolated-7708be2f5ddb4d5fb021a35bccce754b/evidence/`
(`inside-result.json` PASS/rc0/tests_started=true, `host-wait.json` rc0,
`sandbox-units.json`, `suite.json`). Es GREEN del selector en ese SHA, no del
finalfix posterior (GREEN **NOT RUN**). No cierra Task4/Task9/global09 ni toda
la rama, ni acredita nuevas carreras/cancelación, Docker u operación real.
Esta conciliación documental no ejecuta nada ni autoriza repetir el selector;
el siguiente gate es revisión independiente acotada y autorización exacta del controlador.

Masscan JSON y RustScan texto estructurado aportan observaciones de puertos,
combinadas con Nmap sin duplicados TCP/UDP. No acreditan último intento ni
finalización; vacío o truncado no es «sin puertos». Consulte `11_Reports/USE.md`
para formatos admitidos y límites. Rerender genera un nuevo run sin releer fuentes.

### Línea de comandos

```bash
# Envoltorio amigable (slots)
./11_Reports/report_generator.sh [tipo]
# Ejemplo: ./11_Reports/report_generator.sh ambos

# Motor directo
python3 11_Reports/report_engine.py \
  --objetivo 127.0.0.1 --tipo ambos --scans ../scans \
  --salida 11_Reports/generated/127.0.0.1 --cliente "ACME" --auditor "Ana"
```

### Opciones del motor

| Opción | Defecto | Qué hace |
|---|---|---|
| `--objetivo` | objetivo de `.session` | solo entra lo atribuible a ese host |
| `--tipo` | `ambos` | `tecnico` / `cliente` / `ambos` |
| `--scans` | `<repo>/scans` | raíz de resultados |
| `--fuentes` | raíz del framework si scans no se personalizó | árboles anteriores; con scans externo debe seleccionarse explícitamente |
| `--salida` | `11_Reports/generated/<slug>` | raíz de historial: salida real dentro de runs/<id>/ |
| `--cliente` / `--auditor` | perfil / usuario del sistema | portada |
| `--todos` | no | agrega todos los objetivos en un informe multiobjetivo |
| `--incluir-sin-objetivo` | no | añade fuentes no atribuibles, marcadas |
| `--desde-json <ruta>` | no | re-renderiza sin volver a escanear: edita `findings.json` (no el Markdown) y vuelve a generar |
| `--json` | no | imprime run_id, salida efectiva y archivos escritos (incluido run.json); también con rc3 |
| `--abrir` | no | abre el HTML al terminar |

### Perfil de cliente

El perfil se guarda en `11_Reports/.report_profile` (git-ignored) con formato:

```
cliente=ACME
auditor=Ana
```

Se crea la primera vez que usas `R` o puedes editarlo manualmente. Enter conserva el valor.

---

## Evidencias: módulo 10

`10` abre un menú sin adquisición/red ni cambio de TARGET: disponibilidad mediante
`command -v`, importación explícita, listado, verificación, empaquetado, captura,
coordinación offline y lista fija de las tres hojas originales. EOF/cancelar
retorna 0 sin acciones. Nunca ejecuta código recuperado/importado; el modo
preparado tampoco evita confirmaciones sensibles. `done` en fase 10 significa
presencia de evidencia reconocible, **no integridad**.

`evidence_manager.sh --add TIPO ARCHIVO [DESCRIPCION] [--target ETIQUETA]`
acepta `screenshot`, `pcap`, `credential`, `finding` y `proof`. Las rutas relativas
son del llamador y los espacios deben entrecomillarse. Solo archivos regulares,
por copia sin ejecutar ni reemplazar el original; directorios nuevos 700,
archivos 600. No hay atribución por sesión: la etiqueta es explícita y no cambia
scope/targets. Registros nuevos SHA-256, históricos `.meta` MD5 de solo lectura,
sin migración ni elevación automática de confianza.

`--list` no verifica cuerpos y vacío es informativo (0); `--verify` vacío,
huérfanos, corrupción o errores da 1. `--package [NOMBRE]` bloquea ante cualquier
problema y publica datos/metadatos/manifiesto en `11_Reports/evidence/`, sin
scripts/configuración/diagnósticos ni reemplazar salidas. **No hay cifrado** y
puede incluir credenciales: confirme exportación en menú y custodie el resultado.
No certifica autenticidad, firma ni custodia legal.

`auto_capture.sh` exige acciones explícitas: `--web URL` (HTTP/HTTPS sin
credenciales/fragmentos), `--traffic HOST --interface IFACE`,
`--scan HOST --scan-profile basic|full` o `--system` (solo contexto OPERADOR).
Red requiere `--authorize-network`; no es una barrera de alcance. Los subrecursos
y redirecciones web también deben estar autorizados. No hay sudo/instalaciones.
Tráfico: 10 s/100 paquetes por defecto, límites 1–300 s y 1–10000;
web: deadline 60 s; Nmap basic: 100 TCP connect sin NSE/versionado, 120 s;
full: `-sV -p-`, 1800 s, mayor intrusividad. Validaciones PNG/PCAP/finalización
Nmap limitadas, no certifican contenido visual/protocolos/hallazgos.
PCAP válido sin paquetes es `SIN TRÁFICO`. Diagnósticos privados en `logs/runs/`
excluidos de exportación. Supervisión Linux de procesos propios, INT/TERM
130/143, sin éxito del paso interrumpido; no aislamiento de backends hostiles.

`run_all_evidence.sh --offline` lista/verifica; `--capture` coordina selecciones
explícitas. La antigua llamada `<TARGET>` ahora devuelve 2 sin adquirir: bloquea
la captura implícita de 10 desde 99, **no arregla el flujo 99 global**.
Ayuda explícita 0, CLI inválida 2, fallo/parcial 1, éxito solicitado 0.

Guías completas y ejemplos offline sintéticos:
[`10_Evidence/README.md`](../CyberSecurity-Framework/10_Evidence/README.md),
[`USE.md`](../CyberSecurity-Framework/10_Evidence/USE.md) y
[`FLUJO.md`](../CyberSecurity-Framework/10_Evidence/FLUJO.md).
Implementación pendiente de revisión global e integración; stubs no acreditan
compatibilidad operacional.

## Cómo leer los veredictos

### Resultados OSINT

`01_OSINT` no inventa perfiles a partir de un usuario: consulta enlaces del sitio
de referencia, búsquedas de cuentas GitHub y APIs compatibles configuradas en
`K` (Brave para redes, GitHub y Hunter para correos). Sin Brave no hay búsqueda
web general de redes; las fuentes omitidas, bloqueadas o fallidas quedan visibles.
Un candidato no prueba pertenencia y un enlace desde el sitio tampoco acredita
propiedad. No se confunden cuentas GitHub con emails ni certificados con hosts activos.

`run_all_osint.sh <dominio> [archivo] [empresa]` comparte las consultas en una
sesión. Deja archivo vacío para dar empresa sin extraer metadatos. Las rutas de
archivo relativas se resuelven desde el directorio del llamador. En redes puedes
dar empresa, directorio de salida opcional y dominio de referencia opcional.

La fuerza bruta **DNS de subdominios** solo se activa al dar un diccionario local
en el tercer campo de `subdomain_finder.sh` y confirmar `DNS_SI`; el cuarto campo
es la IP de resolver opcional. Nunca se activa en run_all. Máximo 1.000 nombres,
5 consultas DNS/s agregadas y 120 s; controles wildcard previos y resultados
ambiguos separados de los resueltos. No incluye AXFR ni ataques de contraseñas.

Cada ejecución guarda `resultados.json`, `resumen.txt` y `errores.log` en una
carpeta única bajo los directorios ignorados de `01_OSINT` (run_all usa
`domains/`). No usa `scans/` para estos artefactos. Código 0 significa fuentes
intentadas completadas, no cobertura exhaustiva; 1 es parcial/fallo, 2 es entrada
o configuración inválida. El resumen muestra omisiones y límites.

Consulta [el README de OSINT](../CyberSecurity-Framework/01_OSINT/README.md) para
ejemplos, claves compatibles y las limitaciones de theHarvester (omitido en esta
entrega por reintentos/errores opacos). Estos datos no son vulnerabilidades ni
se integran automáticamente en los informes de vulnerabilidades.

### Estados de confianza

- **`confirmado`**: la herramienta demostró explotación o un diferencial concluyente. Ejemplos: `sqlmap` inyectable, `http_inject` confirmado, `SIN FRENO`, CVE de nuclei.
- **`candidato`**: diferencial reproducible que aún no prueba explotación. Ejemplos: `http_inject` fuerte, `sqli_findings` con diferencial.
- **`observacion`**: configuración observada directamente, sin explotar. Ejemplos: puerto abierto, cabecera ausente, auth por contraseña.
- **`descartado`**: eco, catch-all, `429`, timeout. Se cuenta y se explica, no se publica.

### Diferencias importantes

- **`CONFIRMADO` ≠ `FUERTE`**: `CONFIRMADO` es un hallazgo demostrado; `FUERTE` es un candidato que requiere revisión.
- **`NO DETERMINADO` ≠ limpio**: significa que la herramienta no pudo concluir (por ejemplo, sqlmap ante un `429`). Va al apéndice de **no evaluable**, nunca a «sin riesgo».
- **Ausencia de evidencia ≠ evidencia de ausencia**: un `security_headers_*.txt` vacío no significa «faltan cabeceras»; hace falta el `headers_*.txt` pareado con un 2xx/3xx. Si no está, `no_evaluable`.

### Apéndice de no evaluable

El técnico incluye un **Apéndice A: no evaluable** con la fuente y qué falta para poder evaluarla. Ejemplos:
- Archivo vacío y sin el pareado necesario
- Fuente sin objetivo atribuible
- `NO DETERMINADO` de una herramienta

Si ves «N pruebas requieren revisión» en el informe de cliente, mira este apéndice en el técnico.

---

## Alcance y seguridad

### Alcance

Todos los scripts deben ejecutarse dentro del alcance definido en `00_Config/scope.yaml`. El flujo completo (`99`) lo comprueba y pide confirmación.

El motor de informes **no parsea** `scope.yaml` en v1 (evita depender de PyYAML) y **no bloquea**: la portada declara el alcance como el objetivo de sesión.

### Seguridad

- Los escaneos van a `scans/<herramienta>/` en la raíz del repositorio, se lance el script desde donde se lance. Los artefactos OSINT quedan en los directorios ignorados de `01_OSINT` descritos arriba.
- `scans/` está en `.gitignore`: contiene IPs y hallazgos de cada sesión, no se sube al repositorio.
- Los scripts intrusivos (`[intrusiva]`) piden confirmación aparte.
- Nunca ejecutes `99` como prueba de humo: encadena fases activas con fuerza bruta/explotación; no añade Burp ni limpieza excluidos por sus coordinadores.

### Herramientas no instaladas

Si una herramienta no está instalada, el script avisa y continúa (o sale con error, según el caso). Los resultados parciales se guardan en `scans/` y los errores en `scans/<herramienta>/errores.log`.

---

## Forense: módulo 08

`08` abre un menú específico sin lanzar herramientas ni usar la IP de sesión
como archivo/identidad: dependencias, strings/logs/PCAP/Volatility offline,
disco/recuperación, timeline, adquisición local explícita, flujo y visor.
`11` conserva las diez entradas originales más el visor; `0`, `!` o EOF salen
sin completar una selección ni activar defaults sensibles.

Selecciona archivos explícitos. Cada analizador obtiene copia independiente,
hash y permisos privados (700/600); prever coste de espacio/lectura y atime.
Disco no monta por defecto; solo copia confirmada con opciones específicas de
filesystem. Físico/ddrescue es modo explícito sin hash exhaustivo del original.
Windows Volatility v2/v3 offline requiere perfil/símbolos según backend; RAM Linux
adquirida no es Windows. No descargas de símbolos o adquisición offline implícita.

Requirements sin flags solo comprueba PATH; instalar/adquirir/montar y consultar
fuentes locales exige confirmaciones directas independientes, además del gestor.
Flujo local denegado/fallido bloquea dependientes, sin capturas históricas por glob.
CLI hojas0=completo,1=parcial/fallo/cancelación,2=uso/precondición. COMPLETADO no
prueba ausencia de incidentes ni memoria íntegra. El visor muestra resúmenes,
no cuerpos, y no revive resultados antiguos como vigentes. No atribuye evidencia
a IP ni añade un parser al motor11. Salidas externas requieren privacidad y
exclusión git propias. El verificador solo acredita coherencia de metadata y
artefactos privados, no integridad actual del original/custodia legal.

Guía detallada, CLI, tokens, sistemas soportados y límites:
[`08_Forensics/USE.md`](../CyberSecurity-Framework/08_Forensics/USE.md).
Estado de entrega/pruebas/revisión:
[`FORENSE-INTEGRAL-2026-11-11.md`](FORENSE-INTEGRAL-2026-11-11.md).

## Problemas frecuentes

### Herramienta no instalada

**Síntoma:** el script dice «herramienta no encontrada» o «command not found».

**Solución:** instala la herramienta con `apt` o verifica que está en el `PATH`. El gestor funciona sin herramientas de pentesting; cada script avisa si falta la suya.

### `errores.log`

**Síntoma:** un script termina con 0 hallazgos pero sospechas que falló.

**Solución:** mira `scans/<herramienta>/errores.log`. Si está vacío, el script terminó sin errores. Si tiene contenido, la herramienta falló (no el script).

### Sin objetivo

**Síntoma:** el motor de informes dice «sin objetivo» o genera un informe multiobjetivo.

**Solución:** define el objetivo con `T` o edita `00_Config/.session`. Si quieres incluir todo, usa `--todos` o `--incluir-sin-objetivo`.

### Informe vacío

**Síntoma:** el informe dice «0 hallazgos» o «no hay datos evaluable».

**Causas:**
1. No se ejecutó ningún escáner (no hay archivos en `scans/`).
2. El objetivo de sesión no coincide con los archivos (atribución).
3. Todos los archivos son `no_evaluable` (vacíos, sin pareado, `NO DETERMINADO`).

**Solución:** verifica que hay resultados en `scans/`, que el objetivo es correcto y que las herramientas terminaron sin errores.

### `429` / `503` en los resultados

**Síntoma:** ves `429` o `503` en los archivos de `scans/`.

**Significado:** la herramienta fue frenada (rate limiting). No es un hallazgo, es una incidencia de ejecución. El motor lo clasifica como `descartado` o `no_evaluable`, según el caso.

**Solución:** revisa `errores.log` y considera reducir la velocidad de escaneo o respetar `Retry-After`.

### El informe de cliente no menciona un hallazgo

**Síntoma:** el técnico menciona un hallazgo pero el de cliente no.

**Causa:** el informe de cliente solo puede afirmar lo que está en `hallazgos` con `confianza=confirmado`. Los `candidato` se mencionan solo como recuento («N pruebas requieren revisión») y los `observacion` van a la sección de endurecimiento, nunca como explotados.

**Solución:** mira el técnico para ver el detalle, o espera a que el candidato se confirme con una prueba adicional.

---

## Asistente IA local

La tecla `I` abre un Asistente que explica los hallazgos del objetivo de sesión, el
informe generado con `R` y la documentación del framework, citando `ruta:líneas`. **No
ejecuta nada** y sus borradores de informe requieren revisión humana. Usa Ollama si está
disponible; si no, funciona en modo determinista. Opciones: 1 entender resultados,
2 explicar el informe, 3 ayudar a redactarlo, 4 dudas, 5 conversación nueva.
Necesita objetivo (`T`) y, para 2 y 3, informe (`R`).

Por defecto usa un modelo generador pequeño (`qwen2.5-coder:0.5b`) y responde
apoyándose en las fichas versionadas de `00_Config/lib/ai/fichas/` (se regeneran con
`./ai_assistant.py fichas` y se reindexan con `./ai_assistant.py reindexar`). Los
embeddings (`paraphrase-multilingual` o el más ligero `all-minilm`, activables con
`usar_embeddings`) son opcionales y mejoran la búsqueda de sinónimos; sin ellos se usa
BM25 sobre las fichas. La conversación reciente y el resumen se guardan redactados en
una memoria persistente por objetivo (`09_Automation/ai/data/memoria/<slug>.json`, o
`sin_objetivo` si no hay objetivo fijado); la opción 5 borra esa memoria (y el resumen
guardado si no eliges conservarlo). Guía completa, instalación de Ollama, estados de
embeddings y solución de problemas en `docs/ASISTENTE-IA-2026-11-17.md`.

---

## Dependencias

La tecla `D` abre un reporte de qué herramientas usa el framework y están
presentes o no, agrupadas por módulo, más dos opciones para instalar lo que
falta:

```
  D) Dependencias (N paquetes por apt)
     1) Instalar dependencias (elegir de la lista)
     2) Instalar/verificar herramientas adicionales (Ollama, avml, nmap-vulners)
     0) Volver al menú principal
```

- **Opción `1`** instala por `apt` (con `sudo apt-get install -y`, una sola
  confirmación escribiendo `instalar`) los paquetes de la lista que
  correspondan a binarios ausentes; nunca repite un paquete ya cubierto por
  otro binario del mismo paquete (p. ej. los tres binarios de
  `aircrack-ng`).
- **Opción `2`** cubre tres herramientas que **no** se instalan por `apt` y
  que hasta ahora solo aparecían documentadas en el reporte:
  - **Ollama**: si falta el binario, ejecuta su instalador oficial
    (`curl -fsSL https://ollama.com/install.sh | sh`), que puede pedir la
    contraseña de `sudo` por su cuenta e instala un servicio en segundo
    plano. Si el binario ya está pero falta el runner `llama-server` (la
    causa del error HTTP 500 al generar), descarga el paquete oficial y
    extrae **solo** `lib/ollama`, sin tocar tus modelos ni el servicio.
    La descarga muestra el progreso en MiB y reparte el archivo en varias
    conexiones paralelas; la comprobación de versión tiene un timeout de
    10 s para no quedarse colgada si `ollama serve` está pausado.
    Confirmación: escribir `OLLAMA_SI`. Si Ollama queda completo (recién
    instalado, reparado o ya presente de antes), se ofrece además un
    **catálogo de 4 modelos**, cada uno con su descripción honesta en el
    propio menú — nunca solo un nombre:
    1. **General**: el modelo que ya recomienda el asistente de IA (tecla
       `I`) según la RAM/GPU de esta máquina. Sin entrenamiento específico
       de seguridad.
    2. **Qwen2.5-Coder** (librería **oficial** de Ollama, Alibaba):
       recomendación principal del catálogo. No es un modelo "de
       ciberseguridad", pero los benchmarks prácticos de seguridad
       ofensiva lo señalan por encima de los modelos etiquetados de
       seguridad. Apache-2.0 en todos los tamaños salvo el de 3B (licencia
       Qwen Research, más restrictiva).
    3. **Foundation-Sec-8B-Instruct** (Cisco Foundation AI): el único
       especialista real en ciberseguridad del catálogo, preentrenado con
       datos de seguridad, Apache-2.0. Tamaño fijo ~8B.
    4. **DeepHat / WhiteRabbitNeo** (comunidad): proyecto de investigación
       en seguridad presentado **sin censura a propósito** (las barreras
       de seguridad del modelo están quitadas deliberadamente). No es una
       subida oficial de una empresa; se ofrece igual, con este aviso
       siempre visible antes de confirmar.

    Antes de lanzar la descarga de cualquiera de los cuatro, el gestor
    compara la RAM libre de la máquina contra lo que ese tamaño necesita.
    Si no alcanza, **no descarga nada**: muestra el error con las cifras
    reales (libre vs. necesaria) y deja elegir otro tamaño. Para forzarlo
    a sabiendas de que puede ir muy lento o colgarse, escribe
    `CONTINUAR_IGUAL` cuando se pregunte; cualquier otra entrada cancela
    solo esa descarga en concreto, no el resto del menú.
  - **avml** (adquisición de memoria, usado por el módulo forense): descarga
    el binario de las *releases* de GitHub (`microsoft/avml`) a
    `/usr/local/bin/avml` con `sudo`. Confirmación: escribir `AVML_SI`. **No
    hay suma de verificación oficial publicada** para este binario: la
    integridad depende de HTTPS y del dominio de GitHub, no de una firma —
    el propio mensaje de confirmación lo dice. Si ya tienes un token de
    GitHub guardado (tecla `K`), se usa para evitar el límite de 60
    peticiones/hora sin autenticar; si no, se pregunta una vez, de forma
    explícitamente opcional (Enter para omitir, nunca se imprime el valor).
  - **nmap-vulners** (script NSE usado por el módulo de escáneres): clona
    `vulnersCom/nmap-vulners` de GitHub y copia `vulners.nse` a
    `/usr/share/nmap/scripts/` con `sudo`, y ejecuta
    `sudo nmap --script-updatedb` al terminar. Confirmación: escribir
    `NMAP_VULNERS_SI`.

  Cada una de las tres pide su propia confirmación con un texto distinto
  (riesgo y tamaño de *esa* descarga en concreto) — nunca una sola palabra
  que autorice las tres a la vez. Al terminar, vuelve a mostrar el reporte
  completo para que veas el resultado (✓/✗) sin salir del menú.

- **`lime` y `volatility` (v2) siguen solo informativos**, exactamente como
  antes: no tienen entrada en la opción `2`. `lime` es un módulo de kernel
  que se compila contra el kernel exacto de cada máquina — automatizarlo
  cruzaría la decisión ya tomada en el módulo forense de nunca cargar un
  módulo de kernel por cuenta propia. `volatility` (v2) está descontinuado a
  favor de `volatility3`, que la opción `1` ya instala por `apt`.

---

## Claves de API

Las herramientas de OSINT y de reconocimiento leen sus claves de API de ficheros y bases
de datos distintos, y cuando falta una clave casi ninguna lo dice: theHarvester y h8mail
siguen arrancando y devuelven menos resultados. El framework centraliza las claves en un
único registro (`00_Config/credentials/api-keys.yaml`, ignorado por git) y escribe desde
ahí los ficheros de cada herramienta.

Entra con `K` en el menú principal, o con **`00 → 5. scripts/api_keys.py`**.
Ambas entradas abren el mismo menú guiado: no debes escribir subcomandos ni
pegar claves en una línea de argumentos. Desde `00`, la opción `0` vuelve al
módulo de configuración; desde `K`, vuelve al menú principal.

```
  K) Claves de API  (6 herramientas · N con claves · M vacías)
     1) Pedir las claves que falten en cada herramienta
     2) Pedir las claves de una herramienta
     3) Ver el estado detallado
     4) Sincronizar el registro con las herramientas
     5) Importar lo que ya tienen las herramientas
     0) Volver al menú principal
```

- **Pedir** (`2` o la CLI `pedir <herramienta> [--campo X]`): sin `--campo` pregunta solo
  los campos vacíos. Enter deja el campo como está; `-` lo borra también del fichero de la
  herramienta. Con terminal no se ve lo que tecleas; por tubería avisa de que el eco es
  visible. No acepta valores con espacios: parece texto, no una clave. Si la clave tiene
  menos de 8 caracteres avisa (no bloquea): puede ser un error de tecleo.
- **Estado** (`3`): tabla con las claves puestas y el estado de cada herramienta.
  - `puesta (sin verificar)` — hay valor, no se ha probado contra el servicio.
  - `puesta (h8mail necesita -c)` — h8mail solo lee su INI si lo llamas con `-c`.
  - `vacía` — la herramienta está inicializada y no hay ningún valor.
  - `sin inicializar` — la herramienta no tiene todavía su fichero o base de datos.
  - `no instalada` — ni binario ni fichero.
  - `diverge` — la herramienta guarda un valor que el registro no explica; `5` lo importa.
- **Sincronizar** (`4`): vuelca el registro en todas las herramientas que ya tengan fichero
  o valores; no crea ficheros vacíos.
- **Importar** (`5`): trae al registro lo que la herramienta ya tenía.

Ninguna salida muestra el valor de una clave: solo presencia y longitud. El registro no
sustituye a las herramientas: si borras `api-keys.yaml`, las claves que ya estaban en sus
ficheros siguen ahí (`sincronizar`/`importar` las recuperan).

### Las otras opciones de configuración

- **`00 → 1`** ejecuta cuatro comprobaciones de solo lectura (validación,
  verificación, resumen de objetivos y estado de claves). No abre asistentes ni
  importa/sincroniza claves. Si un paso falla, continúa y termina con código 1,
  sin anunciar éxito global; los errores de herramientas quedan visibles.
- **`00 → 2`** abre el asistente de objetivos y pide confirmar antes de escribir.
- **`00 → 3/4`** comprueban archivos y estructura; devuelven 1 si falta algo.
- **`00 → 6`** muestra el resumen actual de objetivos, sin modificarlos. La CLI
  permite exportar JSON/CSV; un archivo ausente, ilegible o una salida no
  escribible produce error claro y código 1, no un traceback ni éxito silencioso.

«Ejecución directa» significa que no hacen falta argumentos externos. El
asistente muestra sus preguntas y las comprobaciones muestran sus resultados.
La CLI directa de api_keys sigue requiriendo un subcomando; el gestor evita
invocarla vacía al abrir el menú guiado.

---

## Referencia rápida de comandos

### Arranque y navegación

```bash
./cyber_framework.sh          # Arrancar el gestor
T                              # Cambiar objetivo
K                              # Claves de API
R                              # Generar informes
99                             # Flujo completo
?                              # Ayuda
Q                              # Salir
```

### Informes

```bash
# Desde el gestor
R → 1 (técnico) / 2 (cliente) / 3 (ambos)

# Desde la línea de comandos
./11_Reports/report_generator.sh ambos
python3 11_Reports/report_engine.py --objetivo 127.0.0.1 --tipo ambos

# Re-renderizar desde JSON
python3 11_Reports/report_engine.py --desde-json 11_Reports/generated/127.0.0.1/findings.json
```

### Configuración

```bash
nano 00_Config/scope.yaml      # Editar alcance
nano 00_Config/targets.txt     # Editar objetivos
nano 11_Reports/.report_profile # Editar perfil de cliente
```

### Claves de API

```bash
H=00_Config/scripts/api_keys.py
python3 $H estado                     # Tabla de estado
python3 $H estado --json              # Lo mismo, para scripts
python3 $H estado --faltan shodan     # 0 = completa, 1 = faltan, 2 = no existe
python3 $H pedir theharvester         # Pide las vacías, una por una
python3 $H pedir shodan --campo key   # Una concreta (Enter conserva, '-' borra)
python3 $H sincronizar                # Registro → ficheros de herramienta
python3 $H importar amass             # Fichero de herramienta → registro
```

### Verificación

```bash
cd 00_Config && ./scripts/validate_config.sh
```

```bash
cd CyberSecurity-Framework
./tests/run_tests.sh           # Librería del gestor y forma de Uso: de cada script
./tests/run_e2e.sh             # Script recibe argumento tecleado
./tests/run_smoke.sh           # Navegación del menú
./tests/run_reports.sh         # Motor de informes
bash ./tests/run_ai.sh         # Asistente IA local
bash ./tests/run_wizard.sh     # Asistente de configuración
```

### Resultados

```bash
tree scans/                    # Ver todos los resultados
tree 11_Reports/generated/     # Ver informes generados
cat scans/<herramienta>/errores.log  # Ver errores de una herramienta
```

---

## Documentación adicional

- `AGENTS.md`: conocimiento operativo, cómo están hechas las cosas y por qué.
- `docs/CLEANUP-2026-10-30.md`: sesión de limpieza, 44 ficheros en cuarentena, 8 bugs corregidos.
- `docs/GESTOR-2026-10-30.md`: diseño del gestor, parser de `Uso:`, sesión, estado de fases.
- `docs/SCANS-PATHS-2026-10-30.md`: por qué todos los resultados van a `<repo>/scans/`.
- `docs/ARREGLOS-FRAMEWORK-2026-10-31.md`: once fixes tras la primera prueba real.
- `docs/BURP-HTTP-INJECT-2026-10-31.md`: Burp y `http_inject.sh`.
- `docs/SQLMAP-Y-FRENOS-2026-10-31.md`: sqlmap, `Retry-After` y rate limiting.
- `docs/RATE-LIMIT-2026-10-31.md`: prueba de rate limiting.
- `docs/PATHS-KALI-2026-10-31.md`: rutas absolutas y relativas en Kali.
- `docs/ASISTENTE-IA-2026-11-17.md`: Asistente IA local (tecla `I`).

---

**Última actualización:** 2026-11-10
