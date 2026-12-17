# Pausa — diagnóstico y corrección de pruebas globales

El usuario pidió arreglar los fallos globales, pero **primero detenerse y
limpiar la ventana de contexto**. No iniciar trabajo hasta que pida reanudar.
Esta nota solo conserva el estado; no hay diseño/plan nuevo aprobado ni fixes.

## Estado actual

- Checkout principal `/home/kali/Documentos/CyberSecurity`, rama develop.
- HEAD `8435c05`: documentación de integración11; código integrado `1682fa1`.
- Módulo11 ya integrado por petición expresa:175tests/rc0/GUARD OK posmerge.
  Seis regresiones pertinentes rc0 en copia sintética. No repetir implementación.
- Únicos cambios locales previos a esta nota: `00_Config/scope.yaml` y
  `00_Config/targets.txt`. Preservarlos; NO revertir, commitear ni usarlos de
  fixtures. No push. La nota de pausa y AGENTS se dejan sin commit.
- Worktree/rama de informes y logs conservados; integración detallada en
  `docs/INTEGRACION-11-2026-11-14.md`.

## Trabajo que el usuario quiere retomar

Corregir la suite global antigua y diagnosticar su timeout. No iniciar otro
módulo ni retirar capacidades para hacer pasar los tests. Separar defectos de
tests de defectos del producto; reproducir antes de cambiar código (TDD).

## Hallazgos y grado de certeza

Log original: `/tmp/opencode/reports-regressions-am04kmwl/run_tests.sh.log`.
Fue una copia git con HOME/config sintéticos, con timeout global180s.

1. **Recuentos fijos:** `CyberSecurity-Framework/tests/run_tests.sh:68–81`
   exige118scripts y45con varios parámetros; esa ejecución observó122/51.
   Revisar inventario/contrato y mantener una prueba significativa; no cambiar
   números a ciegas ni confundir estos fallos con una herramienta rota.
2. **Dos tests SQLi buscan ruta antigua:** en líneas551–558 buscan
   `sqli_findings_192.0.2.1.txt` y `sqli_findings_192.0.2.2.txt`.
   `05_Exploitation/web/sql_injection.sh:52–53` incorpora puerto al SLUG:
   `sqli_findings_192.0.2.1_443.txt`. Desajuste confirmado por inspección;
   todavía falta reproducir y comprobar registros/conteos correctos del fixture.
   No afirmar detección SQLi válida solo por este diagnóstico de ruta.
3. **Cleanup de fixtures HTTP:** el log muestra `rm -f` aplicado a directorios
   `scans/web/http_inject_127.0.0.1_<puerto>`. Localizar su propietario y cleanup;
   no ampliar borrados sobre árboles compartidos ni evidencia real.
4. **Timeout sin causa determinada:** el límite180s se agotó durante el bloque
   HTTP XSS/cmd/SSTI. No se ha probado bloqueo ni lentitud concreta. Medir tiempos
   por bloque y revisar procesos/reintentos/límites, sin aumentar timeout a ciegas.
   Esa ejecución llegó a imprimir cuatro fallos; no es el total de una suite
   completa. Otros cierres históricos reportan números distintos: no mezclarlos.

El timeout dejó tres servidores propios http_target huérfanos; se identificaron
por argv completo del sandbox y se detuvieron con TERM en esta sesión.
No inventar procesos nuevos activos ni matar por nombre genérico.

## Seguridad y metodología al reanudar

- Leer AGENTS, esta nota y cargar las skills aplicables antes de actuar.
- **Nunca ejecutar run_tests.sh en este checkout con datos reales.** El runner
  antiguo elimina carpetas/logs compartidos y puede lanzar herramientas contra
  fixtures. Preparar copia limpia git con fuentes actuales y configuración/HOME/
  sesión sintéticos, PATH controlado/stubs y red externa bloqueada.
- No usar flujo99 como smoke test, no escáneres reales, adquisiciones, sudo,
  instalaciones, credenciales ni objetivos reales.
- Preservar logs, registrar tiempos y limpiar solo recursos propios verificables.
- Aplicar systematic-debugging/TDD: test rojo por causa, fix mínimo, verde y
  regresiones pertinentes. No declarar rama completa verde sin suite completa.
- La autorización pendiente es para esos arreglos tras reanudar; no autoriza
  push ni una nueva integración automática. La petición de merge anterior solo
  cubría el módulo11 y ya se ejecutó.

## Mensaje para retomar

«Continúa con los arreglos de las pruebas globales; lee
docs/RETOMAR-PRUEBAS-GLOBALES-2026-11-14.md».
