# Opción: `lista.E`

Módulo: principal
Tipo: opción
Para qué sirve: Repetir la última hoja no peligrosa (vuelve a pedir los datos)
Entrada: `E` o `e`; solo si la última hoja ejecutada pertenece a este módulo, no es peligrosa (no está en `dangerous.txt`) y no es una identidad estable (`ps_exec.sh`, `enum_smb.sh`)
Efectos y límites: vuelve a ejecutar la última hoja con `execute_script`; no reutiliza valores anteriores: vuelve a pedir todos los datos, incluidos los secretos; sin hoja repetible responde como opción no válida
