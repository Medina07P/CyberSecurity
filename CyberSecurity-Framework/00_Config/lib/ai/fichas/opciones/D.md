# Opción: `D`

Módulo: 00
Tipo: opción
Para qué sirve: Dependencias
Entrada: `D` o `d`; opciones `0-2` (`1` instalar de la lista, `2` herramientas adicionales, `0` volver); en instalación números separados por espacio, `todas`, `0` o `!` cancela
Efectos y límites: abre `dependencies_menu`; muestra estado de binarios; instala por `sudo apt-get install -y` solo con confirmación literal `instalar`; lo no-apt (Ollama, avml, nmap-vulners, lime, volatility…) no se instala por apt; opción `2` instala/verifica Ollama, avml y nmap-vulners y ofrece catálogo de modelos con guardrail de recursos y `CONTINUAR_IGUAL`; si falta la biblioteca vuelve sin ejecutar
