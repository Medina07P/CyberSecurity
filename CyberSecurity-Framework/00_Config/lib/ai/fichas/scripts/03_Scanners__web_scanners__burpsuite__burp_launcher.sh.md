# Script: 03_Scanners/web_scanners/burpsuite/burp_launcher.sh

Módulo: 03
Tipo: script
Para qué sirve: apertura GUI/manual sin curl; estado inerte; GET separado y parada propia acreditada
Entrada: Uso: ./burp_launcher.sh [puerto] | Ejemplo: ./burp_launcher.sh 8080
Efectos y límites: curl --disable primero; HTTP no certifica captura; recibos privados por instancia, legacy intacto; no señales por nombre/PID ambiguo ni control de daemon garantizado
Peligroso: no
Generador: no
