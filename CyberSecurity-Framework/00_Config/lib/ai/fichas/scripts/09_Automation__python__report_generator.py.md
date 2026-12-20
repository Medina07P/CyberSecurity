# Script: 09_Automation/python/report_generator.py

Módulo: 09
Tipo: script
Para qué sirve: shim preview; motor11 --json, valida generación propia y publica nombres fijos externos
Entrada: Uso: python3 report_generator.py --input <DIR> --output <FILE> --target <HOST>
Efectos y límites: no consume HTML legacy/latest; históricos del input explícito; Linux renameat2 mismo filesystem, EXDEV conserva originales
Peligroso: no
Generador: no
