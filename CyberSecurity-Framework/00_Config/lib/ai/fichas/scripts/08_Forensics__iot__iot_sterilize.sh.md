# Script: 08_Forensics/iot/iot_sterilize.sh

Módulo: 08
Tipo: script
Para qué sirve: borrado y formato vfat opcional con verificación de ceros/firma
Entrada: Uso: ./iot_sterilize.sh <DEVICE> --size-mib N [--wipe zeros|urandom|both] [--passes N] [--filesystem none|vfat] | Ejemplo: ./iot_sterilize.sh /dev/sdb --size-mib 14901
Efectos y límites: destructivo irreversible; recibo fuera de runs; no certifica borrado seguro
Peligroso: sí
Generador: no
