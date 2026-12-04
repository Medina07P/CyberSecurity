#!/bin/bash
# Capa de entrada del gestor: pruebas sintéticas de prompt.bash, sin terminal
# real, red, sudo ni hojas. Al terminar comprueba que no se tocaron el alcance,
# los objetivos ni las evidencias de scans/.
FW="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONDONTWRITEBYTECODE=1
python3 - "$FW" <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

fw = Path(sys.argv[1])
paths = [fw/'00_Config/scope.yaml', fw/'00_Config/targets.txt',
         fw/'00_Config/credentials/api-keys.yaml']


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).digest() if path.exists() else None


def scans_fingerprint():
    root = fw/'scans'
    if not root.exists():
        return None
    items = []
    for path in sorted(root.rglob('*')):
        rel = path.relative_to(fw).as_posix()
        if path.is_file():
            if path.stat().st_size <= 1024 * 1024:
                items.append((rel, hashlib.sha256(path.read_bytes()).hexdigest()))
            else:
                items.append((rel, path.stat().st_size))
        else:
            items.append((rel, 'dir'))
    return items


before = [fingerprint(path) for path in paths]
scans_before = scans_fingerprint()
pycache_before = {str(d.relative_to(fw)) for d in fw.rglob('__pycache__')}
result = subprocess.run([sys.executable, '-m', 'unittest', 'discover',
                         '-s', str(fw/'tests'), '-p', 'test_manager_*.py', '-v'],
                        cwd=str(fw))
if before != [fingerprint(path) for path in paths]:
    print('FALLO: se alteró configuración real (scope, targets o claves)', file=sys.stderr)
    sys.exit(1)
if scans_before != scans_fingerprint():
    print('FALLO: se alteró el árbol de scans/', file=sys.stderr)
    sys.exit(1)
new_pycache = {str(d.relative_to(fw)) for d in fw.rglob('__pycache__')} - pycache_before
if new_pycache:
    print('FALLO: las pruebas dejaron __pycache__ en el árbol', file=sys.stderr)
    sys.exit(1)
print('Guardas de scope, targets y scans: intactas')
sys.exit(result.returncode)
PY
