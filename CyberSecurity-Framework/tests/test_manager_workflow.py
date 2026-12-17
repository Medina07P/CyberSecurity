"""Task 4: ejecutores 08/10 exponen UI_LAST_* y `full_workflow` (99) es honesto.

Los ejecutores de 08_Forensics/10_Evidence fijan `UI_LAST_SCRIPT`, `UI_LAST_RC`
y `UI_LAST_STATUS` (ok/fail/cancel) antes de cada `return`. `full_workflow` y
`run_recon_phase` se extraen del gestor por texto (mismo corte que
`tests/test_manager_execute.py`), se les anteponen stubs mínimos y se ejecutan
en un framework sintético bajo `tmp`. Nada de red, sudo, hojas reales ni tocar
configuración/evidencia del árbol.
"""

import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

FW_SRC = Path(__file__).resolve().parents[1]
MANAGER = FW_SRC / 'cyber_framework.sh'
LIB = FW_SRC / '00_Config' / 'lib'

NINE_PHASES = [
    ('00_Config', 'run_all_config.sh'),
    ('01_OSINT', 'run_all_osint.sh'),
    ('02_Recon', 'run_all_recon.sh'),
    ('03_Scanners', 'run_all_scanners.sh'),
    ('04_Enumeration', 'run_all_enum.sh'),
    ('05_Exploitation', 'run_all_exploits.sh'),
    ('06_PostExploitation', 'run_all_post.sh'),
    ('10_Evidence', 'run_all_evidence.sh'),
    ('11_Reports', 'run_all_reports.sh'),
]

PREAMBLE = """\
#!/bin/bash
CYAN= RED= GREEN= YELLOW= DIM= WHITE= BOLD= NC=
FRAMEWORK_DIR={fw}
CALLS={calls}
ASK_CALLS={ask_calls}
clear_screen() {{ :; }}
pause() {{ :; }}
session_target() {{ printf '192.0.2.10\\n'; }}
scope_allows() {{ return 0; }}
sleep() {{ :; }}
"""

ASK_DISTINGUISH = """\
ask_confirm() {{
    printf '%s\\n' "$1" >> "$ASK_CALLS"
    case "$1" in
        *"Ejecutar el flujo completo"*) return 0 ;;
        *"Continuar con la siguiente fase"*) return {continuar} ;;
        *) return 0 ;;
    esac
}}
"""


def extract(name):
    body = MANAGER.read_text(encoding='utf-8')
    return body.split(f'\n{name}() {{\n', 1)[1].partition('\n}')[0]


def marker(out, key):
    for line in out.splitlines():
        if line.startswith(key + '='):
            return line.split('=', 1)[1]
    return None


class ManagerWorkflowTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR') or None)
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.fw = self.tmp / 'CyberSecurity-Framework'
        self.fw.mkdir(parents=True)
        self.calls = self.tmp / 'calls'
        self.ask_calls = self.tmp / 'ask_calls'

    # ─── Ejecutores 08/10 ────────────────────────────────────
    def _run_executor(self, lib, source_cmd, call, setup=None):
        if setup:
            setup(self.fw)
        script = self.tmp / 'run_executor.sh'
        script.write_text(
            '#!/bin/bash\n'
            + f'FRAMEWORK_DIR={shlex.quote(str(self.fw))}\n'
            + f'source {shlex.quote(str(lib))}\n'
            + 'ask_confirm() { return 0; }\n'
            + source_cmd
            + call
            + '\nrc=$?\n'
            + "printf '__RC=%s\\n__STATUS=%s\\n__SCRIPT=%s\\n__CALL_RC=%s\\n' "
            + '"${UI_LAST_RC-}" "${UI_LAST_STATUS-}" "${UI_LAST_SCRIPT-}" "$rc"\n',
            encoding='utf-8')
        return subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', str(script)],
            input='', text=True, capture_output=True,
            env={**os.environ, 'TERM': 'xterm'}, cwd=str(self.fw), timeout=15)

    def test_evidence_executor_sets_status(self):
        # ruta no canónica: 10_Evidence/proofs/evil.sh no está en el allowlist → rc 2
        r = self._run_executor(
            LIB / 'evidence_menu.bash', '', 'evidence_execute_script 10_Evidence/proofs/evil.sh 10_Evidence')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '2', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'fail', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__RC'), '2', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__SCRIPT'), '10_Evidence/proofs/evil.sh', r.stdout + r.stderr)

    def test_forensics_executor_sets_status(self):
        # ruta no canónica: 08_Forensics/analysis/../../evil.sh no es hoja permitida → rc 2
        r = self._run_executor(
            LIB / 'forensics_menu.bash', f'source {shlex.quote(str(LIB / "params.bash"))}\n',
            'forensics_execute_script 08_Forensics/analysis/../../evil.sh 08_Forensics')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '2', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'fail', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__RC'), '2', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__SCRIPT'), '08_Forensics/analysis/../../evil.sh', r.stdout + r.stderr)

    # ─── full_workflow / run_recon_phase ─────────────────────
    def _run_workflow(self, ask_stub, exec_stub, name='run_workflow.sh'):
        script = self.tmp / name
        script.write_text(
            PREAMBLE.format(
                fw=shlex.quote(str(self.fw)),
                calls=shlex.quote(str(self.calls)),
                ask_calls=shlex.quote(str(self.ask_calls)))
            + ask_stub
            + exec_stub
            + '\nrun_recon_phase() {\n' + extract('run_recon_phase') + '\n}\n'
            + 'full_workflow() {\n' + extract('full_workflow') + '\n}\n'
            + 'full_workflow\nrc=$?\n'
            + "printf '__CALL_RC=%s\\n' \"$rc\"\n",
            encoding='utf-8')
        return subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', str(script)],
            input='', text=True, capture_output=True,
            env={**os.environ, 'TERM': 'xterm'}, cwd=str(self.fw), timeout=30)

    def test_full_workflow_reports_failure_and_returns_1(self):
        # framework temporal con 00_Config (exit 0) y 01_OSINT (exit 4)
        (self.fw / '00_Config').mkdir()
        (self.fw / '00_Config' / 'run_all_config.sh').write_text('#!/bin/bash\nexit 0\n')
        (self.fw / '01_OSINT').mkdir()
        (self.fw / '01_OSINT' / 'run_all_osint.sh').write_text('#!/bin/bash\nexit 4\n')
        ask_stub = ASK_DISTINGUISH.format(continuar=1)
        exec_stub = """\
execute_script() {
    printf '%s\\n' "$1" >> "$CALLS"
    case "$1" in
        *00_Config/run_all_config.sh) UI_LAST_STATUS=ok; UI_LAST_RC=0 ;;
        *01_OSINT/run_all_osint.sh) UI_LAST_STATUS=fail; UI_LAST_RC=4 ;;
        *) UI_LAST_STATUS=ok; UI_LAST_RC=0 ;;
    esac
    return 0
}
"""
        r = self._run_workflow(ask_stub, exec_stub)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '1', r.stdout + r.stderr)
        self.assertIn('1 OK', r.stdout, r.stdout + r.stderr)
        self.assertIn('1 fallida', r.stdout, r.stdout + r.stderr)
        self.assertNotIn('Flujo de auditoría completado', r.stdout, r.stdout + r.stderr)
        # «¿Continuar...» denegada tras la primera falla → resto de fases no ejecutadas
        self.assertIn('7 no ejecutadas', r.stdout, r.stdout + r.stderr)
        called = self.calls.read_text().splitlines() if self.calls.exists() else []
        self.assertEqual(len(called), 2, called)

    def test_full_workflow_cancel_stops_without_asking(self):
        (self.fw / '00_Config').mkdir()
        (self.fw / '00_Config' / 'run_all_config.sh').write_text('#!/bin/bash\nexit 0\n')
        ask_stub = ASK_DISTINGUISH.format(continuar=1)
        exec_stub = """\
execute_script() {
    printf '%s\\n' "$1" >> "$CALLS"
    UI_LAST_STATUS=cancel; UI_LAST_RC=0
    return 0
}
"""
        r = self._run_workflow(ask_stub, exec_stub)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '1', r.stdout + r.stderr)
        self.assertNotIn('Flujo de auditoría completado', r.stdout, r.stdout + r.stderr)
        called = self.calls.read_text().splitlines() if self.calls.exists() else []
        self.assertEqual(len(called), 1, called)  # solo se invoca 1 fase
        asked = self.ask_calls.read_text().splitlines() if self.ask_calls.exists() else []
        continuar = [q for q in asked if 'Continuar con la siguiente fase' in q]
        self.assertEqual(continuar, [], asked)  # no se pregunta para continuar

    def test_full_workflow_interrupt_does_not_ask_continue(self):
        (self.fw / '00_Config').mkdir()
        (self.fw / '00_Config' / 'run_all_config.sh').write_text('#!/bin/bash\nexit 0\n')
        ask_stub = ASK_DISTINGUISH.format(continuar=1)
        exec_stub = """\
execute_script() {
    printf '%s\\n' "$1" >> "$CALLS"
    UI_LAST_STATUS=interrupt; UI_LAST_RC=130
    return 130
}
"""
        r = self._run_workflow(ask_stub, exec_stub)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '1', r.stdout + r.stderr)
        self.assertNotIn('Flujo de auditoría completado', r.stdout, r.stdout + r.stderr)
        self.assertIn('interrumpido en 00_Config', r.stdout, r.stdout + r.stderr)
        called = self.calls.read_text().splitlines() if self.calls.exists() else []
        self.assertEqual(len(called), 1, called)  # solo se invoca 1 fase
        asked = self.ask_calls.read_text().splitlines() if self.ask_calls.exists() else []
        continuar = [q for q in asked if 'Continuar con la siguiente fase' in q]
        self.assertEqual(continuar, [], asked)  # no se pregunta «¿Continuar?»

    def test_evidence_executor_interrupt_sets_status(self):
        def setup(fw):
            d = fw / '10_Evidence'
            d.mkdir(parents=True)
            leaf = d / 'evidence_manager.sh'
            leaf.write_text('#!/bin/bash\nexit 130\n')
            leaf.chmod(0o755)
        r = self._run_executor(
            LIB / 'evidence_menu.bash', 'UI_INTERRUPTED=1\n',
            'evidence_execute_script 10_Evidence/evidence_manager.sh 10_Evidence --prepared --list',
            setup=setup)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '130', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'interrupt', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__RC'), '130', r.stdout + r.stderr)
        self.assertIn('Interrumpido por el usuario', r.stderr, r.stdout + r.stderr)
        self.assertNotIn('Acción no completada', r.stderr, r.stdout + r.stderr)

    def test_forensics_executor_interrupt_sets_status(self):
        def setup(fw):
            d = fw / '08_Forensics'
            d.mkdir(parents=True)
            leaf = d / 'requirements.sh'
            leaf.write_text('#!/bin/bash\nexit 130\n')
            leaf.chmod(0o755)
        r = self._run_executor(
            LIB / 'forensics_menu.bash',
            f'source {shlex.quote(str(LIB / "params.bash"))}\nUI_INTERRUPTED=1\n',
            'forensics_execute_script 08_Forensics/requirements.sh 08_Forensics --prepared --check',
            setup=setup)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '130', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'interrupt', r.stdout + r.stderr)
        self.assertEqual(marker(r.stdout, '__RC'), '130', r.stdout + r.stderr)
        self.assertIn('Interrumpido por el usuario', r.stderr, r.stdout + r.stderr)
        self.assertNotIn('Acción no completada', r.stderr, r.stdout + r.stderr)

    def test_full_workflow_all_ok_returns_0(self):
        for phase, run_all in NINE_PHASES:
            d = self.fw / phase
            d.mkdir(parents=True)
            (d / run_all).write_text('#!/bin/bash\nexit 0\n')
            (d / run_all).chmod(0o755)
        # 02_Recon se lanza vía run_recon_phase → auto_recon.sh
        recon = self.fw / '02_Recon' / 'scripts'
        recon.mkdir(parents=True, exist_ok=True)
        auto = recon / 'auto_recon.sh'
        auto.write_text('#!/bin/bash\nexit 0\n')
        auto.chmod(0o755)
        ask_stub = ASK_DISTINGUISH.format(continuar=1)
        exec_stub = """\
execute_script() {
    printf '%s\\n' "$1" >> "$CALLS"
    UI_LAST_STATUS=ok; UI_LAST_RC=0
    return 0
}
"""
        r = self._run_workflow(ask_stub, exec_stub)
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '0', r.stdout + r.stderr)
        self.assertIn('9 OK', r.stdout, r.stdout + r.stderr)
        self.assertIn('Flujo de auditoría completado', r.stdout, r.stdout + r.stderr)
        called = self.calls.read_text().splitlines() if self.calls.exists() else []
        self.assertEqual(len(called), 9, called)


if __name__ == '__main__':
    unittest.main()
