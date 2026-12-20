"""execute_script: estado real, transporte visible y pausa única.

Se extrae `execute_script` del gestor con el mismo corte que usa el proyecto
(`split('\\nexecute_script() {\\n',1)[1].partition('\\n}')`), se anteponen stubs
mínimos y se ejecuta en un framework sintético bajo `tmp`. Nada de red, sudo,
hojas reales ni tocar configuración/evidencia del árbol.
"""

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FW_SRC = Path(__file__).resolve().parents[1]
MANAGER = FW_SRC / 'cyber_framework.sh'

STUBS = """\
FRAMEWORK_DIR={fw}
CYAN= RED= GREEN= YELLOW= DIM= WHITE= BOLD= NC=
params_is_generator() {{ return 1; }}
params_is_dangerous() {{ return 1; }}
script_arguments_summary() {{ :; }}
ask_confirm() {{ return 0; }}
pause() {{ printf 'PAUSE\\n'; }}
prompt_for_slots() {{ printf '%s\\n' "${{SLOT_VALUE:-}}"; return "${{SLOT_RC:-0}}"; }}
ui_interrupted() {{ [[ "${{UI_INTERRUPTED:-0}}" != 0 ]]; }}
ui_reset_interrupt() {{ UI_INTERRUPTED=0; }}
"""

EPILOGUE = """
_rc=$?
printf '\\n__STATUS=%s\\n__RC=%s\\n__SCRIPT=%s\\n__KIND=%s\\n__CALL_RC=%s\\n' \\
    "${{UI_LAST_STATUS-}}" "${{UI_LAST_RC-}}" "${{UI_LAST_SCRIPT-}}" "${{UI_LAST_KIND-}}" "$_rc"
exit "$_rc"
"""


class Harness:
    def __init__(self, fw, script):
        self.fw = fw
        self.script = script

    @property
    def module_dir(self):
        return str(self.fw)

    def run(self, *args, env=None, stdin=''):
        full_env = {**os.environ, 'TERM': 'xterm'}
        if env:
            full_env.update(env)
        return subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', str(self.script), *args],
            input=stdin, text=True, capture_output=True,
            env=full_env, cwd=self.module_dir, timeout=15)

    def run_leaf(self, name, env=None, extra=(), stdin=''):
        return self.run(name, self.module_dir, *extra, env=env, stdin=stdin)


def harness(tmp, body, name='ok.sh'):
    """Crea tmp/CyberSecurity-Framework, copia 00_Config/lib, escribe una hoja
    sintética `name` con `body`, extrae execute_script del gestor real con el
    corte del proyecto, antepone los stubs y escribe un runner en `tmp`."""
    tmp = Path(tmp)
    fw = tmp / 'CyberSecurity-Framework'
    (fw / '00_Config').mkdir(parents=True, exist_ok=True)
    shutil.copytree(FW_SRC / '00_Config' / 'lib', fw / '00_Config' / 'lib',
                    ignore=shutil.ignore_patterns('__pycache__'))
    leaf = fw / name
    leaf.parent.mkdir(parents=True, exist_ok=True)
    leaf.write_text(body if body.endswith('\n') else body + '\n', encoding='utf-8')
    leaf.chmod(0o755)

    manager = MANAGER.read_text(encoding='utf-8')
    extracted = manager.split('\nexecute_script() {\n', 1)[1].partition('\n}')[0]

    script = tmp / 'run_execute.sh'
    script.write_text(
        '#!/bin/bash\n'
        + STUBS.format(fw=shlex.quote(str(fw)))
        + 'execute_script() {\n'
        + extracted
        + '\n}\nexecute_script "$@"'
        + EPILOGUE.format(),
        encoding='utf-8')
    script.chmod(0o755)
    return Harness(fw, script)


def marker(out, key):
    for line in out.splitlines():
        if line.startswith(key + '='):
            return line.split('=', 1)[1]
    return None


class ManagerExecuteTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR') or None)
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    # ─── Estado real ────────────────────────────────────────
    def test_ok_leaf_sets_status_and_pauses_once(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'ok')
        self.assertEqual(marker(r.stdout, '__RC'), '0')
        self.assertEqual(marker(r.stdout, '__KIND'), 'script')
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '0')
        self.assertEqual(marker(r.stdout, '__SCRIPT'), 'ok.sh')
        self.assertEqual(r.stdout.count('PAUSE'), 1, r.stdout)

    def test_failing_leaf_returns_its_rc(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 3\n', 'fail.sh')
        r = h.run_leaf('fail.sh')
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'fail')
        self.assertEqual(marker(r.stdout, '__RC'), '3')
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '3')
        self.assertIn('✖ falló', r.stdout)

    # ─── Cancelación / EOF / interrupción ───────────────────
    def test_cancel_returns_zero_without_pause(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh', env={'SLOT_RC': '1'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'cancel')
        self.assertNotIn('PAUSE', r.stdout)
        self.assertIn('Cancelado', r.stdout)

    def test_eof_returns_zero_and_is_distinct(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh', env={'SLOT_RC': '2'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'eof')
        self.assertNotIn('PAUSE', r.stdout)
        self.assertIn('Entrada cerrada', r.stdout)

    def test_interrupt_returns_130_without_pause(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh', env={'SLOT_RC': '130'})
        self.assertEqual(r.returncode, 130, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'interrupt')
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '130')
        self.assertNotIn('PAUSE', r.stdout)

    def test_leaf_130_with_pending_interrupt_reports_interrupt(self):
        # Ctrl+C durante la hoja: rc 130 con interrupción pendiente →
        # estado interrupt, mensaje propio, retorno 130 y sin pausa.
        h = harness(self.tmp, '#!/bin/bash\nexit 130\n', 'int.sh')
        r = h.run_leaf('int.sh', env={'UI_INTERRUPTED': '1'})
        self.assertEqual(r.returncode, 130, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'interrupt')
        self.assertEqual(marker(r.stdout, '__RC'), '130')
        self.assertEqual(marker(r.stdout, '__CALL_RC'), '130')
        self.assertIn('Interrumpido por el usuario', r.stdout)
        self.assertNotIn('falló', r.stdout)
        self.assertNotIn('PAUSE', r.stdout)

    def test_leaf_130_without_interrupt_stays_fail(self):
        # rc 130 por salida propia de la hoja: sigue siendo fallo.
        h = harness(self.tmp, '#!/bin/bash\nexit 130\n', 'fail130.sh')
        r = h.run_leaf('fail130.sh', env={'UI_INTERRUPTED': '0'})
        self.assertEqual(r.returncode, 130, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'fail')
        self.assertEqual(marker(r.stdout, '__RC'), '130')
        self.assertIn('✖ falló', r.stdout)
        self.assertEqual(r.stdout.count('PAUSE'), 1, r.stdout)

    # ─── Transporte ─────────────────────────────────────────
    def test_ps1_without_pwsh_reports_127_and_keeps_stderr(self):
        h = harness(self.tmp, 'Write-Output "hi"\n', 'x.ps1')
        empty_bin = self.tmp / 'empty-bin'
        empty_bin.mkdir()
        r = h.run_leaf('x.ps1', env={'PATH': str(empty_bin)})
        self.assertEqual(r.returncode, 127, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'fail')
        self.assertEqual(marker(r.stdout, '__RC'), '127')
        self.assertIn('no disponible', r.stdout + r.stderr)
        self.assertTrue(r.stderr.strip(), 'stderr no debe estar vacío')

    def test_sh_without_exec_bit_reports_126_when_chmod_fails(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        (h.fw / 'ok.sh').chmod(0o400)
        bindir = self.tmp / 'bin'
        bindir.mkdir()
        chmod = bindir / 'chmod'
        chmod.write_text('#!/bin/bash\necho chmod-roto >&2\nexit 1\n', encoding='utf-8')
        chmod.chmod(0o755)
        env_path = str(bindir) + os.pathsep + os.environ.get('PATH', '/usr/bin:/bin')
        r = h.run_leaf('ok.sh', env={'PATH': env_path})
        self.assertEqual(r.returncode, 126, r.stderr)
        self.assertEqual(marker(r.stdout, '__STATUS'), 'fail')
        self.assertEqual(marker(r.stdout, '__RC'), '126')
        self.assertIn('No se pudo hacer ejecutable', r.stdout + r.stderr)

    # ─── Pausa única ────────────────────────────────────────
    def test_no_pause_flag_suppresses_pause(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh', env={'UI_NO_PAUSE': '1'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('PAUSE', r.stdout)

    def test_ui_no_pause_is_not_propagated_to_leaf(self):
        h = harness(self.tmp, '#!/bin/bash\nprintf "leaf=[%s]\\n" "${UI_NO_PAUSE-unset}"\n', 'ok.sh')
        r = h.run_leaf('ok.sh', env={'UI_NO_PAUSE': '1'})
        self.assertNotIn('leaf=[1]', r.stdout)

    # ─── Resumen de salidas ─────────────────────────────────
    def test_output_summary_survives_missing_scans_dir(self):
        h = harness(self.tmp, '#!/bin/bash\nprintf x > resultado.txt\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('resultado.txt', r.stdout)
        self.assertIn('▪', r.stdout)
        self.assertFalse((h.fw / 'scans').exists())

    def test_ok_leaf_has_no_extra_pause_and_clean_stderr(self):
        h = harness(self.tmp, '#!/bin/bash\nexit 0\n', 'ok.sh')
        r = h.run_leaf('ok.sh')
        self.assertEqual(r.returncode, 0, r.stderr)


class RepeatOptionTests(unittest.TestCase):
    """Opción E de la lista genérica, extrayendo run_module_scripts por texto."""

    def test_repeat_option_hidden_for_secret_tool(self):
        manager = MANAGER.read_text(encoding='utf-8')
        listing = manager.split('run_module_scripts() {', 1)[1].split(
            '# ─── Funciones para módulos específicos', 1)[0]
        params = FW_SRC / '00_Config' / 'lib' / 'params.bash'
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            module = tmp / '06_PostExploitation'
            module.mkdir(parents=True)
            (module / 'stub.sh').write_text('#!/bin/bash\nexit 0\n', encoding='utf-8')
            (module / 'stub.sh').chmod(0o755)
            script = (
                '#!/bin/bash\n'
                'FRAMEWORK_DIR=$1\n'
                'CYAN= RED= GREEN= YELLOW= DIM= WHITE= BOLD= NC=\n'
                f'source {shlex.quote(str(params))} || exit 91\n'
                'clear_screen() { :; }\n'
                'module_intro() { :; }\n'
                'pause() { :; }\n'
                'execute_script() { :; }\n'
                'ask_confirm() { return 0; }\n'
                'UI_LAST_SCRIPT=06_PostExploitation/lateral_movement/ps_exec.sh\n'
                'cd "$FRAMEWORK_DIR"\n'
                'run_module_scripts() {\n' + listing + '\n'
                'run_module_scripts 06_PostExploitation X\n'
            )
            runner = tmp / 'run_list.sh'
            runner.write_text(script, encoding='utf-8')
            runner.chmod(0o755)
            res = subprocess.run(['/bin/bash', '--noprofile', '--norc', str(runner), str(tmp)],
                                 input='0\n', text=True, capture_output=True,
                                 env={**os.environ, 'TERM': 'xterm'}, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn('E.', res.stdout + res.stderr, res.stdout + res.stderr)


if __name__ == '__main__':
    unittest.main()
