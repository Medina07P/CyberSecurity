"""Objetivo de sesión: `validate_target` estricto y `change_target` sin ramas sorpresa.

`validate_target` vive en `00_Config/lib/session.bash`; `change_target` se
extrae de `cyber_framework.sh` con el mismo corte de texto que usa el proyecto
(`split('\\nchange_target() {\\n',1)[1].partition('\\n}')[0]`), se anteponen
stubs mínimos (`clear_screen`, `pause`, `session_target`, `targets_from_config`,
`session_set_target`, `ui_ask`) y se ejecuta en un bash limpio con `prompt.bash`
real. `session_set_target` registra su argumento en un fichero temporal.
Nada de red, sudo, sesión real ni hojas del framework: `SESSION_FILE`,
`SESSION_SCOPE_FILE` y `SESSION_TARGETS_FILE` apuntan a rutas temporales.
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]
SESSION = FW / '00_Config' / 'lib' / 'session.bash'
PROMPT = FW / '00_Config' / 'lib' / 'prompt.bash'
MANAGER = FW / 'cyber_framework.sh'

STUBS = """\
FRAMEWORK_DIR={fw}
CYAN= RED= GREEN= YELLOW= DIM= WHITE= BOLD= NC=
UI_READY=1
clear_screen() {{ :; }}
pause() {{ :; }}
session_target() {{ :; }}
targets_from_config() {{ printf '192.168.1.10|x\\n10.0.0.1|y\\n'; }}
session_set_target() {{ printf '%s\\n' "$1" >> "$RECORD"; return 0; }}
ui_ask() {{ printf '%s' "$2"; IFS= read -r "$1" || return 1; }}
"""


def validate(value):
    # pasar el valor por argv evita inyección de shell en la prueba misma
    res = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-c',
         f'source {SESSION!s} || exit 91\nvalidate_target "$1"', '_', value],
        text=True, capture_output=True, env={**os.environ, 'TERM': 'xterm'},
        timeout=15)
    return res.returncode


class ValidateTargetTests(unittest.TestCase):

    def test_validate_accepts_ipv4_and_domains(self):
        for value in ('192.168.1.10', '10.0.0.1', 'example.com',
                      'sub.example.com', 'a_b.example.com'):
            with self.subTest(value=value):
                self.assertEqual(validate(value), 0, value)

    def test_validate_rejects_bare_numbers(self):
        for value in ('99', '999', '0'):
            with self.subTest(value=value):
                self.assertEqual(validate(value), 1, value)

    def test_validate_rejects_dotted_numbers_that_are_not_ipv4(self):
        for value in ('256.1.1.1', '1.2.3'):
            with self.subTest(value=value):
                self.assertEqual(validate(value), 1, value)

    def test_validate_rejects_bad_labels(self):
        for value in ('a.-b.com', '-a.com', 'a..b', 'a-.com', 'a b.com',
                      'a.com/path'):
            with self.subTest(value=value):
                self.assertEqual(validate(value), 1, value)


class ChangeTargetTests(unittest.TestCase):

    def _run_change_target(self, stdin, tmp):
        manager = MANAGER.read_text(encoding='utf-8')
        extracted = manager.split('\nchange_target() {\n', 1)[1].partition('\n}')[0]
        record = tmp / 'session_set_target.args'
        script = (
            '#!/bin/bash\n'
            + f'source {PROMPT!s} || exit 91\n'
            + STUBS.format(fw=str(FW))
            + 'change_target() {\n'
            + extracted
            + '\n}\nchange_target'
        )
        env = {
            **os.environ, 'TERM': 'xterm',
            'RECORD': str(record),
            'SESSION_FILE': str(tmp / 'session'),
            'SESSION_SCOPE_FILE': str(tmp / 'scope.yaml'),
            'SESSION_TARGETS_FILE': str(tmp / 'targets.txt'),
            'PYTHONDONTWRITEBYTECODE': '1',
        }
        res = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c', script],
                             input=stdin, text=True, capture_output=True,
                             env=env, timeout=15)
        recorded = record.read_text(encoding='utf-8') if record.exists() else ''
        return res, recorded

    def test_change_target_reprompts_on_out_of_range(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            res, recorded = self._run_change_target('9\n2\n', tmp)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.count('Elige un número'), 2, res.stdout)
        self.assertNotIn('Nuevo objetivo', res.stdout, res.stdout)
        self.assertEqual(recorded.strip(), '10.0.0.1', recorded)

    def test_change_target_bang_cancels(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            res, recorded = self._run_change_target('!\n', tmp)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(recorded, '', recorded)


    def test_change_target_padded_number_is_decimal(self):
        """`010` elige la décima entrada, no se lee en octal."""
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            lista = ''.join(f'host{n:02d}|x\n' for n in range(1, 11))
            manager = MANAGER.read_text(encoding='utf-8')
            extracted = manager.split('\nchange_target() {\n', 1)[1].partition('\n}')[0]
            record = tmp / 'session_set_target.args'
            targets = tmp / 'targets_list.txt'
            targets.write_text(lista, encoding='utf-8')
            script = (
                '#!/bin/bash\n'
                + f'source {PROMPT!s} || exit 91\n'
                + STUBS.format(fw=str(FW))
                + f'targets_from_config() {{ cat {targets!s}; }}\n'
                + 'change_target() {\n' + extracted + '\n}\n'
                + 'change_target'
            )
            env = {
                **os.environ, 'TERM': 'xterm',
                'RECORD': str(record),
                'SESSION_FILE': str(tmp / 'session'),
                'SESSION_SCOPE_FILE': str(tmp / 'scope.yaml'),
                'SESSION_TARGETS_FILE': str(tmp / 'targets.txt'),
                'PYTHONDONTWRITEBYTECODE': '1',
            }
            res = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c', script],
                                 input='010\n', text=True, capture_output=True,
                                 env=env, timeout=15)
            recorded = record.read_text(encoding='utf-8') if record.exists() else ''
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(recorded.strip(), 'host10', recorded)
        self.assertNotIn('host8', recorded, recorded)


if __name__ == '__main__':
    unittest.main()
