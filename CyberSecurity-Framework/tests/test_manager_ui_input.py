"""Pruebas de la capa de entrada ui_* de prompt.bash.

Solo se ejercita prompt.bash en un bash limpio, con entrada por tubería:
nada de terminal real, red, sudo ni hojas del framework.
"""

import os
import subprocess
import time
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]


def run(body, stdin='', env_extra=None):
    script = f'source "{FW}/00_Config/lib/prompt.bash" || exit 91\n' + body
    env = {**os.environ, 'TERM': 'xterm'}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(['/bin/bash', '-c', script], input=stdin,
                          text=True, capture_output=True, env=env, timeout=10)


def run_bytes(body, stdin, env_extra=None):
    script = f'source "{FW}/00_Config/lib/prompt.bash" || exit 91\n' + body
    env = {**os.environ, 'TERM': 'xterm'}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(['/bin/bash', '-c', script], input=stdin,
                          text=False, capture_output=True, env=env, timeout=10)


class ManagerUiInputTests(unittest.TestCase):

    def test_ui_ready_marker(self):
        res = run('declare -p UI_READY')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), 'declare -- UI_READY="1"')

    def test_read_line_keeps_literal_value(self):
        res = run('ui_read_line v; printf "%s" "$v"', stdin='  a b  \n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, '  a b  ')

    def test_read_line_eof_returns_1(self):
        res = run('ui_read_line v; echo $?', stdin='')
        self.assertEqual(res.stdout.strip(), '1')

    def test_read_line_secret_writes_no_value_to_stdout(self):
        res = run('ui_read_line v --secret; printf "<%s>" "$v"', stdin='abc\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, '<abc>')
        self.assertTrue(res.stderr.endswith('\n'))

    def test_ask_prints_prompt_to_stderr_only(self):
        res = run('ui_ask v "Dime: "; printf "%s" "$v"', stdin='x\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, 'x')
        self.assertIn('Dime: ', res.stderr)

    def test_confirm_answers(self):
        for stdin, expected in (('s\n', 0), ('n\n', 1), ('\n', 1), ('', 1)):
            with self.subTest(stdin=stdin):
                res = run('ui_confirm "¿Seguir?"', stdin=stdin)
                self.assertEqual(res.returncode, expected, res.stderr)

    def test_pause_eof_returns_1(self):
        start = time.monotonic()
        res = run('ui_pause; echo $?', stdin='')
        elapsed = time.monotonic() - start
        self.assertEqual(res.stdout.strip(), '1')
        self.assertLess(elapsed, 2.0)

    def test_flush_is_noop_without_tty(self):
        res = run('ui_flush_typeahead; IFS= read -r v; printf "%s" "$v"',
                  stdin='05\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, '05')

    def test_works_without_term(self):
        res = run('ui_flush_typeahead; IFS= read -r v; printf "%s" "$v"',
                  stdin='05\n', env_extra={'TERM': ''})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, '05')

    def test_read_line_keeps_long_and_non_utf8_input(self):
        res = run('ui_read_line v; printf "%s" "${#v}"',
                  stdin=('a' * 10000) + '\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, '10000')

        res = run_bytes('ui_read_line v; printf "%s" "$v"', b'\xe9\xff\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout)


if __name__ == '__main__':
    unittest.main()
