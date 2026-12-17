"""prompt_for_slots: slots sin expulsión, `!` explícito y secretos intactos.

Se escribe una hoja sintética con la línea `Uso:` pedida en un framework
temporal, se copia `00_Config/lib` real y se ejecuta `prompt_for_slots` en un
bash limpio con stdin por tubería. Nada de red, sudo, hojas reales ni tocar
configuración/evidencia del árbol.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]
LIB = FW / '00_Config' / 'lib'


class ManagerSlotsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR') or None)
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.framework = self.tmp / 'CyberSecurity-Framework'
        (self.framework / '00_Config').mkdir(parents=True)
        shutil.copytree(LIB, self.framework / '00_Config' / 'lib',
                        ignore=shutil.ignore_patterns('__pycache__'))

    def run_slots(self, usage, stdin='', extra='', stub=''):
        script = self.framework / 'x.sh'
        body = '#!/bin/bash\n' + usage + '\n' + extra + 'exit 0\n'
        script.write_text(body if body.endswith('\n') else body + '\n', encoding='utf-8')
        script.chmod(0o755)
        lib = self.framework / '00_Config' / 'lib'
        code = (f'source "{lib}/prompt.bash" || exit 91\n' + stub +
                f'prompt_for_slots "{script}" "x.sh"\n')
        env = {
            **os.environ,
            'TERM': 'xterm',
            'PYTHONDONTWRITEBYTECODE': '1',
            'SESSION_FILE': str(self.tmp / 'no-session'),
            'SESSION_SCOPE_FILE': str(self.tmp / 'scope.yaml'),
            'SESSION_TARGETS_FILE': str(self.tmp / 'targets.txt'),
        }
        return subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c', code],
                              input=stdin, text=True, capture_output=True,
                              env=env, timeout=15)

    def test_three_invalid_values_then_valid_returns_value(self):
        r = self.run_slots('Uso: ./x.sh <PUERTO>', 'abc\nabc\nabc\n80\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), '80', r.stdout)

    def test_bang_cancels_immediately(self):
        r = self.run_slots('Uso: ./x.sh <TEXTO>', '!\n')
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stdout, '', r.stdout)

    def test_secret_keeps_spaces_and_never_prints(self):
        r = self.run_slots('Uso: ./x.sh <PASSWORD>', '  s3cr3t  \n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, '  s3cr3t  \n', r.stdout)
        self.assertNotIn('s3cr3t', r.stderr, r.stderr)

    def test_secret_accepts_leading_dash(self):
        r = self.run_slots('Uso: ./x.sh <PASSWORD>', '-Clave\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, '-Clave\n', r.stdout)

    def test_example_default_never_applied_to_password(self):
        r = self.run_slots('Uso: ./x.sh <PASSWORD>',
                           '',
                           extra='Ejemplo: ./x.sh 1234\n')
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn('1234', r.stderr, r.stderr)
        self.assertIn('[oculto]', r.stderr, r.stderr)

    def test_text_trims_and_rejects_leading_dash(self):
        r = self.run_slots('Uso: ./x.sh <TEXTO>', '  hola  \n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, 'hola\n', r.stdout)

        r = self.run_slots('Uso: ./x.sh <TEXTO>', '-x\nhola\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('No puede empezar por «-»', r.stderr, r.stderr)
        self.assertEqual(r.stdout, 'hola\n', r.stdout)

    def test_optional_empty_keeps_position(self):
        r = self.run_slots('Uso: ./x.sh <IP> [DOMINIO] <PUERTO>', '1.1.1.1\n\n80\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, '1.1.1.1\n\n80\n', r.stdout)

    def test_empty_required_reprompts(self):
        r = self.run_slots('Uso: ./x.sh <PUERTO>', '\n\n80\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, '80\n', r.stdout)
        self.assertEqual(r.stderr.count('Hace falta un valor'), 2, r.stderr)

    def test_domain_rejects_bad_labels(self):
        r = self.run_slots('Uso: ./x.sh <DOMINIO>', 'a..b\nexample.com\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, 'example.com\n', r.stdout)
        self.assertEqual(r.stderr.count('Valor no admitido'), 1, r.stderr)

    def test_url_requires_http_scheme(self):
        r = self.run_slots('Uso: ./x.sh <URL>', 'example.com\nhttps://example.com/x\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, 'https://example.com/x\n', r.stdout)

    def test_manual_mode_stub_interrupt_is_130(self):
        # Modo manual con ui_read_line devolviendo 130: retorno 130, no 2 (EOF).
        r = self.run_slots('Uso: ./x.sh --flag <TEXTO>', '',
                           stub='ui_read_line() { return 130; }\n')
        self.assertEqual(r.returncode, 130, r.stderr)

    def test_interrupt_propagates_130(self):
        r = self.run_slots('Uso: ./x.sh <TEXTO>', 'hola\n',
                           stub='ui_read_line() { return 130; }\n')
        self.assertEqual(r.returncode, 130, r.stderr)


if __name__ == '__main__':
    unittest.main()
