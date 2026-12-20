"""script_arguments_summary: redacción de argumentos sensibles en pantalla.

La función se extrae tal cual del gestor y se ejecuta en un shell limpio
(sin FRAMEWORK_DIR, sin colores, cwd no necesariamente la raíz del framework).
"""
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FRAMEWORK = Path(__file__).resolve().parents[1]
MANAGER = FRAMEWORK / 'cyber_framework.sh'

FUNCTION_HEADER = '\nscript_arguments_summary() {\n'


def extract_function(source=None):
    source = (source if source is not None else MANAGER.read_text(encoding='utf-8'))
    assert source.count(FUNCTION_HEADER) == 1, 'Manager policy source shape changed'
    body, closing, _ = source.split(FUNCTION_HEADER, 1)[1].partition('\n}')
    assert closing, 'Manager policy closing brace missing'
    return 'script_arguments_summary() {\n' + body + '\n}\n'


class SummaryTests(unittest.TestCase):
    def run_summary(self, script_path, args=(), slots_lines=None,
                    real_params=False, framework_dir=None, cwd=None,
                    script_text=None, script_rel=None, extra_env=None):
        """Ejecuta script_arguments_summary extraído en un shell limpio."""
        tmp = tempfile.mkdtemp(prefix='manager-summary-')
        self.addCleanup(shutil.rmtree, tmp, True)
        if script_rel is not None and script_text is not None:
            target = Path(tmp) / script_rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(script_text, encoding='utf-8')
        parts = []
        if real_params:
            parts.append('source %s' % shlex.quote(str(FRAMEWORK / '00_Config' / 'lib' / 'params.bash')))
        elif slots_lines is None:
            pass  # sin params_slots definida
        elif len(slots_lines) == 0:
            parts.append('params_slots() { return 1; }')
        else:
            printf_args = ' '.join(shlex.quote(line) for line in slots_lines)
            parts.append('params_slots() { printf %s ' % shlex.quote('%s\n') + printf_args + '; }')
        parts.append(extract_function())
        argv = [shlex.quote(str(script_path))] + [shlex.quote(str(a)) for a in args]
        parts.append('script_arguments_summary ' + ' '.join(argv))
        driver = Path(tmp) / 'driver.sh'
        driver.write_text('\n'.join(parts) + '\n', encoding='utf-8')
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C.UTF-8'}
        if framework_dir is not None:
            env['FRAMEWORK_DIR'] = str(framework_dir)
        if extra_env:
            env.update(extra_env)
        result = subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', str(driver)],
            capture_output=True, text=True, env=env,
            cwd=str(cwd) if cwd else tmp)
        return result

    # ─── Casos base ────────────────────────────────────────────────

    def test_password_slot_is_redacted(self):
        # Ronda 2: hueco PASSWORD en la posición 3; args `10.0.0.1 root S3cr3t-Pass`.
        r = self.run_summary('04_Enumeration/x.sh', ['10.0.0.1', 'root', 'S3cr3t-Pass'],
                             slots_lines=['1|HOST|obligatorio|IP',
                                          '2|USER|obligatorio|USUARIO',
                                          '3|PASSWORD|obligatorio|CONTRASENA'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('S3cr3t-Pass', r.stdout)
        self.assertIn('[oculto]', r.stdout)
        self.assertEqual(r.stderr, '')
        # La redacción no se decide por el contenido: IP y usuario siguen visibles.
        self.assertIn('10.0.0.1', r.stdout)
        self.assertIn('root', r.stdout)

    def test_value_content_alone_is_not_redacted(self):
        """Ronda 2: hueco WORDLIST/FICHERO con valor .../passwords.txt → se muestra entero."""
        value = '/usr/share/wordlists/passwords.txt'
        r = self.run_summary('04_Enumeration/x.sh', [value],
                             slots_lines=['1|WORDLIST|obligatorio|FICHERO'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(value, r.stdout)
        self.assertNotIn('[oculto]', r.stdout)
        self.assertEqual(r.stderr, '')

    def test_token_slot_is_redacted_by_name(self):
        r = self.run_summary('04_Enumeration/x.sh', ['token-abc-123'],
                             slots_lines=['1|API_TOKEN|obligatorio|TEXTO'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('token-abc-123', r.stdout)
        self.assertIn('[oculto]', r.stdout)

    def test_url_query_secret_is_redacted(self):
        r = self.run_summary('03_Scanners/x.sh', ['http://h/x?token=abc'],
                             slots_lines=['1|URL|obligatorio|URL'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('abc', r.stdout)
        self.assertIn('token=[oculto]', r.stdout)

    def test_ps_exec_stays_fully_hidden(self):
        r = self.run_summary('06_PostExploitation/lateral_movement/ps_exec.sh',
                             ['10.0.0.1', 'LAB', 'operator', 'literal-psexec-secret', 'whoami'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('[ocultos: contienen credenciales]', r.stdout)
        self.assertNotIn('literal-psexec-secret', r.stdout)
        self.assertNotIn('whoami', r.stdout)

    def test_burp_summary_unchanged(self):
        r = self.run_summary('03_Scanners/web_scanners/burpsuite/burp_launcher.sh',
                             ['--verificar', 'http://h:8080'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('GET | Proxy', r.stdout)
        self.assertNotIn('http://h:8080/', r.stdout)

    # ─── Enmiendas del controlador ─────────────────────────────────

    def test_real_slots_redact_from_module_cwd(self):
        """params_slots real, hoja sintética, cwd en el módulo, FRAMEWORK_DIR=raíz."""
        tmp = tempfile.mkdtemp(prefix='manager-summary-real-')
        self.addCleanup(shutil.rmtree, tmp, True)
        root = Path(tmp)
        module = root / '04_Enumeration'
        module.mkdir()
        (module / 'x.sh').write_text('#!/bin/bash\n# Uso: ./x.sh <IP> <PASSWORD>\n', encoding='utf-8')
        secret = 'S3cr3t-modulo'
        r = self.run_summary(
            '04_Enumeration/x.sh', ['10.0.0.1', secret],
            real_params=True, framework_dir=root, cwd=module)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(secret, r.stdout)
        self.assertNotIn(secret, r.stderr)
        self.assertIn('[oculto]', r.stdout)
        self.assertEqual(r.stderr, '')

    def test_compound_password_name_is_redacted(self):
        r = self.run_summary('04_Enumeration/x.sh', ['secreto-db'],
                             slots_lines=['1|DB_PASSWORD|obligatorio|TEXTO'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('secreto-db', r.stdout)
        self.assertIn('[oculto]', r.stdout)

    def test_flag_value_is_redacted_without_slots(self):
        """Hoja sin Uso:; -u root --password S3cr3t --token=abc → ninguno de los dos valores."""
        r = self.run_summary('04_Enumeration/x.sh',
                             ['-u', 'root', '--password', 'S3cr3t', '--token=abc'],
                             slots_lines=[], script_text='#!/bin/bash\necho hola\n',
                             script_rel='04_Enumeration/x.sh')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('S3cr3t', r.stdout)
        self.assertNotIn('abc', r.stdout)
        self.assertIn('[oculto]', r.stdout)
        self.assertEqual(r.stderr, '')

    def test_url_userinfo_is_redacted(self):
        r = self.run_summary('03_Scanners/x.sh', ['http://user:pass@host/path'],
                             slots_lines=['1|URL|obligatorio|URL'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('pass@', r.stdout)
        self.assertNotIn('user:pass', r.stdout)
        self.assertNotIn(':pass', r.stdout)
        self.assertIn('[oculto]', r.stdout)
        self.assertIn('user', r.stdout)
        self.assertIn('host', r.stdout)

    def test_flag_style_arguments_are_not_position_mapped(self):
        """--generate /tmp/x.sh con segundo hueco CONTRASENA → la ruta se muestra."""
        r = self.run_summary('04_Enumeration/smb/enum_smb.sh',
                             ['--generate', '/tmp/x.sh'],
                             slots_lines=['1|HOST|obligatorio|IP',
                                          '2|PASSWORD|opcional|CONTRASENA'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('/tmp/x.sh', r.stdout)


    def test_sensitive_flag_value_starting_with_dash_is_redacted(self):
        """Ronda 3 (Important 1): el valor tras bandera sensible se oculta aunque empiece por '-'."""
        r = self.run_summary('04_Enumeration/x.sh',
                             ['-u', 'root', '--password', '-secret', '--token', '-abc'],
                             slots_lines=[])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('-secret', r.stdout)
        self.assertNotIn('-abc', r.stdout)
        self.assertEqual(r.stdout.count('[oculto]'), 2, r.stdout)
        self.assertEqual(r.stderr, '')

    def test_url_userinfo_with_at_sign_is_redacted(self):
        """Ronda 3 (Important 2): contraseña con '@' en userinfo → todo oculto, host intacto."""
        r = self.run_summary('03_Scanners/x.sh', ['http://user:p@ss@host/path'],
                             slots_lines=['1|URL|obligatorio|URL'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('user:[oculto]@host/path', r.stdout)
        self.assertNotIn('p@ss', r.stdout)

    def test_malformed_slot_line_is_ignored(self):
        """Ronda 3 (A): línea de hueco sin 3 separadores no cuenta ni desplaza posiciones."""
        r = self.run_summary('04_Enumeration/x.sh', ['h', 'S3cr3t'],
                             slots_lines=['garbage',
                                          '1|HOST|obligatorio|IP',
                                          '2|PASSWORD|obligatorio|CONTRASENA'])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('S3cr3t', r.stdout)
        self.assertEqual(r.stderr, '')

    def test_summary_line_renders_colour_escapes(self):
        """Ronda 3 (B): DIM/NC con escapes \\033 → ESC real; argumentos literales."""
        r = self.run_summary('04_Enumeration/x.sh', ['hello'],
                             slots_lines=[],
                             extra_env={'DIM': '\033[2m', 'NC': '\033[0m'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('\x1b', r.stdout)
        self.assertNotIn('\\033', r.stdout)
        self.assertLess(r.stdout.index('\x1b'), r.stdout.index('Argumentos:'), r.stdout)
        self.assertIn('\x1b[0m', r.stdout)

if __name__ == '__main__':
    unittest.main()
