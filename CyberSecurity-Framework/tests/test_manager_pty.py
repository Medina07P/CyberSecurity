"""Pruebas de terminal (PTY) del gestor: Ctrl+C y descarte de type-ahead.

Solo se ejercita `cyber_framework.sh` en un terminal pseudo (pty) local: nada de
red, sudo, objetivos ni hojas reales. El único comando externo que se ejecuta es
un `sleep` sintético dentro de un framework temporal mínimo.

Nota de sincronización: el gestor descarta el *type-ahead* justo después de
dibujar cada prompt (con `read -n 1` en modo crudo, donde Ctrl+C es un byte más
y no una señal). Por eso cada envío espera un instante a que ese descarte
termine; sin esa espera el propio descarte se comería la pulsación.
"""

import json
import os
import pty
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]

# Margen para que el descarte de type-ahead posterior al prompt haya terminado.
SETTLE = 0.5


class PtySession:
    """Proceso hijo en un pseudo-terminal con lectura por plazo."""

    def __init__(self, argv, cwd):
        env = dict(os.environ)
        env['TERM'] = 'xterm'
        pid, fd = pty.fork()
        if pid == 0:  # hijo
            try:
                os.chdir(str(cwd))
                os.execvpe(argv[0], argv, env)
            finally:
                os._exit(127)
        self.pid = pid
        self.fd = fd
        self.data = b''
        self._status = None

    # ── lectura ────────────────────────────────────────────
    def text(self):
        return self.data.decode('utf-8', 'replace')

    def pump(self, timeout):
        """Lee lo que llegue durante `timeout` segundos. False si no hubo datos."""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            ready, _, _ = select.select([self.fd], [], [], left)
            if not ready:
                return False
            try:
                chunk = os.read(self.fd, 4096)
            except OSError:  # EIO al cerrarse el terminal del hijo
                return False
            if not chunk:
                return False
            self.data += chunk
            return True

    def wait_for(self, needle, timeout=8.0, start=0):
        """Espera `needle` en la salida acumulada desde el índice `start`."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if needle in self.data[start:].decode('utf-8', 'replace'):
                return True
            self.pump(min(0.2, max(0.0, deadline - time.monotonic())))
        return needle in self.data[start:].decode('utf-8', 'replace')

    # ── escritura y estado ─────────────────────────────────
    def send(self, text):
        os.write(self.fd, text.encode())

    def send_after_prompt(self, text, settle=SETTLE):
        """Envía tras el descarte de type-ahead que sigue al prompt."""
        time.sleep(settle)
        self.send(text)

    def poll(self):
        if self._status is not None:
            return self._status
        pid, status = os.waitpid(self.pid, os.WNOHANG)
        if pid == 0:
            return None
        self._status = status
        return status

    def wait(self, timeout=8.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = self.poll()
            if status is not None:
                return status
            self.pump(0.05)
        return None

    def exit_code(self, timeout=8.0):
        status = self.wait(timeout)
        if status is None:
            return None
        return os.waitstatus_to_exitcode(status)

    # ── limpieza ───────────────────────────────────────────
    def close(self):
        if self._status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
            self._status = -1
        try:
            os.close(self.fd)
        except OSError:
            pass


class ManagerPtyTests(unittest.TestCase):

    def spawn(self, argv, cwd=FW):
        session = PtySession(argv, cwd)
        self.addCleanup(session.close)
        return session

    # ── Ctrl+C en el menú principal ────────────────────────
    def test_ctrl_c_main_menu_keeps_process_alive(self):
        session = self.spawn(['bash', './cyber_framework.sh'])
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        session.send_after_prompt('\x03')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── Ctrl+C en la lista de scripts de un módulo ─────────
    def test_ctrl_c_module_list_returns_to_main(self):
        session = self.spawn(['bash', './cyber_framework.sh'])
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        session.send_after_prompt('\x03')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── type-ahead tecleado mientras se dibuja el menú ─────
    def test_typeahead_before_prompt_is_discarded(self):
        session = self.spawn(['bash', './cyber_framework.sh'])
        time.sleep(0.15)          # el menú aún se está dibujando
        session.send('05\n')
        # Con el descarte, la pulsación se tira; sin él, abre el módulo 05 (que
        # tiene menú propio, no la lista genérica).
        self.assertFalse(session.wait_for('EXPLOTACIÓN', timeout=2.0),
                         'el type-ahead abrió el menú del módulo 05')
        self.assertNotIn('MÓDULO 05_Exploitation', session.text(),
                         'el type-ahead abrió el módulo 05')
        self.assertIsNone(session.poll(), 'el gestor no siguió en el menú')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── Ctrl+C durante un comando externo ──────────────────
    def test_ctrl_c_during_external_command_does_not_kill_manager(self):
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy2(FW / 'cyber_framework.sh', root / 'cyber_framework.sh')
        shutil.copytree(FW / '00_Config' / 'lib', root / '00_Config' / 'lib')
        scripts = root / '00_Config' / 'scripts'
        scripts.mkdir(parents=True)
        lento = scripts / 'lento.sh'
        lento.write_text('#!/bin/bash\nsleep 5\n')
        lento.chmod(0o755)

        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('1\n')
        self.assertTrue(session.wait_for('Ejecutando', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        session.send('\x03')      # el hijo está ejecutándose: no hay descarte
        self.assertTrue(session.wait_for('Selecciona un script', start=start),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C')
        session.send_after_prompt('0\n')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start),
                        session.text()[-2000:])
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── ui_pause no se salta con una tecla previa ──────────
    def test_ui_pause_ignores_early_key(self):
        lib = FW / '00_Config' / 'lib' / 'prompt.bash'
        session = self.spawn(
            ['bash', '-c', f'source "{lib}" || exit 91; sleep 0.2; ui_pause'],
            cwd=FW / '00_Config')
        session.send('x')
        time.sleep(1.0)
        self.assertIsNone(session.poll(), 'la tecla previa saltó la pausa')
        session.send('\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── Ctrl+C en ui_pause devuelve 130 sin matar el shell ─
    def test_ctrl_c_during_ui_pause_returns_130(self):
        lib = FW / '00_Config' / 'lib' / 'prompt.bash'
        session = self.spawn(
            ['bash', '-c',
             f'source "{lib}" || exit 91; ui_install_int_trap; ui_pause; '
             'printf "RC=%s\\n" "$?"'],
            cwd=FW / '00_Config')
        self.assertTrue(session.wait_for('Presiona Enter', timeout=10),
                        session.text()[-2000:])
        session.send_after_prompt('\x03')
        status = session.wait(timeout=10)
        self.assertIsNotNone(status, session.text()[-2000:])
        self.assertFalse(os.WIFSIGNALED(status),
                         'el shell murió por señal: ' + session.text()[-2000:])
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])
        self.assertIn('RC=130', session.text(), session.text()[-2000:])

    # ── framework temporal con una hoja stub (LISTO, rc 0) ──
    def _stub_framework(self):
        """Copia cyber_framework.sh + 00_Config/lib y crea 00_Config/scripts/hoja.sh."""
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy2(FW / 'cyber_framework.sh', root / 'cyber_framework.sh')
        shutil.copytree(FW / '00_Config' / 'lib', root / '00_Config' / 'lib')
        scripts = root / '00_Config' / 'scripts'
        scripts.mkdir(parents=True)
        hoja = scripts / 'hoja.sh'
        hoja.write_text('#!/bin/bash\nprintf "LISTO\\n"\nexit 0\n')
        hoja.chmod(0o755)
        return root

    # ── la lista acepta número y 0, sin ✖ ─────────────────
    def test_module_list_accepts_number_and_zero(self):
        root = self._stub_framework()
        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('1\n')
        self.assertTrue(session.wait_for('Ejecutando', timeout=20),
                        session.text()[-2000:])
        # Espera el fin de la pausa tras la hoja (LISTO) y libera el Enter.
        self.assertTrue(session.wait_for('Presiona Enter', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('\n')
        mark = len(session.data)
        self.assertTrue(session.wait_for('Selecciona un script', start=mark, timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('0\n')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=mark, timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])
        self.assertNotIn('✖', session.text(), session.text()[-2000:])

    # ── una sola pausa tras la acción ─────────────────────
    def test_single_pause_after_action(self):
        root = self._stub_framework()
        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('1\n')
        self.assertTrue(session.wait_for('Ejecutando', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        self.assertTrue(session.wait_for('Presiona Enter', start=start, timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('\n')
        self.assertTrue(session.wait_for('Selecciona un script', start=start, timeout=20),
                        session.text()[-2000:])
        # Entre «Ejecutando» y el siguiente prompt hay exactamente una pausa.
        segment = session.data[start:].decode('utf-8', 'replace')
        segment = segment.split('Selecciona un script', 1)[0]
        self.assertEqual(segment.count('Presiona Enter'), 1, segment)
        session.send_after_prompt('0\n')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── una opción vacía no rompe el gestor ────────────────
    def test_empty_option_does_not_crash(self):
        root = self._stub_framework()
        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        mark = len(session.data)
        session.send_after_prompt('\n')
        self.assertTrue(session.wait_for('Selecciona un script', start=mark, timeout=20),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con opción vacía')
        session.send_after_prompt('0\n')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── E repite la última hoja no peligrosa y vuelve a pedir datos ──
    def test_repeat_option_reruns_and_reprompts(self):
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy2(FW / 'cyber_framework.sh', root / 'cyber_framework.sh')
        shutil.copytree(FW / '00_Config' / 'lib', root / '00_Config' / 'lib')
        scripts = root / '00_Config' / 'scripts'
        scripts.mkdir(parents=True)
        hoja = scripts / 'hoja.sh'
        hoja.write_text('#!/bin/bash\n# Uso: ./hoja.sh <PUERTO>\n'
                        'printf "LISTO %s\\n" "$1"\nexit 0\n')
        hoja.chmod(0o755)

        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        # primera ejecución: se pide el puerto
        session.send_after_prompt('1\n')
        self.assertTrue(session.wait_for('PUERTO', timeout=20), session.text()[-2000:])
        session.send_after_prompt('80\n')
        self.assertTrue(session.wait_for('Presiona Enter', timeout=20), session.text()[-2000:])
        session.send_after_prompt('\n')
        # la lista vuelve a mostrarse con la opción E
        mark = len(session.data)
        self.assertTrue(session.wait_for('Selecciona un script', start=mark, timeout=20),
                        session.text()[-2000:])
        self.assertTrue(session.wait_for('E.', start=mark, timeout=20), session.text()[-2000:])
        # E vuelve a ejecutar y vuelve a pedir el puerto (no reutiliza valores)
        session.send_after_prompt('E\n')
        self.assertTrue(session.wait_for('PUERTO', start=mark, timeout=20), session.text()[-2000:])
        session.send_after_prompt('80\n')
        self.assertTrue(session.wait_for('Presiona Enter', start=mark, timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('\n')
        self.assertTrue(session.wait_for('Selecciona un script', start=mark, timeout=20),
                        session.text()[-2000:])
        self.assertEqual(session.text().count('Ejecutando'), 2, session.text()[-3000:])
        session.send_after_prompt('0\n')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── E no se ofrece para hojas peligrosas ───────────────
    def test_repeat_option_hidden_for_dangerous(self):
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy2(FW / 'cyber_framework.sh', root / 'cyber_framework.sh')
        shutil.copytree(FW / '00_Config' / 'lib', root / '00_Config' / 'lib')
        scripts = root / '00_Config' / 'scripts'
        scripts.mkdir(parents=True)
        hoja = scripts / 'hoja.sh'
        hoja.write_text('#!/bin/bash\nprintf "LISTO\\n"\nexit 0\n')
        hoja.chmod(0o755)
        dangerous = root / '00_Config' / 'lib' / 'dangerous.txt'
        with dangerous.open('a', encoding='utf-8') as fh:
            fh.write('00_Config/scripts/hoja.sh\n')

        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('1\n')
        # hoja peligrosa: confirmación explícita
        self.assertTrue(session.wait_for('(s/N)', timeout=20), session.text()[-2000:])
        session.send_after_prompt('s\n')
        self.assertTrue(session.wait_for('Presiona Enter', timeout=20), session.text()[-2000:])
        session.send_after_prompt('\n')
        mark = len(session.data)
        self.assertTrue(session.wait_for('Selecciona un script', start=mark, timeout=20),
                        session.text()[-2000:])
        self.assertNotIn('E.', session.data[mark:].decode('utf-8', 'replace'),
                         session.text()[-2000:])
        session.send_after_prompt('E\n')
        self.assertTrue(session.wait_for('Opción inválida', start=mark, timeout=20),
                        session.text()[-2000:])

    # ── números con ceros a la izquierda: base 10, no octal ─
    def test_padded_number_selects_the_right_entry(self):
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy2(FW / 'cyber_framework.sh', root / 'cyber_framework.sh')
        shutil.copytree(FW / '00_Config' / 'lib', root / '00_Config' / 'lib')
        scripts = root / '00_Config' / 'scripts'
        scripts.mkdir(parents=True)
        for n in range(1, 11):
            hoja = scripts / f'hoja{n:02d}.sh'
            hoja.write_text(f'#!/bin/bash\nprintf "LISTO {n}\\n"\nexit 0\n')
            hoja.chmod(0o755)

        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        mark = len(session.data)
        session.send_after_prompt('010\n')
        self.assertTrue(session.wait_for('Ejecutando', start=mark, timeout=20),
                        session.text()[-2000:])
        self.assertTrue(session.wait_for('hoja10.sh', start=mark, timeout=20),
                        session.text()[-2000:])
        self.assertNotIn('LISTO 8', session.data[mark:].decode('utf-8', 'replace'),
                         session.text()[-2000:])
        session.send_after_prompt('\n')
        session.send_after_prompt('0\n')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── quick_report con motor y python3 de mentira (sin scans reales) ──
    def _quick_report(self, root, engine_ok, stdin, opener='fail', display=''):
        bindir = root / 'bin'
        bindir.mkdir()
        real_python = shutil.which('python3') or '/usr/bin/python3'
        html = (root / '11_Reports' / 'generated' / '192.0.2.10'
                / 'informe_tecnico.html')
        html.parent.mkdir(parents=True, exist_ok=True)
        html.write_text('informe sintético\n')
        findings = html.parent / 'findings.json'
        receipt = json.dumps({'archivos': [str(findings), str(html)]})
        python3 = bindir / 'python3'
        python3.write_text(
            '#!/bin/bash\n'
            'if [[ "${1:-}" == "-c" ]]; then exec "' + real_python + '" "$@"; fi\n'
            'if [[ "${STUB_ENGINE_OK:-0}" == "1" ]]; then '
            'printf \'%s\\n\' "$STUB_ENGINE_JSON"; exit 0; fi\n'
            'echo boom >&2\n'
            'exit 1\n')
        python3.chmod(0o755)
        for name, body in (
                ('clear', '#!/bin/bash\nexit 0\n'),
                ('whoami', '#!/bin/bash\nprintf "sintetico\\n"\n')):
            stub = bindir / name
            stub.write_text(body)
            stub.chmod(0o755)
        path_value = str(bindir) + ':' + os.environ['PATH']
        if opener == 'absent':
            # PATH sin xdg-open: solo el bindir y los enlaces imprescindibles.
            for tool in ('bash', 'cat', 'dirname', 'head', 'mktemp', 'rm', 'tr'):
                found = shutil.which(tool)
                if found:
                    (bindir / tool).symlink_to(found)
            path_value = str(bindir)
        else:
            # 'fail': opener que deja marca y sale 99. 'rc1': marca y sale 1.
            stub = bindir / 'xdg-open'
            stub.write_text(
                '#!/bin/bash\nprintf called > "$XDG_OPEN_MARKER"\n'
                + ('exit 1\n' if opener == 'rc1' else 'exit 99\n'))
            stub.chmod(0o755)
        generator = root / '11_Reports' / 'report_generator.sh'
        generator.write_text('#!/bin/bash\nexec python3 report_engine.py "$@"\n')
        generator.chmod(0o755)
        (root / '11_Reports' / '.report_profile').write_text(
            'cliente=Synthetic\nauditor=Test\n')
        tmpdir = root / 'tmp-stderr'
        tmpdir.mkdir()
        home = root / 'home'
        home.mkdir(exist_ok=True)
        marker = root / 'opened'
        env = dict(os.environ)
        env.update({
            'PATH': path_value,
            'HOME': str(home),
            'TERM': 'dumb',
            'TMPDIR': str(tmpdir),
            'DISPLAY': display,
            'WAYLAND_DISPLAY': '',
            'PYTHONDONTWRITEBYTECODE': '1',
            'STUB_ENGINE_OK': '1' if engine_ok else '0',
            'STUB_ENGINE_JSON': receipt,
            'XDG_OPEN_MARKER': str(marker),
        })
        result = subprocess.run(
            [shutil.which('bash') or '/bin/bash', '--noprofile', '--norc',
             '-c', 'source "$1"; quick_report', 'quick-report-test',
             str(root / 'cyber_framework.sh')],
            input=stdin, text=True, capture_output=True,
            cwd=str(root), env=env, timeout=30)
        return result, html, marker, tmpdir

    def test_quick_report_reports_engine_failure(self):
        root = self._stub_framework()
        result, _html, marker, tmpdir = self._quick_report(
            root, engine_ok=False, stdin='1\n\n')
        combined = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, combined)
        self.assertIn('boom', combined)
        self.assertIn('El motor de informes falló (rc=1)', combined)
        self.assertNotIn('✔', combined)
        self.assertNotIn('Informes escritos en esta ejecución', combined)
        self.assertFalse(marker.exists())
        self.assertEqual(list(tmpdir.iterdir()), [])

    def test_quick_report_without_opener_prints_path(self):
        # Sin opener en PATH no se pregunta, decida lo que decida DISPLAY.
        root = self._stub_framework()
        result, html, marker, tmpdir = self._quick_report(
            root, engine_ok=True, stdin='1\ns\n\n',
            opener='absent', display=':0.0')
        combined = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, combined)
        self.assertIn(str(html), result.stdout)
        self.assertIn('Informes escritos en esta ejecución', result.stdout)
        self.assertNotIn('¿Abrir informe HTML?', combined)
        self.assertNotIn('orden no encontrada', combined)
        self.assertNotIn('command not found', combined)
        self.assertFalse(marker.exists())
        self.assertEqual(list(tmpdir.iterdir()), [])

    def test_quick_report_opener_failure_is_reported(self):
        root = self._stub_framework()
        result, html, marker, tmpdir = self._quick_report(
            root, engine_ok=True, stdin='1\ns\n\n',
            opener='rc1', display=':0.0')
        combined = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, combined)
        self.assertTrue(marker.exists(), 'el opener de mentira no fue invocado')
        self.assertIn('¿Abrir informe HTML?', combined)
        self.assertIn('No se pudo abrir el navegador', result.stdout)
        self.assertIn(f'el informe está en: {html}', result.stdout)
        self.assertEqual(list(tmpdir.iterdir()), [])

    # ── Ctrl+C durante una hoja: estado interrupt, sin pausa ──
    def test_ctrl_c_during_leaf_reports_interrupt(self):
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copy2(FW / 'cyber_framework.sh', root / 'cyber_framework.sh')
        shutil.copytree(FW / '00_Config' / 'lib', root / '00_Config' / 'lib')
        scripts = root / '00_Config' / 'scripts'
        scripts.mkdir(parents=True)
        lento = scripts / 'lento.sh'
        # sleep como último comando: al morir por SIGINT la hoja sale 130.
        lento.write_text('#!/bin/bash\nsleep 30\n')
        lento.chmod(0o755)

        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('00\n')
        self.assertTrue(session.wait_for('Selecciona un script', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('1\n')
        self.assertTrue(session.wait_for('Ejecutando', timeout=20),
                        session.text()[-2000:])
        # Espera a que la hoja esté realmente en ejecución antes de la señal:
        # si llega durante el lanzamiento, sleep ni siquiera ha nacido.
        time.sleep(1.0)
        start = len(session.data)
        session.send('\x03')
        self.assertTrue(
            session.wait_for('Interrumpido por el usuario', start=start, timeout=20),
            session.text()[-3000:])
        self.assertTrue(session.wait_for('Selecciona un script', start=start, timeout=20),
                        session.text()[-3000:])
        segment = session.data[start:].decode('utf-8', 'replace')
        self.assertIn('Interrumpido por el usuario', segment, segment)
        self.assertNotIn('falló', segment, segment)
        self.assertNotIn('Presiona Enter', segment, segment)
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C en la hoja')
        session.send_after_prompt('0\n')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start, timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── Ctrl+C en _prompt_read_literal / _prompt_stable_tool ──
    def test_read_literal_returns_130_on_interrupt(self):
        lib = FW / '00_Config' / 'lib' / 'prompt.bash'
        session = self.spawn(
            ['bash', '-c',
             f'source "$1" || exit 91; ui_install_int_trap; '
             'printf "Valor: " >&2; _prompt_read_literal TEXTO v; '
             'printf "RC=%s\\n" "$?"',
             'pty-test', str(lib)],
            cwd=FW / '00_Config')
        self.assertTrue(session.wait_for('Valor: ', timeout=10),
                        session.text()[-2000:])
        session.send_after_prompt('\x03')
        status = session.wait(timeout=10)
        self.assertIsNotNone(status, session.text()[-2000:])
        self.assertFalse(os.WIFSIGNALED(status),
                         'el shell murió por señal: ' + session.text()[-2000:])
        self.assertIn('RC=130', session.text(), session.text()[-2000:])

        session = self.spawn(
            ['bash', '-c',
             f'source "$1" || exit 91; ui_install_int_trap; '
             '_prompt_stable_tool x.sh x.sh; printf "RC=%s\\n" "$?"',
             'pty-test', str(lib)],
            cwd=FW / '00_Config')
        self.assertTrue(session.wait_for('Modo [1]:', timeout=10),
                        session.text()[-2000:])
        session.send_after_prompt('\x03')
        status = session.wait(timeout=10)
        self.assertIsNotNone(status, session.text()[-2000:])
        self.assertFalse(os.WIFSIGNALED(status),
                         'el shell murió por señal: ' + session.text()[-2000:])
        self.assertIn('RC=130', session.text(), session.text()[-2000:])

    # ── Ctrl+C en el modo manual de prompt_for_slots ────────
    def test_manual_mode_interrupt_is_130_not_eof(self):
        root = Path(tempfile.mkdtemp(prefix='manager-pty-'))
        self.addCleanup(shutil.rmtree, root, True)
        script = root / 'x.sh'
        script.write_text('#!/bin/bash\n# Uso: ./x.sh --flag <TEXTO>\nexit 0\n')
        script.chmod(0o755)
        lib = FW / '00_Config' / 'lib' / 'prompt.bash'
        session = self.spawn(
            ['bash', '-c',
             f'source "$1" || exit 91; ui_install_int_trap; '
             'prompt_for_slots "$2" "x.sh" >/dev/null; printf "RC=%s\\n" "$?"',
             'pty-test', str(lib), str(script)],
            cwd=root)
        self.assertTrue(session.wait_for('Escribe los argumentos completos', timeout=10),
                        session.text()[-2000:])
        session.send_after_prompt('\x03')
        status = session.wait(timeout=10)
        self.assertIsNotNone(status, session.text()[-2000:])
        self.assertFalse(os.WIFSIGNALED(status),
                         'el shell murió por señal: ' + session.text()[-2000:])
        self.assertIn('RC=130', session.text(), session.text()[-2000:])
        self.assertNotIn('RC=2', session.text(), session.text()[-2000:])

    # ── quick_report: EOF e interrupción no generan ni guardan ──
    def test_quick_report_eof_and_interrupt_do_not_open_nor_save(self):
        root = self._stub_framework()
        bindir = root / 'bin'
        bindir.mkdir()
        for name, body in (
                ('clear', '#!/bin/bash\nexit 0\n'),
                ('whoami', '#!/bin/bash\nprintf "sintetico\\n"\n')):
            stub = bindir / name
            stub.write_text(body)
            stub.chmod(0o755)
        home = root / 'home'
        home.mkdir(exist_ok=True)
        profile = root / 'profile' / '.report_profile'
        profile.parent.mkdir()
        runner = root / 'run_quick.sh'
        runner.write_text(
            '#!/bin/bash\n'
            + f'export PATH="{bindir}:$PATH"\n'
            + f'export HOME="{home}"\n'
            + f'export REPORT_PROFILE_FILE="{profile}"\n'
            + f'source "{root}/cyber_framework.sh" || exit 91\n'
            + 'quick_report\n'
            + 'printf "RC=%s\\n" "$?"\n')
        runner.chmod(0o755)

        # EOF por tubería: return 0 sin generar (comportamiento previo).
        eof = subprocess.run(['/bin/bash', str(runner)], input='',
                             text=True, capture_output=True, cwd=str(root), timeout=30)
        self.assertEqual(eof.returncode, 0, eof.stdout + eof.stderr)
        self.assertIn('RC=0', eof.stdout, eof.stdout + eof.stderr)
        self.assertNotIn('Generando informe', eof.stdout + eof.stderr)
        self.assertFalse(profile.exists())

        # Ctrl+C en el prompt de tipo de informe (PTY, vía el menú R: el trap
        # lo instala main): vuelve al menú principal sin generar ni guardar.
        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('R\n')
        self.assertTrue(session.wait_for('Elige tipo de informe', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        session.send_after_prompt('\x03')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start, timeout=20),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C en R')
        self.assertNotIn('Generando informe', session.text(), session.text()[-2000:])
        self.assertFalse(profile.exists())
        self.assertFalse((root / '11_Reports' / '.report_profile').exists())
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── Ctrl+C en el menú principal: redibuja y Q sale ──────
    def test_main_ctrl_c_redraws(self):
        session = self.spawn(['bash', './cyber_framework.sh'])
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        session.send_after_prompt('\x03')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start, timeout=20),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])

    # ── Ctrl+C en la elección de K: vuelve al menú ──────────
    def test_keys_menu_ctrl_c_returns_to_menu(self):
        root = self._stub_framework()
        session = self.spawn(['bash', './cyber_framework.sh'], cwd=root)
        self.assertTrue(session.wait_for('Selecciona un módulo', timeout=20),
                        session.text()[-2000:])
        session.send_after_prompt('K\n')
        self.assertTrue(session.wait_for('Elige una opción', timeout=20),
                        session.text()[-2000:])
        start = len(session.data)
        session.send_after_prompt('\x03')
        self.assertTrue(session.wait_for('Selecciona un módulo', start=start, timeout=20),
                        session.text()[-2000:])
        self.assertIsNone(session.poll(), 'el gestor murió con Ctrl+C en K')
        session.send_after_prompt('Q\n')
        self.assertEqual(session.exit_code(), 0, session.text()[-2000:])


if __name__ == '__main__':
    unittest.main()
