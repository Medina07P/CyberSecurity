"""Contadores del menú (count_scripts/count_files) con caché y arranque verificado.

Pruebas sintéticas: copias temporales del gestor + 00_Config/lib; nunca el
framework real con datos, nunca red, sudo ni herramientas reales.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

FRAMEWORK = Path(__file__).resolve().parents[1]
MANAGER = FRAMEWORK / "cyber_framework.sh"
LIB_DIR = FRAMEWORK / "00_Config" / "lib"
BASH = shutil.which("bash") or "/bin/bash"

# Módulos reales con descubrimiento genérico; 08 y 10 usan inventarios fijos.
MODULES = (
    "00_Config", "01_OSINT", "02_Recon", "03_Scanners", "04_Enumeration",
    "05_Exploitation", "06_PostExploitation", "07_Wireless",
    "09_Automation", "11_Reports", "12_Knowledge_Base", "13_Labs",
)

# Exclusiones de la lista genérica de run_module_scripts (+ árboles generados).
EXCLUDED_DIRS = {"lib", "tests", "scans", "results", "__pycache__"}
SCRIPT_SUFFIXES = (".sh", ".py", ".ps1")


def listed_leaves(module_root):
    """Recuento independiente que reproduce la regla de la lista genérica."""
    run_all, sh, py, ps1 = [], [], [], []
    for path in sorted(Path(module_root).rglob("*")):
        if not path.is_file():
            continue
        parts = set(path.relative_to(module_root).parts[:-1])
        if parts & EXCLUDED_DIRS:
            continue
        name = path.name
        if name.endswith(".bak"):
            continue
        if name.startswith("run_all_") and name.endswith(".sh"):
            run_all.append(name)
        elif name.endswith(".sh"):
            if "run_all" not in name:
                sh.append(name)
        elif name.endswith(".py"):
            py.append(name)
        elif name.endswith(".ps1"):
            ps1.append(name)
    return len(run_all) + len(sh) + len(py) + len(ps1)


def run_bash(body, args=(), stdin="", cwd=None, env=None):
    script = 'source "$MANAGER" || exit 98\n' + body
    full_env = dict(os.environ)
    full_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    full_env["TERM"] = "dumb"
    full_env["MANAGER"] = str(MANAGER)
    if env:
        full_env.update(env)
    return subprocess.run(
        [BASH, "--noprofile", "--norc", "-c", script, "test-counts", *args],
        input=stdin, text=True, capture_output=True,
        cwd=str(cwd or FRAMEWORK), env=full_env, timeout=30,
    )


class TempModule(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="manager-counts-", dir=os.environ.get("TMPDIR", "/tmp/opencode"))
        self.addCleanup(self.tmp.cleanup)
        self.mod = Path(self.tmp.name) / "01_OSINT"
        self.mod.mkdir()


class CountTests(TempModule):
    def test_count_scripts_ignores_lib_tests_and_generated(self):
        mod = self.mod
        (mod / "a.sh").write_text("#!/bin/bash\n")
        (mod / "b.py").write_text("print('x')\n")
        (mod / "c.ps1").write_text("Write-Output 1\n")
        for sub, name in (("lib", "x.sh"), ("tests", "y.sh"),
                          ("scans", "z.sh"), ("results", "r.json"),
                          ("__pycache__", "cached.py"), ("results", "deep.sh")):
            (mod / sub).mkdir(parents=True, exist_ok=True)
            (mod / sub / name).write_text("x\n")
        (mod / "scans" / "deep.sh").write_text("#!/bin/bash\n")
        (mod / "lib" / "nested").mkdir(parents=True, exist_ok=True)
        (mod / "lib" / "nested" / "deep.sh").write_text("#!/bin/bash\n")
        result = run_bash(
            'printf "SCRIPTS=%s\\n" "$(count_scripts "$1")"\n'
            'printf "FILES=%s\\n" "$(count_files "$1")"\n',
            args=(str(mod),),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SCRIPTS=3", result.stdout)
        self.assertIn("FILES=3", result.stdout)

    def test_count_scripts_excludes_bak_and_pycache(self):
        mod = self.mod
        (mod / "a.sh").write_text("#!/bin/bash\n")
        (mod / "a.sh.bak").write_text("#!/bin/bash\n")
        (mod / "b.bak").write_text("x\n")
        (mod / "__pycache__").mkdir()
        (mod / "__pycache__" / "x.py").write_text("x=1\n")
        (mod / "__pycache__" / "x.sh").write_text("#!/bin/bash\n")
        result = run_bash('count_scripts "$1"\n', args=(str(mod),))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1", result.stdout + result.stderr)

    def test_count_scripts_matches_listed_leaves(self):
        for module in MODULES:
            module_root = FRAMEWORK / module
            with self.subTest(module=module):
                expected = listed_leaves(module_root)
                result = run_bash('count_scripts "$1"\n', args=(str(module_root),))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(int(result.stdout.strip()), expected,
                                 f"{module}: count_scripts={result.stdout.strip()} listed={expected}")

    def test_count_files_missing_dir_is_zero(self):
        result = run_bash('count_files "$1"; count_scripts "$1"\n',
                          args=(str(self.mod / "nope"),))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["0", "0"])

    def test_cache_avoids_second_scan(self):
        mod = self.mod
        (mod / "a.sh").write_text("#!/bin/bash\n")
        result = run_bash(
            'count_scripts "$1" >/dev/null\n'
            'first="$_COUNT_RESULT"\n'
            'cached_key="scripts:$1"\n'
            'cached="${_COUNTS_CACHE[$cached_key]-MISSING}"\n'
            'touch "$1/zz_nuevo.sh"\n'
            'count_scripts "$1" >/dev/null\n'
            'second="$_COUNT_RESULT"\n'
            'counts_invalidate\n'
            'count_scripts "$1" >/dev/null\n'
            'third="$_COUNT_RESULT"\n'
            'printf "FIRST=%s CACHED=%s SECOND=%s THIRD=%s\\n" "$first" "$cached" "$second" "$third"\n',
            args=(str(mod),),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("FIRST=1 CACHED=1 SECOND=1 THIRD=2", result.stdout, result.stdout + result.stderr)

    def test_cache_invalidated_after_manual_change_and_invalidate(self):
        mod = self.mod
        (mod / "a.sh").write_text("#!/bin/bash\n")
        result = run_bash(
            'n1="$(count_scripts "$1")"\n'
            'counts_invalidate\n'
            'n2="$(count_scripts "$1")"\n'
            'printf "%s %s\\n" "$n1" "$n2"\n',
            args=(str(mod),),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1 1")


class FakeFramework:
    """Copia temporal del gestor + 00_Config/lib completos; nunca datos reales."""

    def __init__(self, root):
        self.root = Path(root)
        self.fw = self.root / "CyberSecurity-Framework"
        self.lib = self.fw / "00_Config" / "lib"
        self.lib.mkdir(parents=True)
        shutil.copy2(MANAGER, self.fw / "cyber_framework.sh")
        for src in LIB_DIR.iterdir():
            dst = self.lib / src.name
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy2(src, dst)

    def run_manager(self, stdin="", argv=None, env=None):
        full_env = dict(os.environ)
        full_env["PYTHONDONTWRITEBYTECODE"] = "1"
        full_env["TERM"] = "dumb"
        full_env["HOME"] = str(self.root / "home")
        (self.root / "home").mkdir(exist_ok=True)
        if env:
            full_env.update(env)
        return subprocess.run(
            [BASH, str(self.fw / "cyber_framework.sh"), *(argv or [])],
            input=stdin, text=True, capture_output=True,
            cwd=str(self.fw), env=full_env, timeout=30,
        )


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="manager-startup-", dir=os.environ.get("TMPDIR", "/tmp/opencode"))
        self.addCleanup(self.tmp.cleanup)
        self.fx = FakeFramework(self.tmp.name)

    def test_startup_fails_clearly_without_required_library(self):
        (self.fx.lib / "session.bash").unlink()
        result = self.fx.run_manager(stdin="Q\n")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Falta la biblioteca", result.stderr)
        self.assertIn("session.bash", result.stderr)

    def test_startup_reports_library_without_sentinel(self):
        (self.fx.lib / "session.bash").write_text("# vacía a propósito\n")
        result = self.fx.run_manager(stdin="Q\n")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("no define session_target", result.stderr)

    def test_missing_menu_library_reports_clearly(self):
        (self.fx.lib / "automation_menu.bash").unlink()
        result = self.fx.run_manager(stdin="09\nQ\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Falta la biblioteca 00_Config/lib/automation_menu.bash",
                      result.stdout + result.stderr)
        # El gestor sigue vivo tras el error y sale con 0 tras Q.
        self.assertIn("¡Hasta luego!", result.stdout)


class ExtractedRunModuleTests(unittest.TestCase):
    def test_run_module_scripts_works_without_require_lib(self):
        """Los fixtures cerrados extraen run_module_scripts por texto, sin require_lib.

        Misma extracción que tests/test_evidence_menu.py y
        tests/cross_module_fixture._manager_functions: cuerpo entre
        'run_module_scripts() {' y el marcador '# ─── Funciones para módulos específicos',
        redefinida en un shell con stubs, sin require_lib ni counts_invalidate.
        """
        manager = MANAGER.read_text(encoding="utf-8")
        listing = manager.split("run_module_scripts() {", 1)[1].split(
            "# ─── Funciones para módulos específicos", 1)[0]
        tmp = tempfile.TemporaryDirectory(prefix="manager-extracted-", dir=os.environ.get("TMPDIR", "/tmp/opencode"))
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        mod = root / "01_OSINT"
        mod.mkdir()
        (mod / "inert.sh").write_text("#!/bin/bash\nexit 97\n")
        body = (
            "clear_screen() { :; }\n"
            "module_intro() { :; }\n"
            "params_is_dangerous() { return 1; }\n"
            "params_mode() { echo manual; }\n"
            "params_is_generator() { return 1; }\n"
            "pause() { :; }\n"
            f'cd "{root}"\n'
            "run_module_scripts() {" + listing +
            f"\nrun_module_scripts {mod.name} original\n"
        )
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["TERM"] = "dumb"
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "-c", body],
            input="0\n", text=True, capture_output=True, cwd=str(root), env=env, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("scripts disponibles", result.stdout)
        self.assertNotIn("command not found", result.stderr)
        self.assertNotIn("require_lib", result.stderr)
        self.assertNotIn("counts_invalidate", result.stderr)


class SilentFailureTests(TempModule):
    """Caminos del gestor que antes perdían el fallo en silencio (Task 11)."""

    def test_keys_line_without_python3(self):
        empty_bin = Path(self.tmp.name) / "sin-python3"
        empty_bin.mkdir()
        err = Path(self.tmp.name) / "err.txt"
        body = (
            'old_path="$PATH"\n'
            'export PATH="$1"\n'
            'out="$(keys_resumen_line 2>"$2")"; rc_line=$?\n'
            'export PATH="$old_path"\n'
            'printf "LINE=%s\\nRC=%s\\n" "$out" "$rc_line"\n'
            'printf "ERR1BEGIN\\n"; cat "$2"; printf "ERR1END\\n"\n'
            'export PATH="$1"\n'
            'keys_helper estado 2>"$2"; rc_helper=$?\n'
            'export PATH="$old_path"\n'
            'printf "RCHELPER=%s\\n" "$rc_helper"\n'
            'printf "ERR2BEGIN\\n"; cat "$2"; printf "ERR2END\\n"\n'
        )
        result = run_bash(body, args=(str(empty_bin), str(err)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("LINE=registro no disponible", result.stdout,
                      result.stdout + result.stderr)
        self.assertIn("RC=0\n", result.stdout, result.stdout + result.stderr)
        self.assertIn("RCHELPER=127", result.stdout, result.stdout + result.stderr)
        self.assertIn("python3 no disponible: registro de claves no consultable",
                      result.stdout, result.stdout + result.stderr)
        self.assertNotIn("command not found", result.stdout + result.stderr)

    def test_dependencies_dynamic_installer_is_guarded(self):
        manager = MANAGER.read_text(encoding="utf-8")
        body = manager.split("dependencies_menu() {", 1)[1].split(
            "# ─── Bucle Principal", 1)[0]
        guard = body.find('declare -F "$funcion"')
        self.assertNotEqual(guard, -1, "falta la guarda declare -F en dependencies_menu")
        invoke = body.find('"$funcion"', guard + len('declare -F "$funcion"'))
        self.assertNotEqual(invoke, -1, "desapareció la llamada dinámica")
        self.assertLess(guard, invoke)
        self.assertIn("Esta instalación no está disponible en esta versión", body)
        self.assertIn("return 1", body)


if __name__ == "__main__":
    unittest.main()
