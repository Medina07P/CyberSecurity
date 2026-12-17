"""Pruebas del generador y las fichas Markdown del asistente IA.

Aisladas: las pruebas de piezas usan árboles sintéticos en un temporal; la
cobertura se contrasta contra el árbol y `MENU-OPCIONES.md` vivos.
"""
import re
import sys
import tempfile
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FW / "00_Config" / "lib"))

from ai import fichas as ficha_mod  # noqa: E402
from ai import modules as modules_mod  # noqa: E402


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class CoverageTests(unittest.TestCase):
    def test_coverage_uses_live_tree(self):
        fichas = ficha_mod.build_all(FW, FW.parent)
        scripts = ficha_mod.discover_scripts(FW)
        menu = ficha_mod.parse_menu((FW.parent / "docs" / "MENU-OPCIONES.md").read_text())
        modules = [k for k, _, _ in modules_mod.MODULES]
        option_keys = [k for k in menu
                       if k not in modules and not re.match(r"^\d\d_.*\.(sh|py|ps1)$", k)]
        self.assertEqual(len(modules), 14)
        self.assertEqual(len(scripts), 137)
        self.assertEqual(len(option_keys), 238)
        for key in modules:
            self.assertIn(ficha_mod.module_file(key), fichas)
        for rel in scripts:
            self.assertIn(ficha_mod.script_file(rel), fichas)
        for key in option_keys:
            self.assertIn(ficha_mod.option_file(key), fichas)
        self.assertEqual(len(fichas), 14 + 137 + 238)

    def test_every_ficha_has_title_and_body(self):
        for rel, text in ficha_mod.build_all(FW, FW.parent).items():
            self.assertTrue(text.startswith("# "), rel)
            self.assertGreater(len(text.strip()), 80, rel)
            self.assertIn("Para qué sirve:", text, rel)

    def test_no_generated_ficha_contains_a_secret_value(self):
        patron = re.compile(r"(?i)(password|token|api[_-]?key)\s*[:=]\s*\S{8,}")
        for rel, text in ficha_mod.build_all(FW, FW.parent).items():
            self.assertIsNone(patron.search(text), rel)


class PieceTests(unittest.TestCase):
    def test_module_intro_parser_reads_quoted_lines(self):
        bloques = ficha_mod.parse_module_intro(
            "case \"${1-}\" in\n  03_Scanners)\n"
            "    printf '%s\\n' \\\n      'Para qué sirve: Escanear.' \\\n"
            "      'Entrada: Host.'\n    ;;\nesac\n")
        self.assertEqual(bloques["03_Scanners"],
                         ["Para qué sirve: Escanear.", "Entrada: Host."])

    def test_option_file_is_safe_for_question_key(self):
        self.assertEqual(ficha_mod.option_file("?"), "opciones/_3f.md")
        self.assertEqual(ficha_mod.option_file("00.wizard.1"), "opciones/00.wizard.1.md")

    def test_script_ficha_marks_dangerous_and_generator(self):
        with tempfile.TemporaryDirectory() as d:
            fw = Path(d) / "CyberSecurity-Framework"
            _write(fw / "03_Scanners" / "x" / "peligro.sh",
                   "#!/bin/bash\n# Uso: ./peligro.sh <host>\n# Ejemplo: ./peligro.sh 127.0.0.1\n"
                   "cat > otro.sh << 'EOF'\nhola\nEOF\n")
            _write(fw / "00_Config" / "lib" / "dangerous.txt", "03_Scanners/x/peligro.sh\n")
            _write(fw.parent / "docs" / "MENU-OPCIONES.md", "")
            fichas = ficha_mod.build_all(fw, fw.parent)
            texto = fichas[ficha_mod.script_file("03_Scanners/x/peligro.sh")]
            self.assertIn("Peligroso: sí", texto)
            self.assertIn("Generador: sí", texto)
            self.assertIn("Uso: ./peligro.sh <host>", texto)

    def test_load_all_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            fw = Path(d) / "CyberSecurity-Framework"
            _write(fw / "00_Config" / "lib" / "ai" / "fichas" / "modulos" / "03.md",
                   "# Módulo 03 — Escáneres\n\nPara qué sirve: Escanear.\n")
            n = ficha_mod.load_all(fw)
            self.assertEqual(len(n), 1)
            self.assertEqual(n[0].kind, "modulo")
            self.assertTrue(n[0].cite().startswith("00_Config/lib/ai/fichas/modulos/03.md:1-"))


if __name__ == "__main__":
    unittest.main()
