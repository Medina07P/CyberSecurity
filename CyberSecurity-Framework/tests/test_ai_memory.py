"""Pruebas de la memoria persistente por objetivo del asistente IA."""
import stat
import sys
import tempfile
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FW / "00_Config" / "lib"))

from ai import memory  # noqa: E402


class MemoryTests(unittest.TestCase):
    def test_roundtrip_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            turns = [{"role": "user", "content": "hola"},
                     {"role": "assistant", "content": "buenas"}]
            p = memory.save(d, "10.0.0.5", turns, "resumen")
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(p.parent.stat().st_mode), 0o700)
            self.assertEqual(memory.load(d, "10.0.0.5"),
                             {"turnos": turns, "resumen": "resumen"})

    def test_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            memory.save(d, "sin_objetivo",
                        [{"role": "user", "content": "password=hunter2"}],
                        "token=abc123456")
            texto = (Path(d) / "memoria" / "sin_objetivo.json").read_text()
            self.assertNotIn("hunter2", texto)
            self.assertNotIn("abc123456", texto)
            self.assertIn("[REDACTADO]", texto)

    def test_caps_turns_and_chars(self):
        with tempfile.TemporaryDirectory() as d:
            turns = [{"role": "user", "content": "x" * 5000}
                     for _ in range(20)]
            memory.save(d, "s", turns, "y" * 5000)
            data = memory.load(d, "s")
            self.assertLessEqual(len(data["turnos"]), memory.MAX_TURNS)
            self.assertLessEqual(len(data["turnos"][0]["content"]),
                                 memory.MAX_TURN_CHARS)
            self.assertLessEqual(len(data["resumen"]), 2100)

    def test_corrupt_or_wrong_version_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            p = memory.path_for(d, "s")
            p.parent.mkdir(parents=True)
            p.write_text("{no json", encoding="utf-8")
            self.assertIsNone(memory.load(d, "s"))
            p.write_text('{"version": 99, "turnos": [], "resumen": ""}',
                         encoding="utf-8")
            self.assertIsNone(memory.load(d, "s"))

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = memory.path_for(d, "s")
            p.parent.mkdir(parents=True)
            fuera = Path(d) / "fuera.json"
            fuera.write_text("{}", encoding="utf-8")
            p.symlink_to(fuera)
            self.assertIsNone(memory.load(d, "s"))

    def test_clear(self):
        with tempfile.TemporaryDirectory() as d:
            memory.save(d, "s", [{"role": "user", "content": "hola"}], "")
            self.assertTrue(memory.clear(d, "s"))
            self.assertIsNone(memory.load(d, "s"))
            self.assertFalse(memory.clear(d, "s"))


if __name__ == "__main__":
    unittest.main()
