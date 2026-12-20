"""Pruebas de documentación: menciones mínimas de la guía, el manual y la
plantilla de configuración del asistente IA."""
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]


class DocsTests(unittest.TestCase):
    def test_guide_mentions_small_model_fichas_and_memory(self):
        text = (FW.parent / "docs" / "ASISTENTE-IA-2026-11-17.md").read_text()
        for needle in ("qwen2.5-coder:0.5b", "paraphrase-multilingual",
                       "fichas", "memoria", "reindexar", "usar_embeddings"):
            self.assertIn(needle, text)

    def test_guide_estado_row_and_memory_notice_are_honest(self):
        text = (FW.parent / "docs" / "ASISTENTE-IA-2026-11-17.md").read_text()
        fila_estado = [ln for ln in text.splitlines()
                       if ln.startswith("| `estado` |")][0]
        self.assertNotIn("memoria", fila_estado)
        fila_4 = [ln for ln in text.splitlines() if ln.startswith("| 4 ")][0]
        self.assertIn("fichas", fila_4)
        self.assertGreaterEqual(
            text.count("solo si hay un modelo disponible"), 2)

    def test_manager_guide_mentions_embeddings(self):
        text = (FW.parent / "docs" / "MANUAL-GESTOR.md").read_text()
        self.assertIn("embeddings", text)

    def test_example_config_has_new_keys(self):
        text = (FW / "09_Automation" / "ai" / "ai_config.yaml.example").read_text()
        for line in ("modelo: qwen2.5-coder:0.5b",
                     "modelo_embeddings: paraphrase-multilingual",
                     "usar_embeddings: true", "top_k: 3"):
            self.assertIn(line, text)


if __name__ == "__main__":
    unittest.main()
