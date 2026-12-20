"""Pruebas del índice de fichas: BM25, vectores y búsqueda híbrida RRF."""
import stat
import sys
import tempfile
import unittest
from pathlib import Path

FW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FW / "00_Config" / "lib"))

from ai import ficha_index  # noqa: E402
from ai.ollama_client import OllamaError  # noqa: E402


class FakeEmbed:
    model = "fake-embed"

    def __init__(self, vectors=None, fail=False, available=True):
        self.vectors = vectors or {}
        self.fail = fail
        self.available = available
        self.calls = []

    def has_model(self):
        return self.available

    def embed(self, textos, *, timeout=None):
        self.calls.append(list(textos))
        if self.fail:
            raise OllamaError("fallo de embeddings")
        return [self.vectors.get(t, [0.0, 0.0, 0.0, 1.0]) for t in textos]


def _write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class FichaIndexTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.tmp = self._t.name
        self.repo = Path(self.tmp)
        self.fw = self.repo / "CyberSecurity-Framework"
        self.fichas = self.fw / "00_Config" / "lib" / "ai" / "fichas"
        _write(
            self.fichas / "modulos" / "03.md",
            "# Módulo 03 — Escáneres\n\n"
            "Tecla: `03`\n"
            "Para qué sirve: Escanear puertos y servicios con Nmap.\n"
            "Incluye: Nmap, Masscan y Nikto.\n",
        )
        _write(
            self.fichas / "scripts" / "03_Scanners__network_scanners__nmap__nmap_smart.sh.md",
            "# Script: 03_Scanners/network_scanners/nmap/nmap_smart.sh\n\n"
            "Módulo: 03\n"
            "Tipo: script\n"
            "Para qué sirve: nmap smart básico.\n",
        )
        _write(
            self.fichas / "opciones" / "00.wizard.1.md",
            "# Opción: `00.wizard.1`\n\n"
            "Módulo: 00\n"
            "Tipo: opción\n"
            "Para qué sirve: Añadir objetivos\n"
            "Entrada: host/puerto\n",
        )

    def test_bm25_finds_module_script_and_option(self):
        idx = ficha_index.FichaIndex.build(self.fw)
        self.assertEqual(idx.search("escaneres", k=1)[0].title,
                         "Módulo 03 — Escáneres")
        self.assertIn("nmap_smart.sh", idx.search("nmap smart", k=1)[0].path)
        self.assertIn("00.wizard.1", idx.search("añadir objetivos wizard", k=1)[0].path)

    def test_cosine_is_pure_python_and_handles_zero(self):
        self.assertAlmostEqual(ficha_index._cosine([1, 0], [1, 0]), 1.0)
        self.assertEqual(ficha_index._cosine([1, 0], [0, 1]), 0.0)
        self.assertEqual(ficha_index._cosine([], [1]), 0.0)
        self.assertEqual(ficha_index._cosine([0, 0], [1, 0]), 0.0)

    def test_vectors_and_bm25_fuse_by_rank(self):
        idx = ficha_index.FichaIndex.build(self.fw, embed_client=FakeEmbed({
            "pregunta": [0.0, 0.0, 0.0, 1.0]}))
        self.assertEqual(idx.mode, "listo")
        self.assertEqual(idx.search("pregunta", k=1, embed_client=FakeEmbed({
            "pregunta": [0.0, 0.0, 0.0, 1.0]}))[0].path,
            "00_Config/lib/ai/fichas/modulos/03.md")

    def test_vector_only_hit_below_min_cosine_is_discarded(self):
        idx = ficha_index.FichaIndex.build(self.fw, embed_client=FakeEmbed({
            "pregunta": [1.0, 0.0, 0.0, 0.0]}))
        self.assertEqual(idx.search("zzzz", k=3, embed_client=FakeEmbed({
            "zzzz": [0.0, 1.0, 0.0, 0.0]})), [])

    def test_save_load_roundtrip_and_permissions(self):
        idx = ficha_index.FichaIndex.build(self.fw, embed_client=FakeEmbed({
            "a": [1.0, 0.0, 0.0, 0.0]}))
        p = Path(self.tmp) / "fichas_index.json"
        idx.save(p)
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(p.parent.stat().st_mode), 0o700)
        cargado = ficha_index.FichaIndex.load(p)
        self.assertEqual([c.path for c in cargado.cards], [c.path for c in idx.cards])
        self.assertEqual(cargado.vectors, idx.vectors)

    def test_stale_after_ficha_change(self):
        idx = ficha_index.FichaIndex.build(self.fw)
        _write(self.fichas / "modulos" / "03.md", "# Módulo 03\n\nCambiado.\n")
        self.assertTrue(idx.stale(self.fw))

    def test_model_change_rebuilds_vectors(self):
        p = Path(self.tmp) / "fichas_index.json"
        idx = ficha_index.load_or_build(self.fw, p, embed_client=FakeEmbed(
            {"a": [1.0, 0.0, 0.0, 0.0]}))
        self.assertEqual(idx.mode, "listo")
        otro = FakeEmbed({"a": [0.0, 1.0, 0.0, 0.0]})
        otro.model = "otro-embed"
        idx2 = ficha_index.load_or_build(self.fw, p, embed_client=otro)
        self.assertEqual(idx2.model, "otro-embed")

    def test_embedding_failure_falls_back_to_bm25(self):
        idx = ficha_index.FichaIndex.build(self.fw, embed_client=FakeEmbed(fail=True))
        self.assertEqual(idx.mode, "bm25")
        self.assertTrue(idx.search("escaneres", k=1))

    def test_status_listo_sin_vectores_y_bm25(self):
        listo = ficha_index.FichaIndex.build(self.fw, embed_client=FakeEmbed(
            {"a": [1, 0, 0, 0]}))
        self.assertEqual(listo.status(True), "listo")
        self.assertEqual(listo.status(False), "no_disponible")
        bm25 = ficha_index.FichaIndex.build(self.fw)
        self.assertEqual(bm25.status(False), "no_disponible")
        self.assertEqual(bm25.status(True), "sin_vectores")

    def test_load_or_build_reports_sin_vectores_when_model_available_but_embed_fails(self):
        p = Path(self.tmp) / "fichas_index.json"
        idx = ficha_index.load_or_build(
            self.fw, p, embed_client=FakeEmbed(fail=True, available=True))
        self.assertEqual(idx.mode, "sin_vectores")
        self.assertEqual(idx.status(True), "sin_vectores")
        self.assertTrue(idx.search("escaneres", k=1))

    def test_load_corrupt_returns_none(self):
        p = Path(self.tmp) / "fichas_index.json"
        p.write_text("{no es json", encoding="utf-8")
        self.assertIsNone(ficha_index.FichaIndex.load(p))

    def test_load_or_build_emits_note_only_when_embedding(self):
        p = Path(self.tmp) / "fichas_index.json"
        notas = []
        ficha_index.load_or_build(self.fw, p, embed_client=FakeEmbed(),
                                  note=notas.append)
        self.assertEqual(len(notas), 1)
        self.assertIn("Preparando el índice de fichas", notas[0])
        # Caché válido: ni reembeber ni aviso.
        notas_cacheadas = []
        ficha_index.load_or_build(self.fw, p, embed_client=FakeEmbed(),
                                  note=notas_cacheadas.append)
        self.assertEqual(notas_cacheadas, [])

    def test_load_or_build_bm25_does_not_emit_embedding_note(self):
        notas = []
        ficha_index.load_or_build(
            self.fw, Path(self.tmp) / "fichas_bm25.json", embed_client=None,
            note=notas.append, usar_embeddings=False)
        self.assertEqual(notas, [])
        notas_sin_modelo = []
        ficha_index.load_or_build(
            self.fw, Path(self.tmp) / "fichas_sin_modelo.json",
            embed_client=FakeEmbed(available=False),
            note=notas_sin_modelo.append)
        self.assertEqual(notas_sin_modelo, [])


if __name__ == "__main__":
    unittest.main()
