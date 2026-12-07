import json
import unittest
from pathlib import Path

from test_review import case, obs, setsrc

from process_review.analyze import LOST, PART, assess, record_groups
from process_review.collect import collect


class SourceChecks(unittest.TestCase):
    def test_real_osv_alias_sample(self):
        """Реальный отдельный запрос: шесть исходных идентификаторов описывают три группы."""
        x = json.loads(
            (
                Path(__file__).resolve().parents[1] / "examples/osv-aliases.json"
            ).read_bytes()
        )
        returned = {v["id"] for v in x["response"]["results"][0]["vulns"]}
        self.assertEqual(returned, {v["id"] for v in x["records"]})
        self.assertEqual(len(returned), 6)
        g = record_groups(x["records"])
        self.assertEqual(
            {next(a for a in keys if a.startswith("CVE-")) for keys, rs in g},
            {"CVE-2025-27516", "CVE-2024-56201", "CVE-2024-56326"},
        )
        self.assertEqual(len(g), 3)
        self.assertTrue(all(any(not r["withdrawn"] for r in rs) for _, rs in g))

    def test_extra_package_is_not_a_bill_of_materials(self):
        """Отдельно названный пакет не восполняет отсутствующий SBOM выпуска."""
        b = case("github-cli")
        k = "package"
        setsrc(
            b,
            k,
            dict(
                name="six",
                ecosystem="PyPI",
                version="1.17.0",
                repo=b.settings["repo"],
                sha=b.settings["sha"],
            ),
            url="user:package",
        )
        q = {"package": {"ecosystem": "PyPI", "name": "six"}, "version": "1.17.0"}
        setsrc(b, "osv-batch-1", {"results": [{}]}, query={"queries": [q]})
        r = assess(b)
        self.assertEqual(obs(r, "composition")["state"], LOST)
        self.assertEqual(obs(r, "package")["state"], PART)
        self.assertEqual(obs(r, "package")["values"]["checked"], 1)

    def test_tag_object_is_unambiguous(self):
        """При публикации используется полный путь refs/tags, даже если есть одноимённая ветвь."""
        b0 = case()
        urls = {}

        def rd(b, k, u, g, query=None):
            urls[k] = u
            v = b0.value(k)
            setsrc(
                b,
                k,
                v,
                group=g,
                url=u,
                status=200 if v is not None else 404,
                next_page=False,
            )
            return v

        b = collect(
            b0.settings["repo"],
            b0.settings["tag"],
            days=180,
            anchor="release",
            sbom=b0.bodies["sbom"],
            reader=rd,
        )
        self.assertIn("refs%2Ftags%2Fv1.2.1", urls["target"])
        self.assertEqual(b.settings["sha"], b0.settings["sha"])
