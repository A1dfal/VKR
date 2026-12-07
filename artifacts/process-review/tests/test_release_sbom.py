import unittest
from tempfile import TemporaryDirectory
from unittest.mock import Mock
from urllib.error import URLError
from urllib.request import Request

from test_review import case, obs, setsrc

from process_review.analyze import LOST, OK, assess
from process_review.collect import collect
from process_review.evidence import digest, dump
from process_review.release_sbom import ReleaseAssetRedirect
from process_review.storage import Store


class ReleaseSBOM(unittest.TestCase):
    def setUp(self):
        self.saved = case()
        self.asset = next(
            asset
            for asset in self.saved.value("release")["assets"]
            if asset["name"].endswith("-sbom.cdx.json")
        )
        self.raw = self.saved.bodies["sbom"]
        self.download = Mock(return_value=self.raw)

    def read(self, b, key, url, group, query=None):
        src = self.saved.sources[key]
        extra = {field: src[field] for field in ("next_page", "query") if field in src}
        b.add(
            key,
            url,
            self.saved.bodies[key],
            group=group,
            status=src["status"],
            seen=src["seen"],
            error=src["error"],
            extra=extra,
        )
        if query is not None:
            self.assertEqual(extra["query"], query)
        return b.value(key)

    def run_collect(self, ref=None, anchor="release", **kwargs):
        settings = self.saved.settings
        return collect(
            settings["repo"],
            ref or settings["ref"],
            anchor=anchor,
            days=settings["days"],
            reader=self.read,
            asset_reader=self.download,
            **kwargs,
        )

    def set_assets(self, *assets):
        rel = self.saved.value("release")
        setsrc(self.saved, "release", dict(rel, assets=list(assets)))

    def test_published_sbom_is_linked_and_checked(self):
        """SBOM издателя найден автоматически; проверены все семь версий OpenSecOps."""
        b = self.run_collect()
        self.download.assert_called_once_with(self.asset["browser_download_url"])
        self.assertEqual(b.bodies["sbom"], self.raw)
        self.assertEqual(b.sources["sbom"]["url"], self.asset["browser_download_url"])
        r = obs(assess(b), "composition")
        self.assertEqual(r["state"], OK)
        self.assertEqual(r["values"]["checked"], 7)
        self.assertTrue(r["values"]["matched"])
        self.assertEqual(r["values"]["sbom_search"]["state"], "downloaded")
        self.assertIn("release", r["sources"])
        with TemporaryDirectory() as root:
            store = Store(root)
            run = store.save(b)
            self.assertEqual(store.report(run), store.report(store.replay(run)))
        self.download.assert_called_once()

    def test_release_without_sbom_keeps_analysis_available(self):
        """Выпуск GitHub CLI без SBOM даёт отчёт с причиной пропуска проверки состава."""
        self.saved = case("github-cli")
        r = assess(self.run_collect())
        self.download.assert_not_called()
        self.assertEqual(obs(r, "history")["values"]["count"], 123)
        o = obs(r, "composition")
        self.assertEqual(o["state"], LOST)
        self.assertEqual(o["values"]["sbom_search"]["state"], "not_found")
        self.assertIn("В файлах выбранного выпуска", o["fact"])

    def test_multiple_candidates_are_left_for_manual_selection(self):
        """Два варианта перечисляются, ни один из них автоматически не выбирается."""
        alternative = dict(self.asset, name="linux-amd64-sbom.cdx.json")
        self.set_assets(self.asset, alternative)
        b = self.run_collect()
        self.download.assert_not_called()
        self.assertNotIn("sbom", b.sources)
        self.assertNotIn("osv-batch-1", b.sources)
        result = obs(assess(b), "composition")["values"]["sbom_search"]
        self.assertEqual(result["state"], "ambiguous")
        self.assertEqual(
            set(result["files"]), {self.asset["name"], alternative["name"]}
        )

    def test_uploaded_file_takes_precedence(self):
        """Ручной выбор проходит по прежнему пути даже при нескольких файлах выпуска."""
        self.set_assets(self.asset, dict(self.asset, name="linux-sbom.cdx.json"))
        b = self.run_collect(sbom=self.raw)
        self.download.assert_not_called()
        self.assertNotIn("sbom-search", b.sources)
        self.assertEqual(b.bodies["sbom"], self.raw)
        self.assertEqual(obs(assess(b), "composition")["values"]["checked"], 7)

    def test_checksum_mismatch_or_wrong_format_cannot_trigger_osv(self):
        """Чужие байты и неподходящий формат не используются для запроса OSV."""
        wrong = dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []})
        scenarios = [
            (self.raw[:-1] + b" ", self.asset, "контрольная сумма"),
            (
                wrong,
                dict(self.asset, digest="sha256:" + digest(wrong), size=len(wrong)),
                "CycloneDX JSON 1.6",
            ),
        ]
        for raw, asset, reason in scenarios:
            with self.subTest(reason=reason):
                self.set_assets(asset)
                self.download.return_value = raw
                b = self.run_collect()
                self.assertNotIn("sbom", b.sources)
                self.assertNotIn("osv-batch-1", b.sources)
                self.assertIn(reason, obs(assess(b), "composition")["fact"])

    def test_assets_without_digest_or_from_another_tag_are_not_downloaded(self):
        """Нельзя принять файл без контрольной суммы или со ссылкой на другой выпуск."""
        for asset in (
            dict(self.asset, digest=None),
            dict(
                self.asset,
                browser_download_url=self.asset["browser_download_url"].replace(
                    "/v1.2.1/", "/v1.2.0/"
                ),
            ),
        ):
            with self.subTest(asset=asset["browser_download_url"]):
                self.set_assets(asset)
                b = self.run_collect()
                self.assertEqual(b.value("sbom-search")["state"], "rejected")
                self.assertNotIn("sbom", b.sources)
        self.download.assert_not_called()

    def test_download_interruption_preserves_other_findings(self):
        """Сбой скачивания оставляет причину в отчёте и сохраняет историю."""
        self.download.side_effect = URLError("unavailable")
        r = assess(self.run_collect())
        self.assertEqual(
            obs(r, "composition")["values"]["sbom_search"]["state"], "unavailable"
        )
        self.assertEqual(obs(r, "history")["values"]["count"], 9)

    def test_commit_input_does_not_infer_a_release(self):
        """При вводе полного SHA программа не переносит состав другого объекта."""
        b = self.run_collect(ref=self.saved.settings["sha"], anchor="now")
        self.download.assert_not_called()
        self.assertNotIn("release", b.sources)
        self.assertNotIn("sbom-search", b.sources)

    def test_redirect_is_limited_to_github_release_storage(self):
        """Загрузка принимает перенаправление к хранилищу файлов GitHub."""
        handler = ReleaseAssetRedirect()
        req = Request(self.asset["browser_download_url"])
        allowed = handler.redirect_request(
            req,
            None,
            302,
            "",
            {},
            "https://release-assets.githubusercontent.com/download",
        )
        self.assertIsNotNone(allowed)
        self.assertIsNone(
            handler.redirect_request(
                req, None, 302, "", {}, "https://example.org/download"
            )
        )
