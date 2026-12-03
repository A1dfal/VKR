"""Network-free acceptance and boundary checks, using archive cases and explicit controlled variations."""

import json
import unittest
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory

from process_review.analyze import CHECK, GOOD, LOST, NA, OK, PART, STOP, assess
from process_review.collect import OSV, add_osv, collect
from process_review.evidence import CHECKS, Bundle, component_query, dump, inventory
from process_review.export import html_report, json_report
from process_review.storage import Store

EX = Path(__file__).resolve().parents[1] / "examples"


def case(name="open-sec-ops"):
    return Bundle.load(EX / name)


def setsrc(b, k, value, *, group=None, url=None, status=200, **extra):
    old = b.sources.pop(k, {})
    b.bodies.pop(k, None)
    b.add(
        k,
        url or old.get("url", "https://example.org/evidence"),
        dump(value),
        group=group or old.get("group", "test"),
        status=status,
        error="" if status == 200 else f"HTTP {status}",
        extra=extra,
    )


def clean():
    b = case()
    s = b.settings
    setsrc(
        b,
        "scorecard",
        dict(
            date=s["end"][:10],
            repo=dict(name="github.com/" + s["repo"], commit=s["sha"]),
            checks=[
                dict(name=n, score=10, reason="Контрольное условие: проверка пройдена.")
                for n in CHECKS
            ],
        ),
    )
    return b


def obs(r, key):
    return next(o for o in r["observations"] if o["id"] == key)


def put_record(b, vid, aliases=(), withdrawn=False):
    data = {
        "id": vid,
        "aliases": list(aliases),
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "boto3"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "3.0.0"}],
                    }
                ],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "other"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "999.0.0"}]}],
            },
        ],
    }
    if withdrawn:
        data["withdrawn"] = "2020-01-01T00:00:00Z"
    k = "osv-record-" + vid.lower()
    setsrc(b, k, data, url=OSV + "vulns/" + vid)


def change_batch(b, first):
    k = "osv-batch-1"
    q = b.sources[k]["query"]
    res = b.value(k)
    res["results"][0] = first
    setsrc(b, k, res, query=q)


def notice(b, **fields):
    s = b.settings
    return (
        dict(
            type="malicious",
            repo=s["repo"],
            object=s.get("tag"),
            sha=s["sha"],
            direct=True,
            tool="Контрольный пример",
            description="Условное сообщение о выбранном выпуске",
            url="https://example.org/control",
            date="2026-10-28",
        )
        | fields
    )


class Acceptance(unittest.TestCase):
    def test_case_appendix_a(self):
        """Ручной эталон приложения А: значения, источник решения и граница 9/10."""
        r = assess(case())
        h = obs(r, "history")["values"]
        c = obs(r, "composition")["values"]
        self.assertEqual(
            (
                h["count"],
                h["users"],
                h["bots"],
                h["unlinked"],
                h["lead"],
                h["humans"],
                h["age_seconds"],
            ),
            (9, 1, 0, 0, 9, 9, 11),
        )
        self.assertEqual(
            (c["components"], c["checked"], c["active"], c["matched"]), (7, 7, 0, True)
        )
        self.assertEqual(
            (r["verdict"], [a["rule"] for a in r["actions"]]),
            (CHECK, ["Недоступны процессные проверки"]),
        )
        self.assertEqual(r["sources"]["scorecard"]["status"], 404)

    def test_case_cli(self):
        """Две страницы истории; три полученные оценки принадлежат другому SHA."""
        r = assess(case("github-cli"))
        h = obs(r, "history")["values"]
        self.assertEqual(
            (
                h["count"],
                h["users"],
                h["humans"],
                h["bots"],
                h["unlinked"],
                h["lead"],
                h["pages"],
            ),
            (123, 4, 106, 17, 0, 47, 2),
        )
        self.assertEqual(
            [obs(r, "score-" + n)["values"]["score"] for n in CHECKS], [10, 8, 10]
        )
        self.assertFalse(obs(r, "scorecard-scope")["values"]["exact"])
        self.assertEqual(
            {a["rule"] for a in r["actions"]},
            {"Отчёт относится к другому состоянию", "Не установлен состав компонентов"},
        )

    def test_moving_branch(self):
        """После смещения условной ветви старый запуск сохраняет исходный SHA, история запрашивается по SHA."""
        src = case()
        A = src.settings["sha"]
        B = "f" * 40
        pos = [A]
        urls = []

        def reader(b, k, u, g, query=None):
            urls.append((k, u))
            v = src.value(k)
            if k == "target":
                v = {"sha": pos[0]}
            if k == "release":
                v = None
            if k.startswith("history-") or k == "before":
                v = []
            setsrc(
                b,
                k,
                v,
                url=u,
                group=g,
                status=404 if v is None else 200,
                next_page=False,
            )
            return b.value(k)

        with TemporaryDirectory() as tmp:
            d = Store(tmp)
            a = d.save(collect(src.settings["repo"], "main", reader=reader))
            pos[0] = B
            z = d.save(collect(src.settings["repo"], "main", reader=reader))
            self.assertEqual(
                (d.report(a)["settings"]["sha"], d.report(z)["settings"]["sha"]), (A, B)
            )
            self.assertTrue(
                all(
                    "sha=" + v in u
                    for v, u in zip(
                        (A, B), [u for k, u in urls if k == "history-1"], strict=True
                    )
                )
            )

    def test_one_vulnerability_changes_verdict(self):
        """Меняется только содержание ответа OSV: появился действующий идентификатор одной версии."""
        b = clean()
        before = assess(b)
        self.assertEqual(before["verdict"], GOOD)
        put_record(b, "TEST-1")
        change_batch(b, {"vulns": [{"id": "TEST-1"}]})
        r = assess(b)
        self.assertEqual(r["verdict"], CHECK)
        a = r["actions"][0]
        self.assertEqual(a["rule"], "Действующая запись OSV")
        self.assertIn("boto3@1.42.94", a["object"])
        self.assertIn("3.0.0", a["next"])
        self.assertNotIn("999", a["next"])

    def test_traceability(self):
        """Каждое действие приводит к факту и исходному файлу; ссылки разрешаются."""
        for b in (case(), case("github-cli"), clean()):
            r = assess(b)
            for a in r["actions"]:
                self.assertTrue(
                    all(
                        a[x]
                        for x in (
                            "rule",
                            "fact",
                            "object",
                            "next",
                            "observations",
                            "sources",
                        )
                    )
                )
                self.assertEqual(
                    set(a["sources"]),
                    {k for oid in a["observations"] for k in obs(r, oid)["sources"]},
                )
                self.assertTrue(all(k in b.bodies for k in a["sources"]))

    def test_partial_history(self):
        """При ошибке второй страницы результаты первой остаются частичными."""
        b = case("github-cli")
        setsrc(b, "history-2", None, status=503)
        r = assess(b)
        x = obs(r, "history")
        self.assertEqual((x["values"]["count"], x["state"]), (100, PART))
        self.assertIn("503", x["fact"])
        self.assertIn("Неполная история", [a["rule"] for a in r["actions"]])

    def test_exports_and_replay(self):
        """Просмотр, видимое содержание HTML, структурированный экспорт и повторный расчёт согласованы."""

        class Reader(HTMLParser):
            def __init__(self):
                super().__init__()
                self.in_data = False
                self.data = ""
                self.visible = []

            def handle_starttag(self, tag, attrs):
                if tag == "script" and dict(attrs).get("id") == "report-data":
                    self.in_data = True

            def handle_endtag(self, tag):
                if tag == "script":
                    self.in_data = False

            def handle_data(self, v):
                if self.in_data:
                    self.data += v
                else:
                    self.visible.append(v)

        with TemporaryDirectory() as tmp:
            db = Store(tmp)
            rid = db.save(case())
            r = db.report(rid)
            replay = db.replay(rid)
            html = Reader()
            html.feed(html_report(r).decode())
            self.assertEqual(json.loads(html.data), json.loads(json_report(r)))
            self.assertEqual(r, db.report(replay))
            vis = " ".join(html.visible)
            for term in (
                r["verdict"],
                *[o["fact"] for o in r["observations"]],
                *[a["next"] for a in r["actions"]],
            ):
                self.assertIn(term, vis)
            self.assertNotEqual(rid, replay)

    def test_attestation_priority_and_scope(self):
        """Только точное прямо указанное сообщение о выпуске даёт верхний приоритет."""
        b = clean()
        setsrc(b, "manual", [notice(b)])
        self.assertEqual(assess(b)["verdict"], STOP)
        for z in (
            dict(object="v0.0.1"),
            dict(direct=False),
            dict(sha="f" * 40),
            dict(repo="example/other"),
        ):
            setsrc(b, "manual", [notice(b, **z)])
            self.assertEqual(assess(b)["verdict"], CHECK)

    def test_deduplication_authors_zero_denominator(self):
        """Дубликат SHA не увеличивает счётчик. При нуле коммитов User доля не задаётся."""
        b = clean()
        rows = b.value("history-1")[:2]
        rows[0]["author"] = None
        rows[1]["author"] = {"type": "Bot", "id": 3}
        setsrc(b, "history-1", [*rows, rows[0]], next_page=False)
        h = obs(assess(b), "history")["values"]
        self.assertEqual(
            (h["count"], h["humans"], h["bots"], h["unlinked"], h["share"]),
            (2, 0, 1, 1, None),
        )

    def test_empty_period_preceding_commit(self):
        """Давность при пустом периоде получается из предшествующего коммита."""
        b = clean()
        v = b.value("history-1")[0]
        v["commit"]["committer"]["date"] = "2026-04-30T15:50:18Z"
        setsrc(b, "history-1", [], next_page=False)
        setsrc(b, "before", [v])
        r = assess(b)
        self.assertEqual(obs(r, "history")["values"]["age_seconds"], 181 * 86400)
        self.assertIn("Пауза в изменениях", [a["rule"] for a in r["actions"]])
        self.assertEqual(r["verdict"], GOOD)

    def test_concentration_threshold(self):
        """При пороге 9 вместо 10 меняется только пояснение о сопровождении."""
        b = case()
        old = assess(b)
        b.settings["minimum"] = 9
        new = assess(b)
        self.assertEqual(new["verdict"], old["verdict"])
        self.assertIn("Концентрация вклада", [a["rule"] for a in new["actions"]])

    def test_alias_withdrawal_pagination(self):
        """Две записи с общим псевдонимом составляют одну находку; переключение withdrawn не теряется."""
        b = clean()
        put_record(b, "TEST-A", ["TEST-B"], True)
        put_record(b, "TEST-B", withdrawn=True)
        change_batch(
            b,
            {"vulns": [{"id": "TEST-A"}, {"id": "TEST-B"}], "next_page_token": "page2"},
        )
        q = b.sources["osv-batch-1"]["query"]["queries"][0]
        self.assertEqual(obs(assess(b), "composition")["state"], PART)
        setsrc(b, "osv-page-1-1", {"vulns": []}, query={**q, "page_token": "page2"})
        r = assess(b)
        c = obs(r, "composition")
        self.assertEqual(
            (c["state"], c["values"]["withdrawn"], c["values"]["active"], r["verdict"]),
            (OK, 1, 0, GOOD),
        )
        put_record(b, "TEST-B")
        self.assertEqual(obs(assess(b), "composition")["values"]["active"], 1)

    def test_component_identity_and_inventory(self):
        """Ошибочная версия, диапазон и неизвестная ссылка не становятся точным запросом OSV."""
        b = case()
        doc = b.value("sbom")
        c = doc["components"][0].copy()
        for v in ("", ">=1.0", "1.*", "1.0"):
            self.assertIsNone(component_query(c | {"version": v}))
        doc["dependencies"] = [{"ref": "not-found", "dependsOn": []}]
        self.assertRaises(ValueError, inventory, doc)
        setsrc(b, "sbom", b.value("sbom") | {"serialNumber": "changed-by-control"})
        self.assertFalse(obs(assess(b), "composition")["values"]["matched"])

    def test_not_applicable_with_proof(self):
        """Неприменимость требует документированного основания для выбранного объекта."""
        b = case("github-cli")
        s = b.settings
        setsrc(
            b,
            "no-deps",
            dict(
                reason="Контрольное условие: проект использует только стандартную библиотеку.",
                sha=s["sha"],
                repo=s["repo"],
            ),
            url="https://example.org/control",
        )
        self.assertEqual(obs(assess(b), "composition")["state"], NA)
        setsrc(b, "no-deps", dict(reason="", sha=s["sha"], repo=s["repo"]))
        self.assertEqual(obs(assess(b), "composition")["state"], LOST)

    def test_refinement_and_integrity(self):
        """Уточнение образует новый запуск; подмена сохранённого файла блокирует перерасчёт."""
        with TemporaryDirectory() as tmp:
            db = Store(tmp)
            b = case()
            rid = db.save(b)
            new = db.revise(
                rid, "Проверяющий", "Контрольное дополнение", manual=notice(b)
            )
            self.assertNotEqual(rid, new)
            self.assertEqual(
                (db.report(rid)["verdict"], db.report(new)["verdict"]), (CHECK, STOP)
            )
            (db.blobs / rid / "history-1.json").write_bytes(b"[]")
            with self.assertRaisesRegex(ValueError, "контрольная сумма"):
                db.replay(rid)

    def test_scorecard_date_and_exact_score(self):
        """Тот же SHA после даты среза не заменяет измерение за период; оценка 8 действует только в области проверки."""
        b = clean()
        card = b.value("scorecard")
        card["checks"][1]["score"] = 8
        setsrc(b, "scorecard", card)
        self.assertIn(
            "Проверка практики выявила ограничение",
            [a["rule"] for a in assess(b)["actions"]],
        )
        card["date"] = "2026-11-30"
        setsrc(b, "scorecard", card)
        r = assess(b)
        self.assertNotIn(
            "Проверка практики выявила ограничение", [a["rule"] for a in r["actions"]]
        )
        self.assertFalse(obs(r, "scorecard-scope")["values"]["exact"])

    def test_osv_adapter_paginates(self):
        """Адаптер запрашивает продолжение по токену и получает полную запись по идентификатору."""
        b = Bundle({})
        hits = []

        def reader(b, k, url, group, query=None):
            hits.append((k, url))
            v = (
                {"results": [{"vulns": [{"id": "TEST-1"}], "next_page_token": "next"}]}
                if url.endswith("querybatch")
                else {"vulns": []}
                if url.endswith("/query")
                else {"id": "TEST-1"}
            )
            setsrc(b, k, v, url=url, group=group, query=query)
            return v

        add_osv(
            b,
            [{"name": "six", "version": "1.17.0", "purl": "pkg:pypi/six@1.17.0"}],
            reader,
        )
        self.assertEqual(
            [x[0] for x in hits], ["osv-batch-1", "osv-page-1-1", "osv-record-1"]
        )
        self.assertEqual(b.sources["osv-page-1-1"]["query"]["page_token"], "next")


if __name__ == "__main__":
    unittest.main()
