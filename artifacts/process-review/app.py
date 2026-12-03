import os
from pathlib import Path

import streamlit as st

from process_review.analyze import GOOD, STOP
from process_review.collect import collect
from process_review.evidence import Bundle, url_ok
from process_review.export import html_report, json_report
from process_review.storage import Store

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="Анализ открытого проекта", page_icon="◫", layout="wide")
db = Store(os.environ.get("VKR_DATA_DIR", str(ROOT / "local_data")))
st.sidebar.title("Анализ открытого проекта")
st.sidebar.caption("Репозиторий · выпуск · основания")
page = st.sidebar.radio("Раздел", ["Новый анализ", "Примеры", "История"], key="nav")


def select(run):
    st.session_state.active = run


def error(e):
    st.error(str(e))


EXAMPLES = {
    "OpenSecOps · v1.2.1": "open-sec-ops",
    "GitHub CLI · v2.106.0": "github-cli",
}
if page == "Примеры":
    st.title("Проверенные примеры")
    st.write(
        "Выберите сохранённый срез. Расчёт выполняется по исходным ответам и не требует сети."
    )
    name = st.selectbox("Выпуск", list(EXAMPLES))
    if st.button("Рассчитать пример", type="primary"):
        try:
            select(db.save(Bundle.load(ROOT / "examples" / EXAMPLES[name])))
        except (ValueError, OSError) as e:
            error(e)
elif page == "Новый анализ":
    st.title("Новый анализ")
    st.write(
        "Укажите состояние публичного проекта, которое вы собираетесь использовать."
    )
    with st.form("collect"):
        l, r = st.columns([3, 2])
        repo = l.text_input("Репозиторий GitHub", placeholder="владелец/проект")
        ref = r.text_input("Метка, ветвь или полный SHA", placeholder="v1.2.1")
        l, r = st.columns(2)
        anchor = l.selectbox("Конец периода", ["Момент сбора", "Публикация выпуска"])
        days = r.number_input("Длительность периода, дней", 1, 730, 180)
        sbom = st.file_uploader(
            "Состав компонентов — CycloneDX JSON 1.6", type=["json"]
        )
        with st.expander("Проверить отдельно известный пакет"):
            left, mid, right = st.columns(3)
            eco = left.selectbox(
                "Экосистема",
                [
                    "PyPI",
                    "npm",
                    "Go",
                    "crates.io",
                    "Maven",
                    "NuGet",
                    "RubyGems",
                    "Packagist",
                ],
            )
            pkgname = mid.text_input("Название пакета")
            pkgver = right.text_input("Точная версия пакета")
            pkgurl = st.text_input("Ссылка, связывающая пакет с объектом")
        with st.expander("Сведения о составе и параметры сопровождения"):
            st.caption(
                "Для файла издателя проверяется контрольная сумма из выпуска GitHub. Для другого файла можно указать источник, подтверждающий связь с выбранным коммитом."
            )
            proof = st.text_input(
                "Ссылка, подтверждающая связь переданного SBOM и объекта"
            )
            none_reason = st.text_input("Если внешних компонентов нет: основание")
            none_url = st.text_input(
                "Ссылка на подтверждение отсутствия внешних компонентов"
            )
            a, c, k = st.columns(3)
            percent = a.number_input("Доля ведущего автора, %", 1, 100, 80)
            minimum = c.number_input("Минимум коммитов User", 1, 10000, 10)
            pause = k.number_input("Пауза, дней", 1, 1000, 180)
            maintenance = st.checkbox(
                "Дальнейшее сопровождение существенно", value=True
            )
        go = st.form_submit_button("Собрать и рассчитать", type="primary")
    if go:
        try:
            if (
                (proof and not url_ok(proof))
                or (none_url and not url_ok(none_url))
                or (pkgurl and not url_ok(pkgurl))
            ):
                raise ValueError("Нужна ссылка HTTP(S) на исходный документ.")
            with st.spinner("Читаю источники и рассчитываю показатели…"):
                b = collect(
                    repo,
                    ref,
                    days=days,
                    anchor="release" if anchor == "Публикация выпуска" else "now",
                    sbom=sbom.getvalue() if sbom else None,
                    proof=proof.strip(),
                    none_reason=none_reason.strip(),
                    none_url=none_url.strip(),
                    focus_package={
                        "ecosystem": eco,
                        "name": pkgname,
                        "version": pkgver,
                        "url": pkgurl,
                    }
                    if pkgname or pkgver
                    else None,
                    settings=dict(
                        pause_days=pause,
                        minimum=minimum,
                        concentration=percent,
                        maintenance=maintenance,
                    ),
                )
                select(db.save(b))
        except (ValueError, OSError) as e:
            error(e)
else:
    st.title("Сохранённые анализы")
    runs = db.list()
    if not runs:
        st.info("Здесь появятся запуски нового анализа или сохранённых примеров.")
    else:
        labels = {x[0]: f"{x[1]} · {x[2]} · {x[3]} · {x[0][:6]}" for x in runs}
        sel = st.selectbox("Запуск", list(labels), format_func=labels.get)
        if st.button("Открыть результат"):
            select(sel)
rid = st.session_state.get("active")
if rid:
    r = db.report(rid)
    s = r["settings"]
    oset = {o["id"]: o for o in r["observations"]}
    h = oset["history"]["values"]
    st.divider()
    st.header(s["repo"] + " · " + s["ref"])
    st.caption(
        f"Коммит: {s['sha']}  |  Период (UTC): {s['start']} — {s['end']}  |  Правила: {r['rules']}"
    )
    (
        st.success
        if r["verdict"] == GOOD
        else st.error
        if r["verdict"] == STOP
        else st.warning
    )(r["verdict"])
    tabs = st.tabs(["Обзор", "Наблюдения", "Источники", "Экспорт и повторный расчёт"])
    with tabs[0]:
        a, c, k = st.columns(3)
        a.metric("Коммиты в периоде", h["count"])
        c.metric("Авторы User", h["users"])
        k.metric(
            "Доля ведущего автора",
            f"{h['share']:.1f} %" if h["share"] is not None else "—",
        )
        st.subheader("Что проверить")
        for act in r["actions"]:
            st.markdown("**" + act["rule"] + "**")
            st.write(act["next"])
            with st.expander("Основание · " + act["rule"]):
                st.text(act["object"])
                st.write(act["fact"])
                for key in act["sources"]:
                    addr = r["sources"][key]["url"]
                    if url_ok(addr):
                        st.link_button(key, addr)
                    else:
                        st.caption(key + " · " + addr)
    with tabs[1]:
        for o in r["observations"]:
            with st.expander(o["title"] + " · " + o["state"]):
                st.text(o["object"])
                st.write(o["fact"])
                if o["values"]:
                    st.json(o["values"], expanded=False)
    with tabs[2]:
        st.caption(
            "Время приведено в UTC. Для архивных ответов с известным только днём показана дата."
        )
        for key, v in r["sources"].items():
            with st.expander(key + " · " + str(v["status"]) + " " + v["error"]):
                st.text(v["url"])
                st.caption(str(v["seen"]) + " · SHA-256")
                st.code(v["sha256"])
                if url_ok(v["url"]):
                    st.link_button("Открыть источник", v["url"], key="src-" + key)
    with tabs[3]:
        st.caption(
            "Оба файла формируются из открытого результата. Повторный расчёт использует сохранённые источники."
        )
        st.download_button("Скачать HTML", html_report(r), "report.html", "text/html")
        st.download_button(
            "Скачать JSON", json_report(r), "report.json", "application/json"
        )
        if st.button("Пересчитать по сохранённым ответам"):
            try:
                select(db.replay(rid))
                st.rerun()
            except (ValueError, OSError) as e:
                error(e)
        with st.expander("Добавить уточнение к анализу"):
            st.caption(
                "Будет сохранён отдельный запуск с указанием автора и причины уточнения."
            )
            with st.form("revise-" + rid):
                author = st.text_input("Кто проверил")
                reason = st.text_input("Основание уточнения")
                card = st.file_uploader("Отчёт Scorecard JSON", type="json")
                kind = st.selectbox(
                    "Дополнительное сообщение",
                    [
                        "Не добавлять",
                        "Сообщение источника о вредоносном выпуске",
                        "Предупреждение анализатора",
                    ],
                )
                origin = st.text_input("Ссылка на сообщение")
                tool = st.text_input("Источник или анализатор")
                remote = st.text_input("Репозиторий из сообщения")
                tag = st.text_input("Метка выпуска из сообщения")
                sha = st.text_input("Полный SHA из сообщения")
                day = st.date_input("Дата сообщения")
                detail = st.text_area("Что сообщает источник")
                direct = st.checkbox(
                    "Источник прямо относит указанную версию к вредоносным"
                )
                loc = st.text_input("Место предупреждения (файл и строка)")
                check = st.text_input("Название проверки анализатора")
                send = st.form_submit_button("Сохранить уточнённый результат")
            if send:
                try:
                    manual = None
                    if kind != "Не добавлять":
                        mal = kind.startswith("Сообщение")
                        manual = dict(
                            type="malicious" if mal else "warning",
                            repo=remote.strip(),
                            object=(tag if mal else sha).strip(),
                            sha=sha.strip(),
                            direct=direct,
                            date=day.isoformat(),
                            url=origin.strip(),
                            tool=tool.strip(),
                            description=detail.strip(),
                            location=loc.strip(),
                            check=check.strip(),
                        )
                    select(
                        db.revise(
                            rid,
                            author,
                            reason,
                            card=card.getvalue() if card else None,
                            manual=manual,
                        )
                    )
                    st.rerun()
                except (ValueError, OSError) as e:
                    error(e)
