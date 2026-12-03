"""HTML and JSON both describe the same stored report."""

from html import escape

from .evidence import dump, url_ok


def json_report(r):
    return dump(r)


def h(v):
    return escape(str(v), quote=True)


def link(addr):
    return (
        f'<a href="{h(addr)}" rel="noreferrer">{h(addr)}</a>'
        if url_ok(addr)
        else h(addr)
    )


def html_report(r):
    s = r["settings"]

    def anchors(items, prefix):
        return ", ".join(f'<a href="#{prefix}{h(k)}">{h(k)}</a>' for k in items)

    def value_block(v):
        return (
            "<details><summary>Подробности</summary><pre>"
            + h(dump(v).decode())
            + "</pre></details>"
            if v
            else ""
        )

    actions = "".join(
        f"<article><h3>{h(a['rule'])}</h3><p><b>Действие:</b> {h(a['next'])}</p><p>{h(a['fact'])}</p><p>Объект: {h(a['object'])}. Основания: {anchors(a['observations'], 'o-')}.</p></article>"
        for a in r["actions"]
    )
    obs = "".join(
        f'<tr id="o-{h(o["id"])}"><th>{h(o["title"])}</th><td>{h(o["state"])}</td><td>{h(o["object"])}</td><td>{h(o["fact"])}{value_block(o["values"])}</td><td>{anchors(o["sources"], "s-")}</td></tr>'
        for o in r["observations"]
    )
    sources = "".join(
        f'<tr id="s-{h(k)}"><th>{h(k)}</th><td>{link(v["url"])}</td><td>{h(v["seen"])}</td><td>{h(v["status"])} {h(v["error"])}</td><td>{h(v["sha256"])}</td></tr>'
        for k, v in r["sources"].items()
    )
    raw = (
        json_report(r)
        .decode()
        .replace("&", r"\u0026")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
    )
    css = "body{font:16px/1.55 system-ui,sans-serif;max-width:1080px;margin:40px auto;padding:0 20px;color:#182d30}h1{font-size:30px}h2{margin-top:2rem}a{color:#165d5b}table{width:100%;border-collapse:collapse}td,th{text-align:left;vertical-align:top;padding:.45rem;border:1px solid #ccd6d5;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere}article{border-left:3px solid #aac9c3;padding-left:1rem}p{overflow-wrap:anywhere}@media print{body{margin:0;font-size:10pt}thead{display:table-header-group}}"
    return (
        '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Отчёт — '
        + h(s["repo"])
        + "</title><style>"
        + css
        + "</style><main><h1>"
        + h(s["repo"])
        + " · "
        + h(s["ref"])
        + "</h1><p>Коммит: "
        + h(s["sha"])
        + "<br>Период (UTC): "
        + h(s["start"])
        + " — "
        + h(s["end"])
        + "<br>Сбор: "
        + h(s["captured"])
        + " · Версия правил: "
        + h(r["rules"])
        + "</p><h2>"
        + h(r["verdict"])
        + "</h2>"
        + actions
        + "<h2>Наблюдения</h2><table><thead><tr><th>Показатель</th><th>Состояние</th><th>Объект</th><th>Факт</th><th>Источники</th></tr></thead><tbody>"
        + obs
        + "</tbody></table><h2>Источники</h2><table><thead><tr><th>Запись</th><th>Адрес</th><th>Получено (UTC)</th><th>Статус</th><th>SHA-256</th></tr></thead><tbody>"
        + sources
        + "</tbody></table><h2>Параметры</h2>"
        + value_block(s)
        + '</main><script type="application/json" id="report-data">'
        + raw
        + "</script></html>"
    ).encode()
