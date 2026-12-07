"""Turn a closed set of evidence into observations, then apply explicit decision rules."""

import re
from collections import Counter
from datetime import date
from urllib.parse import unquote

from .evidence import (
    CHECKS,
    KNOWN_ECOS,
    component_query,
    digest,
    inventory,
    query_key,
    url_ok,
    when,
)

OK = "Получено полностью"
PART = "Получено частично"
LOST = "Недоступно"
NA = "Неприменимо"
GOOD = "Проект можно рассматривать к использованию по выполненным проверкам"
CHECK = "Перед использованием требуется дополнительная проверка"
STOP = "Выбранную версию использовать не рекомендуется"
VERSION = "1.0"


def assess(b):
    s = b.settings
    repo = s["repo"]
    sha = s["sha"]
    obj = repo + " @ " + sha
    obs = []
    actions = []

    def ob(key, title, state, subject, fact, src, values=None):
        entry = dict(
            id=key,
            title=title,
            state=state,
            object=subject,
            fact=fact,
            sources=list(src),
            values=values or {},
        )
        obs.append(entry)
        return entry

    def action(level, rule, nxt, *entries):
        actions.append(
            dict(
                level=level,
                rule=rule,
                object=entries[0]["object"],
                fact=" ".join(e["fact"] for e in entries),
                next=nxt,
                observations=[e["id"] for e in entries],
                sources=list(dict.fromkeys(k for e in entries for k in e["sources"])),
            )
        )

    target = b.value("target") or {}
    project = b.value("project") or {}
    if (
        target.get("sha") != sha
        or str(project.get("full_name", "")).lower() != repo.lower()
        or project.get("id") != s.get("project_id")
        or not re.fullmatch("[a-f0-9]{40}", sha)
    ):
        raise ValueError("Идентификатор объекта не совпал с исходными ответами GitHub.")
    identity = ob(
        "object",
        "Выбранный объект",
        OK,
        obj,
        "GitHub разрешил «" + s["ref"] + "» в " + sha + ".",
        ["project", "target"],
    )
    hist = history(b, ob)
    if hist["state"] != OK:
        action(
            1,
            "Неполная история",
            "Повторить загрузку недостающих страниц истории.",
            hist,
        )
    h = hist["values"]
    if (
        h["humans"] >= s["minimum"]
        and h["share"] is not None
        and h["share"] >= s["concentration"]
    ):
        action(
            0,
            "Концентрация вклада",
            "Уточнить, кто ещё может сопровождать проект, если доступность сопровождения существенна.",
            hist,
        )
    if (
        s["maintenance"]
        and h["age_seconds"] is not None
        and h["age_seconds"] >= 86400 * s["pause_days"]
    ):
        action(
            0,
            "Пауза в изменениях",
            "Уточнить действующий канал получения исправлений.",
            hist,
        )
    card_obs = scorecard(b, ob, action)
    comp_obs = components(b, ob, action)
    if "package" in b.sources:
        components(b, ob, action, package_only=True)
    additional(b, ob, action)
    if not any(a["level"] >= 1 for a in actions):
        action(
            0,
            "Завершён обязательный набор",
            "Рассмотреть выбранную версию в указанных условиях.",
            identity,
            hist,
            *card_obs,
            *comp_obs,
        )
    top = max((a["level"] for a in actions), default=0)
    actions.sort(key=lambda x: -x["level"])
    return dict(
        schema=1,
        rules=VERSION,
        settings=s.copy(),
        verdict=(GOOD, CHECK, STOP)[top],
        observations=obs,
        actions=actions,
        sources={k: v.copy() for k, v in b.sources.items()},
    )


def history(b, ob):
    s = b.settings
    obj = s["repo"] + " @ " + s["sha"]
    keys = [k for k in b.sources if k.startswith("history-")]
    keys.sort(key=lambda k: int(k.split("-")[1]))
    commits = {}
    complete = bool(keys)
    got = False
    errors = []
    if not keys:
        errors.append("Нет источника истории.")
    for seq, k in enumerate(keys, 1):
        rows = b.value(k)
        if not isinstance(rows, list):
            complete = False
            errors.append(b.sources[k]["error"] or "Неверный формат страницы.")
            continue
        got = True
        if (
            k != f"history-{seq}"
            or seq < len(keys)
            and not b.sources[k].get("next_page")
        ):
            complete = False
            errors.append("Нарушен порядок страниц.")
        if seq == len(keys) and b.sources[k].get("next_page"):
            complete = False
            errors.append("Следующая страница не обработана.")
        for x in rows:
            try:
                ident = x["sha"]
                t = when(x["commit"]["committer"]["date"])
                a = x.get("author") or {}
                if not re.fullmatch("[0-9a-f]{40}", ident):
                    raise ValueError()
                if when(s["start"]) <= t <= when(s["end"]):
                    commits.setdefault(ident, (t, a))
            except (ValueError, TypeError, AttributeError, KeyError):
                complete = False
                errors.append("Запись без корректного SHA или даты.")
    users = Counter()
    bots = unlinked = 0
    for _, a in commits.values():
        if a.get("type") == "User" and a.get("id") is not None:
            users[a["id"]] += 1
        elif a.get("type") == "Bot":
            bots += 1
        else:
            unlinked += 1
    total = sum(users.values())
    lead = max(users.values(), default=0)
    share = 100 * lead / total if total else None
    last = max((v[0] for v in commits.values()), default=None)
    if not commits and complete and "before" in b.sources:
        keys.append("before")
        prev = b.value("before")
        if isinstance(prev, list) and prev:
            try:
                t = when(prev[0]["commit"]["committer"]["date"])
                if t < when(s["start"]):
                    last = t
            except (ValueError, TypeError, KeyError):
                pass
        elif prev is None:
            errors.append("Предшествующий коммит не получен; давность неизвестна.")
    age = int((when(s["end"]) - last).total_seconds()) if last else None
    label = OK if complete else PART if got else LOST
    detail = f"Коммитов: {len(commits)}; авторов User: {len(users)}; коммитов User: {total}, Bot: {bots}, без привязки: {unlinked}."
    if total:
        detail += f" Ведущий автор: {lead} из {total} ({share:.1f} %)."
    if age is not None:
        detail += f" От последнего изменения до конца периода: {age} с."
    if errors:
        detail += " " + " ".join(dict.fromkeys(errors))
    return ob(
        "history",
        "История изменений",
        label,
        obj,
        detail,
        keys,
        dict(
            count=len(commits),
            users=len(users),
            humans=total,
            bots=bots,
            unlinked=unlinked,
            lead=lead,
            share=share,
            age_seconds=age,
            pages=sum(
                k.startswith("history-") and isinstance(b.value(k), list) for k in keys
            ),
        ),
    )


def scorecard(b, ob, action):
    s = b.settings
    repo = s["repo"]
    obj = repo + " @ " + s["sha"]
    ks = [k for k in ("scorecard-upload", "scorecard") if k in b.sources]

    def meta(k):
        x = b.value(k)
        x = x if isinstance(x, dict) else {}
        r = x.get("repo") or {}
        name = str(r.get("name", "")).lower().removeprefix("github.com/")
        try:
            day = date.fromisoformat(str(x.get("date", ""))[:10])
        except ValueError:
            day = None
        exact = (
            name == repo.lower()
            and r.get("commit") == s["sha"]
            and day is not None
            and day <= when(s["end"]).date()
        )
        return x, r, day, exact

    key = next(
        (k for k in ks if meta(k)[3]),
        next((k for k in ks if meta(k)[0].get("checks")), ks[0] if ks else None),
    )
    if not key or not isinstance(meta(key)[0].get("checks"), list):
        why = b.sources[key].get("error") if key else "У источника нет ответа"
        entry = ob(
            "scorecard",
            "Практики разработки",
            LOST,
            obj,
            "Результаты Code-Review, Branch-Protection и Security-Policy не получены: "
            + (why or "некорректный формат")
            + ".",
            ks,
        )
        action(
            1,
            "Недоступны процессные проверки",
            "Уточнить порядок ревью, защиты ветвей и сообщения об уязвимостях для этого выпуска; приложить отчёт с его SHA.",
            entry,
        )
        return [entry]
    x, r, day, exact = meta(key)
    subj = str(r.get("name", "?")) + " @ " + str(r.get("commit", "?"))
    checks = {
        c["name"]: c
        for c in x["checks"]
        if isinstance(c, dict) and c.get("name") in CHECKS
    }
    scope = ob(
        "scorecard-scope",
        "Привязка Scorecard",
        OK if exact else PART,
        obj,
        (
            "Проверки относятся к выбранному коммиту. "
            if exact
            else "Проверки не подтверждают состояние выбранного выпуска. "
        )
        + f"Объект отчёта: {subj}; дата: {day or 'не указана'}.",
        [key],
        dict(exact=exact, commit=r.get("commit"), date=x.get("date")),
    )
    if not exact:
        action(
            1,
            "Отчёт относится к другому состоянию",
            "Получить результаты для выбранного коммита и периода; приведённые оценки читать как контекст.",
            scope,
        )
    out = [scope]
    steps = {
        "Code-Review": "Проверить порядок ревью изменений.",
        "Branch-Protection": "Уточнить требования к внесению изменений в защищённую ветвь.",
        "Security-Policy": "Уточнить канал сообщения об уязвимостях и получения исправлений.",
    }
    for name in CHECKS:
        c = checks.get(name, {})
        score = c.get("score")
        valid = type(score) is int and 0 <= score <= 10
        fact = (
            f"{name}: "
            + (f"{score}/10." if valid else "оценка не получена.")
            + " "
            + str(c.get("reason") or "")
        )
        if not exact:
            fact += " Оценка приведена для объекта отчёта Scorecard."
        entry = ob(
            "score-" + name,
            name,
            OK if valid else LOST,
            subj,
            fact.strip(),
            [key],
            dict(
                score=score,
                reason=c.get("reason"),
                exact=exact,
                details=c.get("details"),
            ),
        )
        out.append(entry)
        if exact and (not valid or score < 10):
            action(
                1,
                "Неполная процессная проверка"
                if not valid
                else "Проверка практики выявила ограничение",
                steps[name],
                entry,
            )
    return out


def record_groups(records):
    groups = []
    for r in records:
        names = {r["id"], *(r.get("aliases") or [])}
        hits = [g for g in groups if g[0] & names]
        rows = [r]
        for g in hits:
            names |= g[0]
            rows += g[1]
            groups.remove(g)
        groups.append((names, rows))
    return groups


def fixed_for(r, c):
    q = component_query(c) or {}
    p = q.get("package", {})
    pk = c.get("purl", "")
    pre = pk.split("#")[0].split("?")[0]
    loc = pre.split("/", 1)[1].rsplit("@", 1)[0] if "/" in pre else ""
    name = unquote(loc)
    typ = pre[4:].split("/")[0]
    eco = p.get("ecosystem") or KNOWN_ECOS.get(typ)
    if typ == "maven":
        name = name.replace("/", ":")
    name = p.get("name") or name

    def norm(n):
        return re.sub(r"[-_.]+", "-", n).lower() if eco == "PyPI" else n

    found = set()
    for a in r.get("affected") or []:
        ap = a.get("package", {})
        if ap.get("ecosystem") != eco or norm(str(ap.get("name", ""))) != norm(name):
            continue
        for rg in a.get("ranges") or []:
            for event in rg.get("events") or []:
                if event.get("fixed"):
                    found.add(str(event["fixed"]))
    return sorted(found)


def components(b, ob, action, package_only=False):
    s = b.settings
    obj = s["repo"] + " @ " + s["sha"]
    key = "package" if package_only else "sbom"
    search = {} if package_only else b.value("sbom-search") or {}
    no = b.value("no-deps") or {}
    if key not in b.sources:
        if (
            no.get("sha") == s["sha"]
            and no.get("repo", "").lower() == s["repo"].lower()
            and no.get("reason", "").strip()
            and url_ok(b.sources.get("no-deps", {}).get("url"))
        ):
            return [
                ob(
                    "composition",
                    "Состав и проверка версий",
                    NA,
                    obj,
                    "Пользователь указал основание отсутствия внешних компонентов: "
                    + no["reason"],
                    ["no-deps"],
                )
            ]
        fact = (
            search["fact"] + " Проверка полного состава по OSV не выполнялась."
            if search
            else "Состав компонентов этого выпуска не предоставлен. Проверка OSV не выполнялась."
        )
        entry = ob(
            "composition",
            "Состав и проверка версий",
            LOST,
            obj,
            fact,
            ["release" if "release" in b.sources else "target"]
            + (["sbom-search"] if search else []),
            {"sbom_search": search} if search else None,
        )
        action(
            1,
            "Не установлен состав компонентов",
            "Предоставить SBOM выпуска либо документированное основание отсутствия внешних компонентов.",
            entry,
        )
        return [entry]
    if package_only:
        row = b.value(key) or {}
        comps = [row]
        released = False
        manual = bool(
            url_ok(b.sources[key]["url"])
            and row.get("sha") == s["sha"]
            and row.get("repo") == s["repo"]
        )
        matched = manual
        basekeys = [key]
    else:
        doc = b.value(key)
        try:
            comps = inventory(doc)
        except (ValueError, TypeError, KeyError, AttributeError) as ex:
            entry = ob(
                "composition",
                "Состав компонентов",
                PART,
                obj,
                "Файл состава не обработан: " + str(ex),
                [key],
            )
            action(
                1,
                "Неполный состав",
                "Уточнить файл состава и повторить проверку.",
                entry,
            )
            return [entry]
        rel = b.value("release") or {}
        proof = b.value("sbom-proof") or {}
        released = (
            s.get("tag")
            and rel.get("tag_name") == s["tag"]
            and any(
                a.get("digest") == "sha256:" + digest(b.bodies[key])
                for a in rel.get("assets", [])
            )
        )
        manual = (
            proof.get("sha") == s["sha"]
            and proof.get("repo", "").lower() == s["repo"].lower()
            and url_ok(b.sources.get("sbom-proof", {}).get("url"))
        )
        matched = bool(released or manual)
        basekeys = [key] + (
            ["release"] if released else ["sbom-proof"] if manual else []
        )
        if search:
            basekeys.append("sbom-search")
    queries = {}
    missing = 0
    for c in comps:
        q = component_query(c)
        if q:
            queries.setdefault(query_key(q), (q, c))
        else:
            missing += 1
    obtained = {}
    batch_srcs = {}
    details = {}
    pages = {}
    for k, src in b.sources.items():
        if k.startswith("osv-batch-"):
            qs = src.get("query", {}).get("queries", [])
            v = b.value(k) or {}
            vals = v.get("results") if isinstance(v, dict) else None
            for i, q in enumerate(qs):
                qk = query_key(q)
                batch_srcs[qk] = [k]
                if (
                    isinstance(vals, list)
                    and len(vals) == len(qs)
                    and isinstance(vals[i], dict)
                ):
                    obtained[qk] = vals[i]
        elif k.startswith("osv-record-"):
            v = b.value(k) or {}
            if (
                isinstance(v, dict)
                and isinstance(v.get("id"), str)
                and src["url"].endswith("/" + v["id"])
            ):
                details[v["id"]] = (k, v)
        elif k.startswith("osv-page-"):
            req = src.get("query", {}).copy()
            token = req.pop("page_token", None)
            pages[query_key(req), token] = (k, b.value(k))
    finished = 0
    active = 0
    withdrawn = 0
    versions = []
    findings = []
    srcs = basekeys[:]
    for qk, (query, c) in queries.items():
        sources = batch_srcs.get(qk, [])[:]
        value = obtained.get(qk)
        complete = value is not None
        rows = []

        def accept(page, batch):
            nonlocal complete
            vals = page.get("vulns", [])
            if not isinstance(vals, list):
                complete = False
                return
            for r in vals:
                if not isinstance(r, dict) or not isinstance(r.get("id"), str):
                    complete = False
                    continue
                if batch:
                    if r["id"] not in details:
                        complete = False
                        continue
                    k, full = details[r["id"]]
                    sources.append(k)
                    rows.append(full)
                else:
                    rows.append(r)

        if value is not None:
            accept(value, True)
            token = value.get("next_page_token") or value.get("nextPageToken")
            seen = set()
            while token:
                if token in seen or (qk, token) not in pages:
                    complete = False
                    break
                seen.add(token)
                k, p = pages[qk, token]
                sources.append(k)
                if not isinstance(p, dict):
                    complete = False
                    break
                accept(p, False)
                token = p.get("next_page_token") or p.get("nextPageToken")
        srcs += sources
        finished += int(complete)
        label = c.get("purl") or f"{c['name']} {c['version']}"
        versions.append(
            dict(
                component=label, complete=complete, sources=list(dict.fromkeys(sources))
            )
        )
        for names, rs in record_groups(rows):
            living = [r for r in rs if not r.get("withdrawn")]
            ids = sorted(names)
            fix = sorted({v for r in living for v in fixed_for(r, c)})
            entry = ob(
                ("package-finding-" if package_only else "finding-")
                + str(len(findings) + 1),
                "Запись OSV",
                OK,
                label,
                ("Действующая запись: " if living else "Все записи группы отозваны: ")
                + ", ".join(ids)
                + ".",
                list(dict.fromkeys([*basekeys, *sources])),
                dict(
                    ids=ids,
                    withdrawn=not living,
                    fixed=fix,
                    links=["https://osv.dev/vulnerability/" + r["id"] for r in rs],
                ),
            )
            findings.append(entry)
            if living:
                active += 1
                if matched:
                    action(
                        1,
                        "Действующая запись OSV",
                        "Проверить применимость записи к компоненту и подготовить обновление."
                        + (
                            " Исправления по источнику: " + ", ".join(fix) + "."
                            if fix
                            else ""
                        ),
                        entry,
                    )
            else:
                withdrawn += 1
    okay = matched and not missing and finished == len(queries) and bool(comps)
    fact = (
        f"Компонентов в составе: {len(comps)}. Проверено точных версий: {finished} из {len(queries)}; без точного запроса: {missing}. "
        f"Действующих находок по обработанным ответам: {active}; отозванных групп: {withdrawn}. "
    )
    fact += (
        "SHA-256 совпал с файлом опубликованного выпуска."
        if released
        else "Связь с объектом указана пользователем со ссылкой."
        if matched
        else "Связь файла с выбранным выпуском не подтверждена."
    )
    if search:
        fact = search["fact"] + " " + fact
    if package_only:
        fact = (
            f"Отдельно указан пакет {comps[0].get('name')} {comps[0].get('version')}; запросов завершено: {finished} из {len(queries)}; действующих находок: {active}. "
            + (
                "Связь с выбранным состоянием указана пользователем со ссылкой."
                if matched
                else "Связь с выбранным состоянием требует подтверждения."
            )
        )
    if not comps:
        fact += (
            " Для пустого перечня требуется обоснование отсутствия внешних компонентов."
        )
    entry = ob(
        "package" if package_only else "composition",
        "Отдельный пакет" if package_only else "Состав и проверка версий",
        OK if okay else PART,
        obj,
        fact,
        list(dict.fromkeys(srcs)),
        dict(
            components=len(comps),
            exact=len(queries),
            checked=finished,
            missing=missing,
            active=active,
            withdrawn=withdrawn,
            matched=matched,
            versions=versions,
            **({"sbom_search": search} if search else {}),
        ),
    )
    if not okay:
        action(
            1,
            "Не завершена проверка пакета"
            if package_only
            else "Не завершена проверка состава",
            "Уточнить принадлежность пакета, его версию и ответ OSV."
            if package_only
            else "Уточнить принадлежность и полноту SBOM, недостающие версии или ответы OSV.",
            entry,
        )
    return [entry]


def additional(b, ob, action):
    s = b.settings
    data = b.value("manual") or []
    if not isinstance(data, list):
        raise ValueError("Ожидался список дополнительных оснований.")
    for i, m in enumerate(data):
        subject = str(m.get("object", ""))
        typ = m.get("type")
        cls = typ == "malicious"
        try:
            day = date.fromisoformat(m.get("date", ""))
        except (TypeError, ValueError):
            day = None
        attrs = bool(
            url_ok(m.get("url")) and m.get("tool") and m.get("description") and day
        )
        same_repo = str(m.get("repo", "")).lower() == s["repo"].lower()
        code_match = bool(same_repo and subject == s["sha"])
        if cls:
            # A bare commit is not an attestation about a published release.
            matches = bool(
                same_repo
                and s.get("tag")
                and subject == s["tag"]
                and m.get("sha") == s["sha"]
                and m.get("direct") is True
            )
        else:
            matches = code_match and bool(m.get("location")) and bool(m.get("check"))
        state = OK if attrs and matches and typ in ("malicious", "warning") else PART
        fact = f"Основание пользователя ({m.get('tool') or 'источник не указан'}): {m.get('description') or 'описание не указано'}."
        e = ob(
            f"user-{i + 1}",
            "Сообщение о выпуске" if cls else "Предупреждение анализатора",
            state,
            subject or "Объект не указан",
            fact,
            ["manual"],
            dict(
                link=m.get("url"),
                date=m.get("date"),
                location=m.get("location"),
                check=m.get("check"),
            ),
        )
        if state != OK:
            action(
                1,
                "Уточнение дополнительного основания",
                "Проверить источник и соответствие сообщения выбранному объекту.",
                e,
            )
        elif cls:
            action(
                2,
                "Прямое сообщение о выбранном выпуске",
                "Исключить указанный выпуск и подобрать проверенную замену.",
                e,
            )
        else:
            action(
                1,
                "Предупреждение в выбранном коммите",
                "Проверить указанное место и условия достижимости.",
                e,
            )
