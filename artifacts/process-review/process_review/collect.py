"""Read-only GitHub/Scorecard/OSV adapters. Replay never calls these functions."""

import json
import os
import re
from datetime import timedelta
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .evidence import (
    DEFAULTS,
    MAX,
    Bundle,
    clean_repo,
    component_query,
    digest,
    dump,
    inventory,
    query_key,
    stamp,
    when,
)
from .release_sbom import assets_of, download_release_asset, find_release_sbom

GH = "https://api.github.com/repos/"
CARD = "https://api.scorecard.dev/projects/github.com/"
OSV = "https://api.osv.dev/v1/"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(b, key, url, group, query=None):
    host = urlsplit(url).hostname
    if host not in ("api.github.com", "api.scorecard.dev", "api.osv.dev"):
        raise ValueError("Неизвестный источник сети.")
    hdr = {"User-Agent": "process-review-vkr/1.0", "Accept": "application/json"}
    if host == "api.github.com":
        hdr.update(
            {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )
        if os.getenv("GITHUB_TOKEN"):
            hdr["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    if query is not None:
        hdr["Content-Type"] = "application/json"
    extra = {"query": query} if query is not None else {}
    for attempt in range(2):
        status = 0
        error = ""
        raw = b""
        try:
            req = Request(
                url, headers=hdr, data=dump(query) if query is not None else None
            )
            with build_opener(NoRedirect).open(req, timeout=18) as resp:
                status = resp.status
                raw = resp.read(MAX + 1)
                if len(raw) > MAX:
                    raw = b""
                    error = "Ответ превышает 12 МиБ."
                else:
                    json.loads(raw)
                extra["next_page"] = 'rel="next"' in resp.headers.get("Link", "")
        except HTTPError as exc:
            status = exc.code
            raw = exc.read(32768)
            error = f"HTTP {status}"
            retry = exc.headers.get("Retry-After")
            if retry:
                extra["retry_after"] = retry
            for header in ("X-RateLimit-Remaining", "X-RateLimit-Reset"):
                if exc.headers.get(header):
                    extra[header.lower()] = exc.headers[header]
            if attempt == 0 and status in (429, 502, 503, 504):
                try:
                    delay = float(retry) if retry else 1
                except ValueError:
                    try:
                        delay = (
                            parsedate_to_datetime(retry) - when(stamp())
                        ).total_seconds()
                    except (ValueError, TypeError):
                        delay = 60
                if delay <= 2:
                    sleep(max(0, delay))
                    continue
        except (URLError, TimeoutError, HTTPException, OSError, ValueError) as exc:
            error = "Ошибка чтения ответа: " + type(exc).__name__
        break
    b.add(key, url, raw, status=status, group=group, error=error, extra=extra)
    return b.value(key)


def add_osv(b, components, reader=fetch):
    queries = {}
    for c in components:
        q = component_query(c)
        if q:
            queries.setdefault(query_key(q), q)
    rows = list(queries.values())
    wanted = set()
    for offset in range(0, len(rows), 100):
        batch = rows[offset : offset + 100]
        key = "osv-batch-" + str(offset // 100 + 1)
        j = reader(b, key, OSV + "querybatch", "osv", {"queries": batch}) or {}
        if not isinstance(j, dict) or len(j.get("results", [])) != len(batch):
            continue
        for i, item in enumerate(j["results"]):
            if not isinstance(item, dict):
                continue
            wanted.update(
                v["id"]
                for v in item.get("vulns", [])
                if isinstance(v, dict) and isinstance(v.get("id"), str)
            )
            token = item.get("next_page_token") or item.get("nextPageToken")
            used = set()
            for page in range(1, 21):
                if not token or token in used:
                    break
                used.add(token)
                k = f"osv-page-{offset + i + 1}-{page}"
                result = (
                    reader(
                        b, k, OSV + "query", "osv", {**batch[i], "page_token": token}
                    )
                    or {}
                )
                if not isinstance(result, dict):
                    break
                token = result.get("next_page_token") or result.get("nextPageToken")
    for i, vid in enumerate(sorted(wanted)):
        if i >= 500:
            break
        reader(b, f"osv-record-{i + 1}", OSV + "vulns/" + quote(vid, safe=""), "osv")


def collect(
    repo,
    ref,
    *,
    days=180,
    anchor="now",
    sbom=None,
    proof="",
    none_reason="",
    none_url="",
    manual=None,
    settings=None,
    reader=fetch,
    asset_reader=download_release_asset,
    scorefile=None,
    focus_package=None,
):
    repo = clean_repo(repo)
    ref = ref.strip()
    if not ref or len(ref) > 200 or any(ord(c) < 32 for c in ref):
        raise ValueError("Укажите метку, ветвь или SHA.")
    if not 1 <= int(days) <= 730 or anchor not in ("release", "now"):
        raise ValueError("Проверьте период анализа.")
    start_time = stamp()
    b = Bundle(
        {
            **DEFAULTS,
            **(settings or {}),
            "days": int(days),
            "repo": repo,
            "ref": ref,
            "anchor": anchor,
            "captured": start_time,
        }
    )
    base = GH + repo
    pj = reader(b, "project", base, "github")
    if not isinstance(pj, dict) or not pj.get("id") or pj.get("private") is not False:
        raise ValueError(
            "Публичный репозиторий не получен: "
            + str(b.sources["project"].get("error") or repo)
        )
    repo = clean_repo(pj["full_name"])
    b.settings.update(repo=repo, project_id=pj["id"])
    base = GH + repo
    release = None
    if not re.fullmatch(r"[a-f0-9]{40}", ref):
        release = reader(
            b, "release", base + "/releases/tags/" + quote(ref, safe=""), "github"
        )
    if not (
        isinstance(release, dict)
        and release.get("tag_name") == ref
        and release.get("published_at")
        and not release.get("draft")
    ):
        release = None
    if anchor == "release" and not (release and release.get("published_at")):
        raise ValueError(
            "Для этого имени не найден опубликованный выпуск. Выберите отсчёт от момента сбора."
        )
    # Resolve an actual release through its full tag ref even if a branch shares its name.
    resolved = "refs/tags/" + ref if release else ref
    commit = (
        reader(b, "target", base + "/commits/" + quote(resolved, safe=""), "github")
        or {}
    )
    sha = commit.get("sha", "")
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError(
            "Не удалось установить коммит: "
            + str(b.sources["target"].get("error") or ref)
        )
    b.settings["sha"] = sha
    end = when(release["published_at"] if anchor == "release" else start_time)
    begin = end - timedelta(days=int(days))
    b.settings.update(
        end=end.isoformat().replace("+00:00", "Z"),
        start=begin.isoformat().replace("+00:00", "Z"),
        tag=(release or {}).get("tag_name"),
    )
    params = dict(
        sha=sha, since=b.settings["start"], until=b.settings["end"], per_page=100
    )
    for page in range(1, 31):
        k = f"history-{page}"
        values = reader(
            b, k, base + "/commits?" + urlencode({**params, "page": page}), "history"
        )
        if not isinstance(values, list) or not b.sources[k].get("next_page"):
            break
    if page == 1 and values == []:
        reader(
            b,
            "before",
            base
            + "/commits?"
            + urlencode(dict(sha=sha, until=b.settings["start"], per_page=1)),
            "history-prev",
        )
    reader(b, "scorecard", CARD + repo.lower(), "scorecard")
    if scorefile:
        b.add("scorecard-upload", "user:scorecard", scorefile, group="scorecard")
    official_url = None
    if sbom is None and release:
        discovery, sbom, official_url = find_release_sbom(repo, release, asset_reader)
        b.add(
            "sbom-search",
            f"https://github.com/{repo}/releases/tag/{quote(ref, safe='')}",
            dump(discovery),
            group="local",
        )
    items = []
    if sbom is not None:
        if official_url is None:
            checksum = "sha256:" + digest(sbom)
            official_url = next(
                (
                    a.get("browser_download_url")
                    for a in assets_of(release)
                    if a.get("digest") == checksum
                ),
                None,
            )
        b.add("sbom", official_url or "user:sbom", sbom, group="sbom")
        if proof and "sbom-search" not in b.sources:
            b.add(
                "sbom-proof",
                proof,
                dump({"sha": sha, "repo": repo, "attested": True}),
                group="user",
            )
        try:
            items = inventory(b.value("sbom"))
        except (ValueError, TypeError, KeyError, AttributeError):
            items = []
    if focus_package:
        fields = {
            k: focus_package.get(k, "").strip()
            for k in ("name", "ecosystem", "version", "url")
        }
        if not component_query(fields):
            raise ValueError("Укажите экосистему, название и точную версию пакета.")
        b.add(
            "package",
            fields["url"] or "user:package",
            dump({**fields, "repo": repo, "sha": sha}),
            group="user",
        )
        items = [*items, fields]
    if items:
        add_osv(b, items, reader)
    if none_url or none_reason:
        b.add(
            "no-deps",
            none_url,
            dump(dict(reason=none_reason, sha=sha, repo=repo)),
            group="user",
        )
    if manual:
        b.add("manual", "user:record", dump(manual), group="user")
    return b
