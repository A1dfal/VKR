"""Find a CycloneDX inventory attached to the selected public GitHub release."""

import json
import re
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .evidence import MAX, digest, inventory


class ReleaseAssetRedirect(HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urlsplit(newurl)
        if u.scheme != "https" or u.netloc.lower() not in {
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
            "github-releases.githubusercontent.com",
        }:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_release_asset(url):
    # Public release assets need no GitHub token. The redirect never carries one.
    req = Request(
        url,
        headers={
            "User-Agent": "process-review-vkr/1.0",
            "Accept": "application/octet-stream",
        },
    )
    with build_opener(ReleaseAssetRedirect()).open(req, timeout=18) as response:
        return response.read(MAX + 1)


def assets_of(release):
    assets = (release or {}).get("assets")
    return (
        [asset for asset in assets if isinstance(asset, dict)]
        if isinstance(assets, list)
        else []
    )


def looks_like_sbom(name):
    if not isinstance(name, str) or not name.lower().endswith(".json"):
        return False
    parts = re.split(r"[^a-z0-9]+", name[:-5].lower())
    return "spdx" not in parts and bool(
        {"sbom", "bom", "cdx", "cyclonedx"}.intersection(parts)
    )


def asset_url(repo, tag, asset):
    """Only use a download URL that matches this release and file."""
    url = asset.get("browser_download_url")
    if not isinstance(url, str):
        return None
    try:
        u = urlsplit(url)
    except ValueError:
        return None
    name = asset["name"]
    prefix = f"/{repo}/releases/download/"
    if (
        u.scheme == "https"
        and u.netloc.lower() == "github.com"
        and not u.query
        and not u.fragment
        and u.path[: len(prefix)].lower() == prefix.lower()
        and unquote(u.path[len(prefix) :]) == f"{tag}/{name}"
        and "/" not in name
        and "\\" not in name
    ):
        return url
    return None


def find_release_sbom(repo, release, download):
    candidates = [
        asset
        for asset in assets_of(release)
        if asset.get("state", "uploaded") == "uploaded"
        and looks_like_sbom(asset.get("name"))
    ]
    candidates.sort(key=lambda asset: asset["name"].casefold())
    files = [asset["name"] for asset in candidates]

    def result(state, fact, raw=None, url=None):
        return {"state": state, "fact": fact, "files": files}, raw, url

    if not candidates:
        return result(
            "not_found", "В файлах выбранного выпуска не найден подходящий SBOM."
        )
    if len(candidates) > 1:
        return result(
            "ambiguous",
            "Найдено несколько возможных SBOM. Выберите нужный файл выпуска и загрузите его вручную.",
        )

    asset = candidates[0]
    name = asset["name"]
    url = asset_url(repo, release["tag_name"], asset)
    expected = asset.get("digest")
    if not url:
        return result(
            "rejected", "Адрес файла SBOM не соответствует выбранному выпуску."
        )
    if not isinstance(expected, str) or not re.fullmatch(
        r"sha256:[a-f0-9]{64}", expected
    ):
        return result(
            "rejected",
            "У файла SBOM нет контрольной суммы SHA-256 в метаданных выпуска.",
        )
    size = asset.get("size")
    if type(size) is int and not 0 < size <= MAX:
        return result("rejected", "Файл SBOM пуст или превышает 12 МиБ.")
    try:
        raw = download(url)
    except HTTPError as exc:
        return result(
            "unavailable",
            f"Не удалось скачать SBOM из файлов выпуска (HTTP {exc.code}).",
        )
    except (URLError, TimeoutError, OSError, HTTPException, ValueError):
        return result("unavailable", "Не удалось скачать SBOM из файлов выпуска.")
    if not raw or len(raw) > MAX:
        return result("rejected", "Файл SBOM пуст или превышает 12 МиБ.")
    if (type(size) is int and len(raw) != size) or "sha256:" + digest(raw) != expected:
        return result(
            "rejected",
            "Размер или контрольная сумма SBOM не совпадает с метаданными выпуска.",
        )
    try:
        inventory(json.loads(raw))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return result(
            "rejected",
            "Файл из выпуска не удалось прочитать как список компонентов CycloneDX JSON 1.6.",
        )
    return result(
        "downloaded",
        "SBOM загружен из файлов выбранного выпуска: " + name + ".",
        raw,
        url,
    )
