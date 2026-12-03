"""An evidence bundle is the boundary between the network and deterministic analysis."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from urllib.parse import unquote, urlsplit

MAX = 12 * 1024 * 1024
CHECKS = ("Code-Review", "Branch-Protection", "Security-Policy")
KNOWN_ECOS = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
}
DEFAULTS = dict(
    days=180, pause_days=180, concentration=80, minimum=10, maintenance=True
)


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False).encode()


def stamp():
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def when(value):
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("Требуется время с часовым поясом.")
    return d.astimezone(timezone.utc)


def digest(data):
    return sha256(data).hexdigest()


def clean_repo(value):
    r = value.strip().removesuffix("/")
    r = r.removeprefix("https://github.com/").removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}", r) or r.split("/")[
        1
    ] in (".", ".."):
        raise ValueError("Укажите публичный репозиторий в формате владелец/название.")
    return r


def url_ok(value):
    if not isinstance(value, str):
        return False
    try:
        u = urlsplit(value)
        return (
            u.scheme in ("http", "https")
            and bool(u.hostname)
            and not u.username
            and not u.password
        )
    except ValueError:
        return False


@dataclass
class Bundle:
    settings: dict
    sources: dict = field(default_factory=dict)
    bodies: dict = field(default_factory=dict)

    def add(
        self,
        key,
        url,
        raw=b"",
        *,
        status=200,
        group="",
        seen=None,
        error="",
        extra=None,
    ):
        if not re.fullmatch(r"[a-z0-9_-]+", key) or key in self.sources:
            raise ValueError("Повтор или неверное имя источника.")
        if len(raw) > MAX:
            raise ValueError("Файл больше 12 МиБ.")
        self.bodies[key] = raw
        self.sources[key] = dict(
            url=url,
            status=status,
            group=group,
            seen=seen or stamp(),
            error=error,
            file=key + ".json",
            sha256=digest(raw),
            size=len(raw),
            **(extra or {}),
        )

    def value(self, key, default=None):
        s = self.sources.get(key, {})
        if s.get("status") != 200 or s.get("error"):
            return default
        try:
            return json.loads(self.bodies[key])
        except (ValueError, UnicodeError, KeyError):
            return default

    def save(self, path):
        path = Path(path)
        path.mkdir(parents=True, exist_ok=False)
        for key, s in self.sources.items():
            (path / s["file"]).write_bytes(self.bodies[key])
        (path / "manifest.json").write_bytes(
            dump(dict(format=1, settings=self.settings, sources=self.sources))
        )

    @classmethod
    def load(cls, path):
        path = Path(path)
        m = json.loads((path / "manifest.json").read_bytes())
        if m.get("format") != 1:
            raise ValueError("Неизвестный формат набора.")
        b = cls(m["settings"])
        for k, s in m["sources"].items():
            if not re.fullmatch(r"[a-z0-9_-]+", k) or s["file"] != k + ".json":
                raise ValueError("Некорректный путь в наборе.")
            f = path / s["file"]
            if f.is_symlink() or f.stat().st_size > MAX:
                raise ValueError("Недопустимый файл набора.")
            raw = f.read_bytes()
            if digest(raw) != s["sha256"] or len(raw) != s["size"]:
                raise ValueError("Не совпала контрольная сумма: " + k)
            b.sources[k] = s
            b.bodies[k] = raw
        return b


def is_exact(v):
    return (
        isinstance(v, str)
        and bool(v.strip())
        and v == v.strip()
        and not re.search(r"[\s*<>=~^|,]|\A[\[(]|(?:^|\.)[xX](?:\.|$)", v)
        and v.lower() not in ("latest", "main", "master", "unknown", "any", "head")
    )


def component_query(c):
    p = c.get("purl") or ""
    ver = c.get("version")
    if not is_exact(ver):
        return None
    if p:
        if not isinstance(p, str) or not p.startswith("pkg:") or "/" not in p:
            return None
        base = p.split("#")[0].split("?")[0]
        typ = base[4:].split("/")[0].lower()
        if typ not in KNOWN_ECOS:
            return None
        tail = base.split("/", 1)[1]
        if (
            "@" in tail
            and not tail.endswith("@")
            and unquote(tail.rsplit("@", 1)[1]) == ver
        ):
            return {"package": {"purl": p}}
        if "@" not in tail:
            return {"package": {"purl": p}, "version": ver}
        return None
    eco = c.get("ecosystem")
    name = c.get("name")
    if eco in KNOWN_ECOS.values() and isinstance(name, str) and name.strip():
        return {"package": {"ecosystem": eco, "name": name}, "version": ver}
    return None


def inventory(doc):
    if not isinstance(doc, dict) or (doc.get("bomFormat"), doc.get("specVersion")) != (
        "CycloneDX",
        "1.6",
    ):
        raise ValueError("Нужен файл CycloneDX JSON 1.6.")
    root = doc.get("metadata", {}).get("component", {}) or {}
    if not isinstance(doc.get("components"), list):
        raise ValueError("В документе отсутствует список components.")
    refs = set()
    comps = []

    def take(c, depth=0):
        if depth > 32 or not isinstance(c, dict) or not isinstance(c.get("name"), str):
            raise ValueError("Некорректная запись компонента.")
        ref = c.get("bom-ref")
        if ref:
            if not isinstance(ref, str) or ref in refs:
                raise ValueError("В составе повторяется или некорректен bom-ref.")
            refs.add(ref)
        if depth >= 0:
            comps.append(c)
        nested = c.get("components", [])
        if not isinstance(nested, list):
            raise ValueError("Некорректный список вложенных компонентов.")
        for sub in nested:
            take(sub, depth + 1)

    if root:
        take(root, -1)
    for item in doc["components"]:
        take(item)
    if len(comps) > 500:
        raise ValueError("В локальном режиме поддерживается до 500 компонентов.")
    for edge in doc.get("dependencies", []):
        if (
            not isinstance(edge, dict)
            or not isinstance(edge.get("dependsOn", []), list)
            or any(x not in refs for x in [edge.get("ref"), *edge.get("dependsOn", [])])
        ):
            raise ValueError("Связь зависимости указывает на неизвестный объект.")
    return comps


def query_key(q):
    return json.dumps(q, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
