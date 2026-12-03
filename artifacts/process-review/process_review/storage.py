"""Append-only analyses. Each refinement and each replay gets a new identifier."""

from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from .analyze import assess
from .evidence import Bundle, digest, dump, stamp

DDL = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, repo TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS analyses(id TEXT PRIMARY KEY, project INTEGER NOT NULL REFERENCES projects,
 saved TEXT NOT NULL, sha TEXT NOT NULL, ref TEXT NOT NULL, rules TEXT NOT NULL, manifest_hash TEXT NOT NULL,
 parent TEXT REFERENCES analyses, report TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sources(run TEXT REFERENCES analyses, key TEXT, url TEXT NOT NULL, captured TEXT NOT NULL,
 digest TEXT NOT NULL, bytes INTEGER NOT NULL, path TEXT NOT NULL, PRIMARY KEY(run,key));
CREATE TABLE IF NOT EXISTS observations(run TEXT REFERENCES analyses, key TEXT, record TEXT NOT NULL, PRIMARY KEY(run,key));
CREATE TABLE IF NOT EXISTS recommendations(run TEXT REFERENCES analyses, idx INTEGER, record TEXT NOT NULL, PRIMARY KEY(run,idx));
CREATE TABLE IF NOT EXISTS observation_sources(run TEXT, obs TEXT, src TEXT, PRIMARY KEY(run,obs,src),
 FOREIGN KEY(run,obs) REFERENCES observations(run,key), FOREIGN KEY(run,src) REFERENCES sources(run,key));
CREATE TABLE IF NOT EXISTS recommendation_observations(run TEXT, idx INTEGER, obs TEXT, PRIMARY KEY(run,idx,obs),
 FOREIGN KEY(run,idx) REFERENCES recommendations(run,idx), FOREIGN KEY(run,obs) REFERENCES observations(run,key));
CREATE TABLE IF NOT EXISTS clarifications(run TEXT PRIMARY KEY REFERENCES analyses, author TEXT NOT NULL, reason TEXT NOT NULL, created TEXT NOT NULL);
"""


class Store:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs = self.root / "evidence"
        self.blobs.mkdir(exist_ok=True)
        self.db = self.root / "analyses.sqlite3"
        with closing(self.connect()) as con:
            con.executescript(DDL)

    def connect(self):
        con = sqlite3.connect(self.db, timeout=6)
        con.execute("PRAGMA foreign_keys=ON")
        return con

    def save(self, b, parent=None, clarification=None):
        r = assess(b)
        rid = uuid4().hex
        when = stamp()
        p = self.blobs / rid
        try:
            b.save(p)
            mh = digest((p / "manifest.json").read_bytes())
            with closing(self.connect()) as db, db:
                s = b.settings
                db.execute(
                    "INSERT OR IGNORE INTO projects VALUES (?,?)",
                    (s["project_id"], s["repo"]),
                )
                db.execute(
                    "INSERT INTO analyses VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        rid,
                        s["project_id"],
                        when,
                        s["sha"],
                        s["ref"],
                        r["rules"],
                        mh,
                        parent,
                        dump(r).decode(),
                    ),
                )
                for k, v in b.sources.items():
                    db.execute(
                        "INSERT INTO sources VALUES (?,?,?,?,?,?,?)",
                        (
                            rid,
                            k,
                            v["url"],
                            v["seen"],
                            v["sha256"],
                            v["size"],
                            str(Path(rid) / v["file"]),
                        ),
                    )
                for o in r["observations"]:
                    db.execute(
                        "INSERT INTO observations VALUES (?,?,?)",
                        (rid, o["id"], dump(o).decode()),
                    )
                    db.executemany(
                        "INSERT INTO observation_sources VALUES (?,?,?)",
                        [(rid, o["id"], k) for k in o["sources"]],
                    )
                for i, a in enumerate(r["actions"]):
                    db.execute(
                        "INSERT INTO recommendations VALUES (?,?,?)",
                        (rid, i, dump(a).decode()),
                    )
                    db.executemany(
                        "INSERT INTO recommendation_observations VALUES (?,?,?)",
                        [(rid, i, o) for o in a["observations"]],
                    )
                if clarification:
                    if (
                        not parent
                        or not all(
                            isinstance(x, str) and x.strip() for x in clarification
                        )
                        or len(clarification) != 2
                    ):
                        raise ValueError("Укажите автора и основание уточнения.")
                    db.execute(
                        "INSERT INTO clarifications VALUES (?,?,?,?)",
                        (rid, *clarification, when),
                    )
        except Exception:
            shutil.rmtree(p, ignore_errors=True)
            raise
        return rid

    def list(self):
        with closing(self.connect()) as db:
            return db.execute(
                "SELECT a.id,p.repo,a.ref,a.saved,a.parent FROM analyses a JOIN projects p ON p.id=a.project ORDER BY a.rowid DESC"
            ).fetchall()

    def report(self, rid):
        with closing(self.connect()) as db:
            r = db.execute("SELECT report FROM analyses WHERE id=?", (rid,)).fetchone()
        if not r:
            raise ValueError("Запуск не найден.")
        return json.loads(r[0])

    def bundle(self, rid):
        with closing(self.connect()) as db:
            r = db.execute(
                "SELECT manifest_hash FROM analyses WHERE id=?", (rid,)
            ).fetchone()
        if not r:
            raise ValueError("Запуск не найден.")
        p = self.blobs / rid
        if digest((p / "manifest.json").read_bytes()) != r[0]:
            raise ValueError("Сохранённое описание источников изменилось.")
        return Bundle.load(p)

    def replay(self, rid):
        return self.save(self.bundle(rid), parent=rid)

    def revise(self, rid, author, reason, *, card=None, manual=None):
        b = self.bundle(rid)
        if not card and not manual:
            raise ValueError("Приложите отчёт или заполните дополнительное основание.")
        if card:
            try:
                x = json.loads(card)
            except ValueError as e:
                raise ValueError("Загружен некорректный JSON Scorecard.") from e
            if (
                not isinstance(x, dict)
                or not isinstance(x.get("repo"), dict)
                or not isinstance(x.get("checks"), list)
            ):
                raise ValueError("В JSON Scorecard нужны repo и checks.")
            b.sources.pop("scorecard-upload", None)
            b.bodies.pop("scorecard-upload", None)
            b.add("scorecard-upload", "user:scorecard", card, group="scorecard")
        if manual:
            m = b.value("manual", [])[:] + [manual]
            b.sources.pop("manual", None)
            b.bodies.pop("manual", None)
            b.add("manual", "user:record", dump(m), group="user")
        return self.save(b, parent=rid, clarification=(author, reason))
