"""Append-only observations and deterministic, process-instance scoped findings."""

import sqlite3, json, ipaddress, time, hashlib
from pathlib import Path

RULES = json.loads(Path(__file__).with_name("rules.json").read_text())


def base(path):
    return path.replace("\\", "/").split("/")[-1].lower()


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def init(db):
    db.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS events(
      id INTEGER PRIMARY KEY, host TEXT, uid TEXT, parent TEXT, pid INTEGER,
      image TEXT, source TEXT, kind TEXT, ts REAL, detail TEXT, fingerprint TEXT UNIQUE);
    CREATE INDEX IF NOT EXISTS instance ON events(host,uid,ts);
    CREATE INDEX IF NOT EXISTS timeline ON events(ts);
    CREATE INDEX IF NOT EXISTS children ON events(host,parent);
    CREATE TABLE IF NOT EXISTS alerts(
      id INTEGER PRIMARY KEY, event INTEGER, rule TEXT, level TEXT, title TEXT,
      review TEXT, technique TEXT, prior INTEGER, state TEXT DEFAULT 'Open',
      updated REAL, UNIQUE(event,rule));
    CREATE INDEX IF NOT EXISTS evidence ON alerts(event);
    CREATE TABLE IF NOT EXISTS notes(event INTEGER PRIMARY KEY REFERENCES events(id),note TEXT,updated REAL);
    CREATE INDEX IF NOT EXISTS event_kind_time ON events(kind,ts);
    CREATE TABLE IF NOT EXISTS health(name TEXT PRIMARY KEY, value TEXT);
    """)


def observe(db, host, uid, kind, image, ts, pid=0, parent="", source="live", **data):
    detail = json.dumps(data, sort_keys=True)
    ts = float(ts)
    args = (host, uid, parent, int(pid), image, source, kind, ts, detail)
    key = hashlib.sha256(json.dumps(args).encode()).hexdigest()
    cur = db.execute(
        "INSERT OR IGNORE INTO events VALUES(NULL,?,?,?,?,?,?,?,?,?,?)", (*args, key)
    )
    if not cur.rowcount:
        return
    evaluate(db, cur.lastrowid)
    # Late-arriving process records may complete an earlier connection's evidence.
    if kind == "start":
        for row in db.execute(
            "SELECT id FROM events WHERE host=? AND uid=? AND kind='tcp' AND ts>=?",
            (host, uid, ts),
        ):
            evaluate(db, row[0])


def evaluate(db, eid):
    e = db.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
    data = json.loads(e["detail"])
    for r in RULES:
        if r["event"] != e["kind"]:
            continue
        if "image" in r and base(e["image"]) not in r["image"]:
            continue
        if "parent" in r and base(data.get("parent_image", "")) not in r["parent"]:
            continue
        if "paths" in r and not any(
            p in e["image"].lower().replace("\\", "/") for p in r["paths"]
        ):
            continue
        if r.get("public"):
            ip = ipaddress.ip_address(data["peer"])
            if not ip.is_global or ip.is_multicast:
                continue
        prior = None
        if "after" in r:
            row = db.execute(
                """SELECT e.id FROM events e JOIN alerts a ON a.event=e.id
              WHERE e.host=? AND e.uid=? AND a.rule=? AND e.ts BETWEEN ? AND ?
              ORDER BY e.ts DESC LIMIT 1""",
                (e["host"], e["uid"], r["after"], e["ts"] - r["seconds"], e["ts"]),
            ).fetchone()
            if not row:
                continue
            prior = row[0]
        db.execute(
            """INSERT OR IGNORE INTO alerts(event,rule,level,title,review,technique,prior)
          VALUES(?,?,?,?,?,?,?)""",
            (
                eid,
                r["id"],
                r["level"],
                r["title"],
                r["review"],
                r.get("technique"),
                prior,
            ),
        )


def sysmon(db, x):
    from datetime import datetime, timezone

    kind = {1: "start", 3: "tcp", 5: "exit", 11: "create", 22: "dns"}.get(
        int(x["EventID"])
    )
    if not kind or (kind == "tcp" and x.get("Protocol", "").lower() != "tcp"):
        return
    for key in ("Computer", "ProcessGuid", "Image"):
        if not isinstance(x.get(key), str) or not x[key].strip():
            raise ValueError(key)
    if not 0 <= int(x["ProcessId"]) <= 4294967295:
        raise ValueError("invalid pid")
    uid = x["ProcessGuid"].lower()
    if not uid.strip("{}0-"):
        raise ValueError("missing process identity")
    ts = datetime.fromisoformat(x["UtcTime"]).replace(tzinfo=timezone.utc).timestamp()
    d = {}
    if kind == "tcp":
        d = dict(
            peer=str(ipaddress.ip_address(x["DestinationIp"])),
            port=int(x["DestinationPort"]),
        )
    if kind == "start":
        d = dict(parent_image=x.get("ParentImage", ""))
    if kind == "dns":
        d = dict(query=x["QueryName"])
    if kind == "create":
        d = dict(path=x["TargetFilename"])
    observe(
        db,
        x["Computer"].lower(),
        uid,
        kind,
        x["Image"],
        ts,
        x["ProcessId"],
        x.get("ParentProcessGuid", "").lower(),
        "sysmon",
        **d
    )


def rows(db, sql, args=()):
    return [dict(r) for r in db.execute(sql, args)]


def snapshot(db, q=""):
    if not db.in_transaction:
        db.execute("BEGIN")
    where = " WHERE instr(lower(e.host||' '||e.image||' '||e.pid||' '||e.detail||' '||e.kind),lower(?))"
    return dict(
        health=dict(db.execute("SELECT * FROM health")),
        stats=dict(db.execute("""SELECT (SELECT count(*) FROM events) events,
       (SELECT count(DISTINCT host) FROM events) hosts,
       (SELECT count(*) FROM events WHERE kind='tcp') tcp,
       (SELECT count(*) FROM alerts WHERE state!='Closed') active""").fetchone()),
        events=rows(
            db,
            "SELECT e.* FROM events e"
            + where
            + " ORDER BY e.ts DESC,e.id DESC LIMIT 200",
            (q,),
        ),
        files=rows(
            db,
            "SELECT * FROM events WHERE kind IN ('file','baseline','create') ORDER BY ts DESC,id DESC LIMIT 200",
        ),
        alerts=rows(
            db,
            """SELECT a.*,e.ts,e.host,e.pid,e.image FROM alerts a JOIN events e ON e.id=a.event"""
            + where
            + " OR instr(lower(a.title||' '||a.rule),lower(?)) ORDER BY e.ts DESC,a.id DESC LIMIT 200",
            (q, q),
        ),
    )


def investigate(db, eid):
    e = db.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
    if not e:
        raise ValueError("unknown event")
    host, uid = e["host"], e["uid"]
    chain = []
    seen = {uid}
    p = e
    while len(chain) < 30:
        p = db.execute(
            "SELECT * FROM events WHERE host=? AND uid=? AND kind='start' ORDER BY ts LIMIT 1",
            (host, p["uid"]),
        ).fetchone()
        if not p or not p["parent"] or p["parent"] in seen:
            break
        seen.add(p["parent"])
        p = db.execute(
            "SELECT * FROM events WHERE host=? AND uid=? ORDER BY ts LIMIT 1",
            (host, p["parent"]),
        ).fetchone()
        if not p:
            break
        chain.insert(0, dict(p))
    return dict(
        selected=dict(e),
        note=next(
            (r[0] for r in db.execute("SELECT note FROM notes WHERE event=?", (eid,))),
            "",
        ),
        ancestors=chain,
        children=rows(
            db,
            "SELECT * FROM events WHERE host=? AND parent=? AND kind='start' ORDER BY ts",
            (host, uid),
        ),
        timeline=rows(
            db,
            "SELECT * FROM events WHERE host=? AND uid=? ORDER BY ts,id",
            (host, uid),
        ),
        findings=rows(
            db,
            "SELECT a.* FROM alerts a JOIN events e ON e.id=a.event WHERE e.host=? AND e.uid=?",
            (host, uid),
        ),
    )
