import base64
import argparse, json, threading, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from contextlib import closing
from pathlib import Path
import engine
from collector import monitor, latest

ROOT = Path(__file__).resolve().parent


def handler(path, mode):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data, status=200, mime="application/json", download=False):
            if not isinstance(data, bytes):
                data = json.dumps(data, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
            )
            if download:
                self.send_header(
                    "Content-Disposition", 'attachment; filename="argus-case.json"'
                )
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.route(False)

        def do_POST(self):
            self.route(True)

        def route(self, write):
            host = f"127.0.0.1:{self.server.server_port}"
            if (
                self.headers.get("Host") != host
                or self.headers.get("Origin", "http://" + host) != "http://" + host
            ):
                return self.reply({"error": "local only"}, 403)
            url = urlsplit(self.path)
            q = parse_qs(url.query)
            try:
                with closing(engine.connect(path)) as db:
                    if url.path == "/notes":
                        if write:
                            if self.headers.get("X-Argus") != "1":
                                return self.reply({}, 403)
                            n = int(self.headers.get("Content-Length", "0"))
                            if n < 1 or n > 20000:
                                raise ValueError()
                            item = json.loads(self.rfile.read(n))
                            if (
                                not isinstance(item, dict)
                                or type(item.get("id")) != int
                                or not isinstance(item.get("note"), str)
                            ):
                                raise ValueError()
                            note = item["note"].strip()
                            eid = item["id"]
                            if (
                                len(note) > 3000
                                or not db.execute(
                                    "SELECT 1 FROM events WHERE id=?", (eid,)
                                ).fetchone()
                            ):
                                raise ValueError()
                            with db:
                                if note:
                                    db.execute(
                                        "INSERT OR REPLACE INTO notes VALUES(?,?,?)",
                                        (eid, note, time.time()),
                                    )
                                else:
                                    db.execute(
                                        "DELETE FROM notes WHERE event=?", (eid,)
                                    )
                            return self.reply({"ok": True})
                        return self.reply(
                            engine.rows(
                                db,
                                "SELECT e.id,e.image,e.host,e.pid,n.note,n.updated FROM notes n JOIN events e ON e.id=n.event ORDER BY updated DESC",
                            )
                        )
                    if write:
                        if url.path != "/state" or self.headers.get("X-Argus") != "1":
                            return self.reply({}, 403)
                        state = q["state"][0]
                        if state not in ("Open", "Reviewing", "Closed"):
                            raise ValueError()
                        with db:
                            if not db.execute(
                                "UPDATE alerts SET state=?,updated=? WHERE id=?",
                                (state, time.time(), int(q["id"][0])),
                            ).rowcount:
                                raise ValueError()
                        return self.reply({"ok": True})
                    if url.path == "/data":
                        return self.reply(
                            dict(
                                mode=mode,
                                live=latest.get("sample") if mode == "live" else None,
                                **engine.snapshot(db, q.get("q", [""])[0][:120]),
                            )
                        )
                    if url.path in ("/case", "/report"):
                        db.execute("BEGIN")
                        return self.reply(
                            engine.investigate(db, int(q["id"][0])),
                            download=url.path == "/report",
                        )
                    pages = {
                        "/": ("index.html", "text/html"),
                        "/sans.woff2": ("sans.woff2", "font/woff2"),
                        "/mono.woff2": ("mono.woff2", "font/woff2"),
                        "/style.css": ("style.css", "text/css"),
                        "/ui.js": ("ui.js", "text/javascript"),
                    }
                    if url.path in pages:
                        file, mime = pages[url.path]
                        if mime == "font/woff2":
                            fonts = json.loads((ROOT / "fonts.json").read_text(encoding="utf-8"))
                            return self.reply(base64.b64decode(fonts["fonts"][file]), mime=mime)
                        return self.reply((ROOT / file).read_bytes(), mime=mime)
                    self.reply({}, 404)
            except (ValueError, KeyError, OverflowError):
                self.reply({"error": "invalid request"}, 400)

    return Handler


def main():
    p = argparse.ArgumentParser(description="ARGUS | local endpoint investigation")
    p.add_argument(
        "mode", choices=["live", "import", "review"], nargs="?", default="live"
    )
    p.add_argument("file", nargs="?", type=Path)
    p.add_argument("--watch", action="append", default=[], type=Path)
    p.add_argument("--port", type=int, default=8766)
    p.add_argument("--interval", type=int, default=2)
    p.add_argument("--data", type=Path, default=Path.home() / ".argus")
    p.add_argument(
        "--open", action="store_true", help="open the dashboard in your browser"
    )
    args = p.parse_args()
    if args.interval < 1:
        p.error("interval must be positive")
    if args.mode == "import" and not args.file:
        p.error("supply Sysmon JSONL file")
    if args.mode == "live":
        try:
            import psutil
        except ImportError:
            p.error("Install psutil with python -m pip install -r requirements.txt")
    if args.watch and args.mode != "live":
        p.error("--watch needs live mode")
    if any(not f.is_file() for f in args.watch):
        p.error("watch existing regular files only")
    os.umask(0o077)
    args.data.mkdir(parents=True, exist_ok=True)
    path = args.data / "events.sqlite"
    with closing(engine.connect(path)) as db, db:
        engine.init(db)

        if args.mode == "import":
            count = db.execute("SELECT count(*) FROM events").fetchone()[0]
            bad = 0
            db.execute("BEGIN")
            with args.file.open(encoding="utf-8-sig") as f:
                for i, line in enumerate(f, 1):
                    db.execute("SAVEPOINT line")
                    try:
                        engine.sysmon(db, json.loads(line))
                    except (
                        ValueError,
                        TypeError,
                        KeyError,
                        AttributeError,
                        OverflowError,
                    ):
                        db.execute("ROLLBACK TO line")
                        bad += 1
                        if bad <= 5:
                            print("Invalid row", i, file=sys.stderr)
                    finally:
                        db.execute("RELEASE line")
            print(
                "New events:",
                db.execute("SELECT count(*) FROM events").fetchone()[0] - count,
                "Invalid:",
                bad,
            )
            return
    stop = threading.Event()
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler(path, args.mode)) as srv:
        if args.mode == "live":

            def run():
                monitor(
                    engine.connect(path),
                    stop,
                    [str(f.resolve()) for f in args.watch],
                    args.interval,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
        print(
            f"ARGUS / {args.mode}   http://127.0.0.1:{srv.server_port}   Ctrl+C to stop",
            flush=True,
        )
        if args.open:
            import webbrowser

            threading.Timer(
                0.2, webbrowser.open, args=(f"http://127.0.0.1:{srv.server_port}",)
            ).start()
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            if args.mode == "live":
                t.join(5)


if __name__ == "__main__":
    main()
