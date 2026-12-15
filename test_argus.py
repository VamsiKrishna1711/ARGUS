import unittest, tempfile, threading, json, http.client, time, subprocess, sys
from pathlib import Path
from contextlib import closing
from http.server import ThreadingHTTPServer
import engine as en
from argus import handler


def demo(db):
    if db.execute("SELECT 1 FROM events LIMIT 1").fetchone():
        return
    t = time.time() - 180
    host = "LAB-WIN11"

    def send(s, p, k, **kw):
        image, parent = {
            1: ("explorer.exe", 0),
            2: ("WINWORD.EXE", 1),
            3: ("powershell.exe", 2),
            4: ("msedge.exe", 1),
            5: (r"C:\Users\Lab\AppData\Local\Temp\setup.exe", 1),
        }[p]
        en.observe(
            db,
            host,
            str(p),
            k,
            image,
            t + s,
            3000 + p,
            str(parent) if parent else "",
            "demo",
            **kw
        )

    send(0, 1, "start")
    send(10, 4, "start")
    send(12, 4, "dns", query="example.org")
    send(13, 4, "tcp", peer="93.184.216.34", port=443)
    send(40, 5, "start")
    send(53, 5, "exit")
    send(70, 2, "start")
    send(74, 3, "start", parent_image="WINWORD.EXE")
    send(78, 3, "dns", query="sync.example")
    send(81, 3, "tcp", peer="1.1.1.1", port=443)
    send(95, 3, "create", path=r"C:\Lab\report.txt")
    send(102, 3, "exit")


class Core(unittest.TestCase):
    def setUp(self):
        self.db = en.connect(":memory:")
        self.addCleanup(self.db.close)
        en.init(self.db)

    def matches(self):
        return [x[0] for x in self.db.execute("select rule from alerts")]

    def office(self):
        en.observe(
            self.db,
            "lab",
            "one",
            "start",
            "PowerShell.exe",
            100,
            8,
            parent_image="WINWORD.exe",
        )

    def tcp(self, ts=110, uid="one", host="lab", peer="1.1.1.1"):
        en.observe(self.db, host, uid, "tcp", "powershell.exe", ts, 8, peer=peer)

    def test_chain(self):
        self.office()
        self.tcp()
        self.assertCountEqual(self.matches(), ["A101", "A102", "A105"])
        self.assertEqual(
            self.db.execute("select prior from alerts where rule='A105'").fetchone()[0],
            1,
        )

    def test_late(self):
        self.tcp()
        self.office()
        self.assertIn("A105", self.matches())

    def test_separation(self):
        self.office()
        self.tcp(uid="two")
        self.tcp(host="other")
        self.assertNotIn("A105", self.matches())

    def test_window(self):
        self.office()
        self.tcp(99)
        self.tcp(221)
        self.assertNotIn("A105", self.matches())
        self.tcp(220)
        self.assertIn("A105", self.matches())

    def test_local(self):
        for ip in ["::1", "127.0.0.1", "192.168.1.1", "224.0.0.1"]:
            self.tcp(peer=ip)
        self.assertFalse(self.matches())

    def test_sysmon(self):
        x = dict(
            EventID=1,
            Computer="lab",
            UtcTime="2026-12-01 01:02:03.456",
            ProcessGuid="{abc}",
            Image="cmd.exe",
            ParentImage="Excel.exe",
            ProcessId=8,
            CommandLine="private",
        )
        en.sysmon(self.db, x)
        en.sysmon(self.db, x)
        en.sysmon(
            self.db,
            dict(
                x,
                EventID=3,
                Protocol="tcp",
                DestinationIp="1.1.1.1",
                DestinationPort="443",
            ),
        )
        self.assertEqual(en.snapshot(self.db)["stats"]["events"], 2)
        self.assertNotIn("private", str(en.investigate(self.db, 1)))
        self.assertIn("A105", self.matches())

    def test_demo(self):
        demo(self.db)
        demo(self.db)
        s = en.snapshot(self.db, "sync.example")
        self.assertEqual(s["stats"]["active"], 4)
        self.assertEqual(len(s["events"]), 1)
        c = en.investigate(self.db, s["events"][0]["id"])
        self.assertEqual(
            [p["image"] for p in c["ancestors"]], ["explorer.exe", "WINWORD.EXE"]
        )
        self.assertEqual(len(c["timeline"]), 5)


class Integration(unittest.TestCase):
    def test_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.sqlite"
            with closing(en.connect(path)) as db, db:
                en.init(db)
                demo(db)
            with ThreadingHTTPServer(
                ("127.0.0.1", 0), handler(path, "review")
            ) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()

                def request(method, url, headers={}, body=None):
                    with closing(
                        http.client.HTTPConnection(*server.server_address, timeout=3)
                    ) as client:
                        client.request(method, url, headers=headers, body=body)
                        r = client.getresponse()
                        return r.status, r.read()

                try:
                    for url in [
                        "/",
                        "/style.css",
                        "/ui.js",
                        "/report?id=1",
                        "/case?id=2",
                    ]:
                        self.assertEqual(request("GET", url)[0], 200)

                    def write_note(value):
                        return request(
                            "POST",
                            "/notes",
                            {"X-Argus": "1"},
                            json.dumps({"id": 1, "note": value}),
                        )[0]

                    self.assertEqual(write_note("check timestamp"), 200)
                    self.assertEqual(
                        json.loads(request("GET", "/report?id=1")[1])["note"],
                        "check timestamp",
                    )
                    self.assertEqual(write_note("a" * 3001), 400)
                    self.assertEqual(write_note(""), 200)
                    self.assertEqual(json.loads(request("GET", "/notes")[1]), [])
                    url = "/state?id=1&state=Closed"
                    self.assertEqual(request("POST", url)[0], 403)
                    self.assertEqual(request("GET", "/data", {"Host": "other"})[0], 403)
                    self.assertEqual(request("POST", url, {"X-Argus": "1"})[0], 200)
                    self.assertEqual(
                        json.loads(request("GET", "/data")[1])["stats"]["active"], 3
                    )
                finally:
                    server.shutdown()

    def test_sensor(self):
        import collector

        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "sample"
            f.write_text("original")
            path = Path(tmp) / "events.db"
            stop = threading.Event()
            with closing(en.connect(path)) as db:
                en.init(db)

                def run():
                    collector.monitor(en.connect(path), stop, [str(f)], 0.15)

                t = threading.Thread(target=run, daemon=True)
                t.start()

                def wait(kind):
                    for i in range(50):
                        if db.execute(
                            "SELECT 1 FROM events WHERE kind=?", (kind,)
                        ).fetchone():
                            return
                        time.sleep(0.1)
                    self.fail(kind)

                try:
                    wait("start")
                    wait("baseline")
                    f.write_text("changed")
                    wait("file")
                    self.assertTrue(
                        db.execute("SELECT 1 FROM alerts WHERE rule='A104'").fetchone()
                    )
                finally:
                    stop.set()
                    t.join(3)


class LiveView(unittest.TestCase):
    def test_visible_tcp_and_process(self):
        import collector, socket, os

        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with socket.create_connection(
                listener.getsockname()
            ) as client, listener.accept()[0] as peer:
                path = Path(tmp) / "db"
                with closing(en.connect(path)) as db:
                    en.init(db)
                    stop = threading.Event()
                    collector.latest.clear()
                    t = threading.Thread(
                        target=lambda: collector.monitor(
                            en.connect(path), stop, [], 0.1
                        ),
                        daemon=True,
                    )
                    t.start()
                    try:
                        for _ in range(60):
                            if (
                                len(
                                    collector.latest.get("sample", {}).get(
                                        "history", []
                                    )
                                )
                                >= 2
                            ):
                                break
                            time.sleep(0.05)
                        s = collector.latest["sample"]
                        self.assertIsNotNone(s["cpu"])
                        proc = next(
                            x for x in s["processes"] if x["pid"] == os.getpid()
                        )
                        self.assertEqual(
                            en.investigate(db, proc["id"])["selected"]["uid"],
                            proc["uid"],
                        )
                        if not s["readable"]:
                            self.skipTest("TCP not visible")
                        self.assertTrue(
                            any(
                                n["id"] == proc["id"]
                                and n["port"] == listener.getsockname()[1]
                                for n in s["network"]
                            )
                        )
                    finally:
                        stop.set()
                        t.join(2)

    def test_files_have_separate_history(self):
        with closing(en.connect(":memory:")) as db:
            en.init(db)
            en.observe(db, "test", "file:f", "baseline", "f", 1)
            for i in range(201):
                en.observe(db, "test", str(i), "start", "p", i + 10)
            self.assertEqual(en.snapshot(db)["files"][0]["image"], "f")


if __name__ == "__main__":
    unittest.main()
