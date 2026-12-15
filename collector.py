import hashlib, socket, time, os
from engine import observe
import platform, getpass

latest = {}


def digest(path):
    try:
        with open(path, "rb") as f:
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(131072), b""):
                h.update(chunk)
            return h.hexdigest()
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"


def monitor(db, stop, files, interval):
    import psutil as ps

    host = socket.gethostname().lower()
    known = {}
    peers = set()
    hashes = {}
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = "Local"
    system = platform.system() + " " + platform.release()
    ps.cpu_percent()
    last = None
    cpu = {}
    history = []
    ids = {}
    rounds = 0
    while not stop.is_set():
        now = time.time()
        try:
            current = {}
            processes = []
            net = []
            ticks = {}
            memory = ps.virtual_memory()
            elapsed = time.monotonic()
            load = ps.cpu_percent() if last else None
            nextids = {}
            newhashes = dict(hashes)
            links = set()
            skipped = 0
            ps.process_iter.cache_clear()
            for p in ps.process_iter():
                try:
                    born = p.create_time()
                    try:
                        image = p.exe() or p.name()
                    except ps.AccessDenied:
                        image = p.name()
                    ident = f"{p.pid}:{born:.6f}"
                    try:
                        rss = p.memory_info().rss
                    except ps.AccessDenied:
                        rss = None
                    try:
                        t = p.cpu_times()
                        ticks[ident] = t.user + t.system
                    except ps.AccessDenied:
                        pass
                    pct = (
                        round(
                            max(0, ticks[ident] - cpu[ident])
                            * 100
                            / max(0.001, elapsed - last),
                            1,
                        )
                        if ident in cpu and ident in ticks and last
                        else None
                    )
                    current[p.pid] = (f"{p.pid}:{born:.6f}", image, p.ppid(), born)
                    processes.append(
                        dict(
                            uid=ident,
                            pid=p.pid,
                            image=image,
                            born=born,
                            rss=rss,
                            cpu=pct,
                            ppid=current[p.pid][2],
                        )
                    )
                except (ps.Error, OSError):
                    skipped += 1
            try:
                connections = ps.net_connections(kind="tcp")
                status = "Sampling established TCP"
            except (ps.Error, OSError):
                connections = None
                status = "TCP unavailable under current permissions"
            with db:
                for pid, (key, image, ppid, born) in current.items():
                    if key in ids:
                        nextids[key] = ids[key]
                        continue
                    par = current.get(ppid)
                    if par and par[3] > born:
                        par = None
                    observe(
                        db,
                        host,
                        key,
                        "start",
                        image,
                        born,
                        pid,
                        par[0] if par else "",
                        parent_image=par[1] if par else "",
                    )
                    nextids[key] = db.execute(
                        "SELECT id FROM events WHERE host=? AND uid=? AND kind='start' ORDER BY id DESC LIMIT 1",
                        (host, key),
                    ).fetchone()[0]
                for proc in processes:
                    proc["id"] = nextids[proc["uid"]]
                for pid, (key, image, _, _) in known.items():
                    if pid not in current or current[pid][0] != key:
                        observe(db, host, key, "gone", image, now, pid)
                for c in connections or []:
                    if (
                        c.status != ps.CONN_ESTABLISHED
                        or not c.raddr
                        or c.pid not in current
                    ):
                        continue
                    key, image, _, _ = current[c.pid]
                    link = (key, c.laddr, c.raddr)
                    if link not in peers and link not in links:
                        observe(
                            db,
                            host,
                            key,
                            "tcp",
                            image,
                            now,
                            c.pid,
                            peer=c.raddr.ip,
                            port=c.raddr.port,
                            local_port=c.laddr.port,
                        )
                    links.add(link)
                    net.append(
                        dict(
                            id=nextids[key],
                            image=image,
                            pid=c.pid,
                            peer=c.raddr.ip,
                            port=c.raddr.port,
                            local=c.laddr.port,
                        )
                    )
                for path in files:
                    value = digest(path)
                    if value != hashes.get(path):
                        observe(
                            db,
                            host,
                            "file:" + path,
                            "file" if path in hashes else "baseline",
                            path,
                            now,
                            before=hashes.get(path),
                            after=value,
                        )
                        newhashes[path] = value
                db.executemany(
                    "INSERT OR REPLACE INTO health VALUES(?,?)",
                    [
                        ("sample", str(now)),
                        ("tcp", status),
                        ("skipped", str(skipped)),
                        ("error", ""),
                    ],
                )
            rounds += 1
            if rounds % 1800 == 0:
                with db:
                    db.execute("PRAGMA optimize")
            history = (
                history
                + [
                    dict(
                        time=now,
                        cpu=load,
                        ram=memory.percent,
                        procs=len(processes),
                        tcp=len(net),
                    )
                ]
            )[-120:]
            latest["sample"] = dict(
                host=host,
                user=user,
                system=system,
                ts=now,
                interval=interval,
                total=memory.total,
                ram=memory.percent,
                cpu=load,
                history=history,
                processes=processes,
                network=net,
                watches=newhashes,
                skipped=skipped,
                tcp=status,
                readable=connections is not None,
            )
            ids = nextids
            hashes = newhashes
            cpu = ticks
            last = elapsed
            known = current
            if connections is not None:
                peers = links
        except Exception as exc:
            with db:
                db.execute(
                    "INSERT OR REPLACE INTO health VALUES('error',?)", (str(exc),)
                )
        stop.wait(interval)
    db.close()
