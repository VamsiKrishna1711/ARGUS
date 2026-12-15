# ARGUS Live · 0.3

[Download and setup](https://argus-live-vk.humorouspier32.chatgpt.site/) · [Download Python source ZIP](https://argus-live-vk.humorouspier32.chatgpt.site/ARGUS-Live.zip)

A local endpoint observatory for Python 3.10+ with SQLite and psutil. Launch without arguments to collect real processes, established TCP peers with known owners, CPU and memory. Synthetic records exist only in isolated unit tests.

## Quick start on Arch

From your Downloads folder, extract ARGUS-Live.zip and run the new copy. Stop any previous copy with Ctrl+C first.

```sh
python -m zipfile -e ARGUS-Live.zip .
python ARGUS-Live/argus.py --open
```

If psutil is missing, install it using the command below. For other commands change into ARGUS-Live first. The default URL is http://127.0.0.1:8766. Use --port 8900 if busy.

## Replay and casebook

Use Replay after two samples to rewind through the last 60 snapshots received by this tab. Click Live to return. History lives in tab memory and clears on reload. Sampling continues on the endpoint while the view is frozen. Case timelines and exports always cover the full stored history for that process.

Choose a row, expand Case note and save an observation. Casebook lists saved entries. Saving an empty note clears it. Notes are stored locally in SQLite and included in individual evidence downloads. Treat exports as private.

## Investigate

- Open Processes and select any row or a bright point in the moving field. The background wave is decorative. Process dots use PID for placement and memory for size. Use the wave button to toggle motion.
- Click the CPU or memory card to sort processes. CPU needs two samples. A multithreaded process can exceed 100%. The small charts are individually scaled to recent samples. Each live session starts with empty charts.
- Ctrl+K opens quick actions. Press / to search within the current view. Freeze view holds the dashboard while the collector continues. Select a finding to update its review state. Export filtered rows or an individual case as JSON.
- Network shows established TCP sessions with visible owners at the last poll. Events, Files and Alerts show stored history, including imported records. Files shows the latest 200 file records. For file integrity monitoring set --watch as below. File hashes are stored, never file contents.
- Click your initials to see sensor details and limitations. No sign-up, cloud service or API key. The UI uses locally bundled Manrope and IBM Plex Mono under their included licenses.

## Monitor your own machine

Arch Linux with the system Python

```sh
sudo pacman -S --needed python-psutil
python argus.py live
```

Or install in a virtual environment on Linux

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python argus.py live
```

Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe argus.py live
```

Run as your normal user. Start on Events if there are no alerts. To try file monitoring on Linux, create a small text file and run

```sh
echo first > example-watch.txt
python argus.py live --watch example-watch.txt --interval 2
```

Once the first sample arrives, edit and save that file in your editor. Check A104 for old and new SHA-256 digests. Repeat --watch for additional small, trusted regular files. Each run establishes a fresh baseline. Unreadable or missing files have explicit status values. Files are read in full each poll. Avoid large files and special devices.

## Bring Windows Sysmon evidence to Arch

On a Windows lab machine with Sysmon already logging, run the included PowerShell exporter with permission to read its Operational log. Use a new output filename as existing output will be overwritten.

```powershell
.\export-sysmon.ps1 -Limit 5000 -OutputFile lab.jsonl
```

Transfer lab.jsonl privately to your investigation machine. From the ARGUS directory run

```sh
python argus.py import lab.jsonl
python argus.py review
```

Import expects one flattened UTF-8 JSON record per line, not binary EVTX. Event IDs 1, 3 (TCP), 5, 11 and 22 map to start, TCP, exit, file creation and DNS. Collection depends on Sysmon settings. Missing events cannot be inferred. Identical normalized rows are ignored on reimport. The exporter omits command lines, file contents and environment variables. Windows capture and PowerShell export need validation on Windows.

## How it works

1. collector.py samples visible processes and established TCP peers every two seconds. It records first observations and changes. Live identity uses hostname, PID and creation time. Sysmon uses hostname and ProcessGuid.
2. engine.py stores normalized events in SQLite WAL mode and evaluates rules.json. Late process records trigger re-evaluation of their connections. A105 links A101 to a public peer within 120 seconds, including both evidence IDs. Rules match simple metadata. An alert is an investigation lead, never a verdict. ATT&CK labels describe the shell behavior.
3. argus.py serves a loopback-only dashboard. GET /data?q= filters recent records. GET /case?id= uses an event ID. GET /report?id= downloads the process case. The UI updates triage state via POST /state. ui.js polls every two seconds. Counts cover the entire database. Lists show the latest 200 matches. The timeline covers the selected process instance. Multiple alerts may share one event.
4. Run `python -m unittest -v` after installing dependencies. Keep identifiers unique when editing rules and restart to load changes. Existing findings retain their saved text. Use a fresh --data directory when testing new rules.

## Operational boundaries

- Use on a trusted single-user computer only. No user authentication or encryption at rest. Do not publish or tunnel the port. Local programs may access telemetry. Paths, DNS names, hosts, IPs and reports can contain private information. Review exports before sharing.
- Default storage uses ~/.argus/events.sqlite plus SQLite sidecars. Use --data DIRECTORY on each command for a different location. Data persists until manually archived or removed. Stop ARGUS before moving the entire data directory. There is no automatic retention limit. Use one live collector per data directory.
- Polling can miss short processes and connections. Process start timestamps represent actual creation times, including processes already running at launch. Gone means no longer visible. Permissions can limit visibility silently. A public peer does not establish connection direction. A restart can observe existing sockets again. Live DNS and general file creation require imported Sysmon data.
- This is an investigative prototype. No blocking, quarantine, remote agents, kernel driver or tamper protection. Live and review are separate server modes. No external telemetry is sent.
