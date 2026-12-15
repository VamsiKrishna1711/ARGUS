"use strict";
const $ = (id) => document.getElementById(id);
const esc = (x) =>
  String(x ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
const icons = {
  book: "M5 3h14v18l-7-5-7 5Z",
  search: "M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0M16 16l6 6",
  wave: "M2 12h5l3-9 4 18 3-9h5",
  pause: "M8 5v14M16 5v14",
  play: "M6 4l13 8-13 8Z",
  settings: "M3 7h8m4 0h6M3 17h3m4 0h11M11 5h4v4h-4zM6 15h4v4H6z",
  download: "M12 2v13m-5-5 5 5 5-5M4 16v5h16v-5",
  x: "M5 5l14 14M19 5 5 19",
  chip: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3",
  ram: "M2 6h20v11H2zM6 10v3m4-3v3m4-3v3m4-3v3M5 17v2m5-2v2m5-2v2m4-2v2",
  net: "M9 3h6v6H9zM3 16h6v5H3zM15 16h6v5h-6zM12 9v4M6 16v-3h12v3",
  layers: "M2 7l10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  terminal: "M4 5l7 7-7 7m9 0h7",
  box: "M3 7l9-5 9 5v10l-9 5-9-5ZM3 7l9 5 9-5M12 12v10",
};
const icon = (k) =>
  '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="' +
  icons[k] +
  '"/></svg>';
document
  .querySelectorAll("[data-icon]")
  .forEach((i) => (i.outerHTML = icon(i.dataset.icon)));
const file = (x) => x.image.split(/[\\/]/).pop(),
  date = (t) => new Date(t * 1000).toLocaleString(),
  pct = (x) => (x == null ? "—" : x + "%"),
  size = (x) => (x == null ? "—" : (x / 1048576).toFixed(1) + " MiB");
let data,
  live,
  tab = "Processes",
  frozen = false,
  sort = 3,
  desc = true,
  rows = [],
  motion = localStorage.motion
    ? localStorage.motion === "on"
    : !matchMedia("(prefers-reduced-motion: reduce)").matches,
  caseID,
  seq = 0;
const tabs = ["Processes", "Network", "Alerts", "Events", "Files"];
const columns = [
  ["Process", "PID", "CPU", "Memory", "Parent PID", "Started"],
  ["Process", "PID", "Peer address", "Peer port", "Local port"],
  ["Finding", "Level", "State", "Process", "Time"],
  ["Process / file", "Event", "PID", "Host", "Time"],
  ["File", "Observation", "Host", "Time"],
];
async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw Error("Request failed " + r.status);
  return r.json();
}
function spark(key, color) {
  const points = (live?.history || [])
    .map((x) => x[key])
    .filter((x) => x != null);
  if (points.length < 2 || (key === "tcp" && !live.readable)) return "";
  let low = Math.min(...points),
    span = Math.max(1, Math.max(...points) - low);
  let path = points
    .map(
      (p, i) =>
        (i ? "L" : "M") +
        (i * 100) / (points.length - 1) +
        " " +
        (32 - (26 * (p - low)) / span),
    )
    .join(" ");
  return (
    '<svg class="chart" viewBox="0 0 100 44" preserveAspectRatio="none"><defs><linearGradient id="' +
    key +
    '" x2="0" y2="1"><stop stop-color="' +
    color +
    '" stop-opacity=".28"/><stop offset="1" stop-color="' +
    color +
    '" stop-opacity="0"/></linearGradient></defs><path d="' +
    path +
    ' L100 44 H0Z" fill="url(#' +
    key +
    ')"/><path d="' +
    path +
    '" fill="none" stroke="' +
    color +
    '" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>'
  );
}
const frames = [];
function scrub() {
  $("scrub").hidden = frames.length < 2;
  $("track").max = String(Math.max(0, frames.length - 1));
  $("track").value = String(frames.indexOf(data));
  $("stamp").textContent = live
    ? new Date(live.ts * 1000).toLocaleTimeString()
    : "";
  $("now").disabled = !frozen;
}
$("track").oninput = () => {
  const sample = frames[+$("track").value];
  if (!sample) return;
  if (!frozen) $("freeze").click();
  data = sample;
  render();
};
$("now").onclick = () => {
  if (frozen) $("freeze").click();
};
async function journal() {
  const token = ++seq;
  try {
    const notes = await api("/notes");
    if (token !== seq) return;
    drawer(
      "PRIVATE · LOCAL DATABASE",
      "<h2>Casebook</h2><p>Open a saved event to see its complete history.</p>" +
        (notes
          .map(
            (n) =>
              '<button class="link note" data-id="' +
              n.id +
              '"><b>' +
              esc(file(n)) +
              " · #" +
              n.id +
              "</b><small>" +
              esc(date(n.updated)) +
              "</small><span>" +
              esc(n.note) +
              "</span></button>",
          )
          .join("") ||
          "<p>Select a row and save a note to start your casebook.</p>"),
    );
  } catch {
    $("notice").textContent = "Casebook unavailable.";
  }
}
$("journal").onclick = journal;
function status() {
  const stale =
    live && Date.now() / 1000 - live.ts > Math.max(10, live.interval * 3);
  const state = frozen
    ? "Frozen"
    : data.mode === "review"
      ? "History"
      : data.health.error
        ? "Sensor error"
        : !live
          ? "Connecting"
          : stale
            ? "Stale"
            : "Live";
  $("badge").textContent = state;
  $("badge").className = state === "Live" ? "good" : "";
  $("clock").textContent = live
    ? new Date(live.ts * 1000).toLocaleTimeString() +
      " · " +
      live.interval +
      "s interval"
    : "";
  $("notice").textContent =
    data.mode === "review"
      ? "Historical data only. Run python argus.py for live capture."
      : data.health.error ||
        (stale && !frozen
          ? "Sensor overdue. Showing the last sample."
          : live && !live.readable
            ? live.tcp
            : "");
}
function render() {
  live = data.live;
  scrub();
  status();
  $("device").textContent = live?.host || "Local endpoint";
  $("account").textContent = (live?.user || "ME").slice(0, 2).toUpperCase();
  $("summary").textContent = live
    ? live.system +
      "　/　" +
      data.stats.active +
      " active alert" +
      (data.stats.active === 1 ? "" : "s")
    : data.mode === "review"
      ? data.stats.events + " recorded events"
      : "Waiting for local telemetry…";
  $("metrics").innerHTML = [
    ["layers", "Processes", live?.processes.length, "procs", "#95a8ff"],
    ["chip", "CPU usage", pct(live?.cpu), "cpu", "#b690ff"],
    ["ram", "Memory", pct(live?.ram), "ram", "#67dddc"],
    [
      "net",
      "TCP sessions",
      live?.readable ? live.network.length : "—",
      "tcp",
      "#89baff",
    ],
  ]
    .map(
      ([ico, label, n, key, color], i) =>
        '<button class="metric" data-metric="' +
        i +
        '"><div class="line">' +
        icon(ico) +
        label +
        "</div><strong>" +
        (n ?? "—") +
        "</strong>" +
        spark(key, color) +
        "</button>",
    )
    .join("");
  const counts = [
    live?.processes.length,
    live?.readable ? live.network.length : null,
    data.stats.active,
    data.stats.events,
    Object.keys(live?.watches || {}).length,
  ];
  $("nav").innerHTML = tabs
    .map(
      (t, i) =>
        '<button data-tab="' +
        t +
        '" class="' +
        (t === tab ? "active" : "") +
        '">' +
        t +
        (counts[i] != null ? "<b>" + counts[i] + "</b>" : "") +
        "</button>",
    )
    .join("");
  drawTable();
}
function setTab(t, index = 0, reverse = false) {
  tab = t;
  sort = index;
  desc = reverse;
  $("query").value = "";
  $("table").scrollTop = 0;
  render();
  $("nav")
    .querySelector(".active")
    .scrollIntoView({ block: "nearest", inline: "nearest" });
}
function drawTable() {
  if (!data) return;
  const focusID = document.activeElement?.dataset.id;
  let i = tabs.indexOf(tab),
    q = $("query").value.trim().toLowerCase();
  let events = data.events;
  const source = [
    live?.processes || [],
    live?.network || [],
    data.alerts,
    events,
    data.files,
  ][i];
  rows = source
    .filter(
      (x) => !q || JSON.stringify(Object.values(x)).toLowerCase().includes(q),
    )
    .map((x) => ({
      x,
      cells: [
        [file(x), x.pid, x.cpu, x.rss, x.ppid, x.born],
        [file(x), x.pid, x.peer, x.port, x.local],
        [x.title, x.level, x.state, file(x), x.ts],
        [file(x), x.kind, x.pid, x.host, x.ts],
        [file(x), x.kind, x.host, x.ts],
      ][i],
    }));
  rows.sort((a, b) => {
    let x = a.cells[sort],
      y = b.cells[sort];
    return x == null
      ? 1
      : y == null
        ? -1
        : (desc ? -1 : 1) *
          (typeof x === "number" ? x - y : x.localeCompare(y));
  });
  const header = columns[i]
    .map(
      (title, j) =>
        '<th><button data-sort="' +
        j +
        '">' +
        title +
        (sort === j ? (desc ? " ↓" : " ↑") : "") +
        "</button></th>",
    )
    .join("");
  const body = rows
    .map(
      ({ x, cells }) =>
        '<tr tabindex="0" data-id="' +
        (x.event || x.id) +
        '">' +
        cells
          .map((v, j) => {
            let fmt =
              (i === 0 && j === 5) || (i >= 2 && j === cells.length - 1)
                ? date(v)
                : i === 0 && j === 3
                  ? size(v)
                  : i === 0 && j === 2
                    ? pct(v)
                    : v;
            return (
              '<td class="' +
              (i === 2 && j === 1 ? x.level : "") +
              '">' +
              (!j
                ? '<span class="tile c' +
                  ((file(x).charCodeAt(0) || 0) % 4) +
                  '">' +
                  icon(
                    ["box", "terminal", "layers", "chip"][
                      (file(x).charCodeAt(0) || 0) % 4
                    ],
                  ) +
                  "</span>"
                : "") +
              esc(fmt) +
              "</td>"
            );
          })
          .join("") +
        "</tr>",
    )
    .join("");
  $("table").innerHTML =
    "<table><thead><tr>" +
    header +
    "</tr></thead><tbody>" +
    body +
    "</tbody></table>" +
    (body
      ? ""
      : '<div class="empty">' +
        (q
          ? "No matches in this view."
          : !live && i < 2
            ? "No live sample available."
            : [
                "Waiting for processes…",
                live?.readable
                  ? "No established TCP connections with visible owners."
                  : "TCP information unavailable.",
                "No findings recorded.",
                "No events recorded.",
                "Start ARGUS with --watch followed by a file path to track changes.",
              ][i]) +
        "</div>");
  $("foot").textContent =
    rows.length +
    " rows　/　" +
    (i < 2
      ? "Current sample · " + (live?.skipped || 0) + " processes skipped"
      : i === 2
        ? "Latest 200 findings · Count shows active alerts"
        : i === 4
          ? "Latest 200 file records · Count shows watched paths"
          : "Latest 200 events") +
    "　/　Local time";
  if (focusID)
    $("table")
      .querySelector('[data-id="' + focusID + '"]')
      ?.focus({ preventScroll: true });
  $("save").disabled = !rows.length;
}
function drawer(label, html) {
  $("label").textContent = label;
  $("body").innerHTML = html;
  if (!$("drawer").open) $("drawer").showModal();
  $("drawer").scrollTop = 0;
}
function details() {
  seq++;
  drawer(
    "SENSOR DETAILS",
    "<h2>" +
      esc(live?.host || "Local storage") +
      "</h2><p>" +
      esc(live?.system) +
      "</p>" +
      Object.entries({
        "Local account": live?.user,
        "Last sample": live ? date(live.ts) : "—",
        "Skipped processes": live?.skipped,
        "TCP visibility": live?.tcp,
        "Installed memory": size(live?.total),
        "Recorded events": data?.stats.events,
        "Watched files": Object.keys(live?.watches || {}).length,
      })
        .map(
          ([a, b]) =>
            '<div class="item split">' +
            a +
            "<small>" +
            esc(b ?? "—") +
            "</small></div>",
        )
        .join("") +
      "<h3>Process field</h3><p>Each bright point is a visible process. Larger points use more resident memory. The flowing background is decorative. Charts show the last 120 samples on individual scales.</p><p>CPU per process can exceed 100% across cores. Sampling may miss short activity. Other users’ connections may be hidden.</p><h3>Privacy</h3><p>All data stays on this computer unless you share an export. Freezing the view leaves collection running. Stop the sensor with Ctrl+C in the terminal.</p>",
  );
}
async function inspect(id) {
  let token = ++seq;
  caseID = id;
  try {
    const c = await api("/case?id=" + id);
    if (token !== seq) return;
    const x = c.selected,
      p = live?.processes.find((a) => a.uid === x.uid && x.host === live.host);
    const link = (e) =>
      '<button class="link" data-id="' +
      e.id +
      '">' +
      esc(file(e)) +
      " <small>PID " +
      e.pid +
      " ↗</small></button>";
    drawer(
      "INVESTIGATION　/　#" + id,
      "<h2>" +
        esc(file(x)) +
        "</h2><code>" +
        esc(x.image) +
        "</code><p>" +
        esc(x.host) +
        " · " +
        esc(x.source) +
        " · PID " +
        x.pid +
        "</p>" +
        (p
          ? '<p class="good">In sample · ' +
            pct(p.cpu) +
            " CPU · " +
            size(p.rss) +
            " RSS</p>"
          : "") +
        '<a href="/report?id=' +
        id +
        '">' +
        icon("download") +
        " Export evidence</a>" +
        (frozen
          ? "<p>Viewing a saved sample. The case history includes all records through now.</p>"
          : "") +
        '<details class="memo" ' +
        (c.note ? "open" : "") +
        "><summary>Case note · #" +
        id +
        '</summary><textarea id="memo" maxlength="3000" placeholder="What did you observe?">' +
        esc(c.note) +
        '</textarea><div class="split"><button id="record">Save note</button><small id="saved">Included in evidence export</small></div></details>' +
        (p && live.network.some((n) => n.id === p.id)
          ? "<h3>TCP peers in this sample</h3>" +
            live.network
              .filter((n) => n.id === p.id)
              .map(
                (n) => "<code>" + esc(n.peer) + " · port " + n.port + "</code>",
              )
              .join("")
          : "") +
        (c.ancestors.length
          ? "<h3>Ancestors</h3>" + c.ancestors.map(link).join("")
          : "") +
        (c.children.length
          ? "<h3>Observed children</h3>" + c.children.map(link).join("")
          : "") +
        "<h3>Findings · " +
        c.findings.length +
        "</h3>" +
        c.findings
          .map(
            (a) =>
              '<div class="item"><div class="split"><small class="' +
              a.level +
              '">' +
              a.rule +
              " · " +
              a.level +
              " " +
              esc(a.technique) +
              '</small><select aria-label="Alert state" data-alert="' +
              a.id +
              '">' +
              ["Open", "Reviewing", "Closed"]
                .map(
                  (s) =>
                    "<option " +
                    (a.state === s ? "selected" : "") +
                    ">" +
                    s +
                    "</option>",
                )
                .join("") +
              "</select></div><b>" +
              esc(a.title) +
              "</b><p>" +
              esc(a.review) +
              "</p><small>Evidence " +
              (a.prior ? "#" + a.prior + " + " : "") +
              "#" +
              a.event +
              "</small></div>",
          )
          .join("") +
        "<h3>Timeline</h3>" +
        c.timeline
          .map(
            (e) =>
              '<div class="item"><div class="split"><b>' +
              esc(e.kind) +
              " #" +
              e.id +
              "</b><small>" +
              date(e.ts) +
              "</small></div><code>" +
              Object.entries(JSON.parse(e.detail))
                .map(([k, v]) => esc(k) + " = " + esc(v))
                .join("\n") +
              "</code></div>",
          )
          .join(""),
    );
  } catch (e) {
    $("notice").textContent = e.message;
  }
}
let pending = false;
async function refresh() {
  if (frozen || pending) return;
  pending = true;
  try {
    let d = await api("/data");
    if (frozen) return;
    if (!data && d.mode === "review") {
      tab = "Events";
      sort = 4;
    }
    if (d.live && frames.at(-1)?.live.ts !== d.live.ts) {
      frames.push(d);
      if (frames.length > 60) frames.shift();
    } else if (d.live) frames[frames.length - 1] = d;
    data = d;
    render();
  } catch (e) {
    $("badge").textContent = "Disconnected";
    $("badge").className = "";
    $("notice").textContent =
      "Local sensor unavailable. Check the terminal. Displaying the last available view.";
  } finally {
    pending = false;
  }
}
$("freeze").onclick = () => {
  frozen = !frozen;
  $("freeze").innerHTML =
    icon(frozen ? "play" : "pause") +
    (frozen ? " Resume view" : " Freeze view");
  if (data) {
    status();
    scrub();
  }
  if (!frozen) refresh();
};
$("details").onclick = $("account").onclick = details;
$("motion").onclick = () => {
  motion = !motion;
  localStorage.motion = motion ? "on" : "off";
  $("motion").setAttribute("aria-pressed", motion);
};
$("query").oninput = drawTable;
$("save").onclick = () => {
  const url = URL.createObjectURL(
    new Blob(
      [
        JSON.stringify(
          rows.map((r) => r.x),
          null,
          2,
        ),
      ],
      { type: "application/json" },
    ),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = "argus-" + tab.toLowerCase() + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
};
document.onchange = async (e) => {
  const el = e.target;
  if (!el.dataset.alert) return;
  try {
    await api("/state?id=" + el.dataset.alert + "&state=" + el.value, {
      method: "POST",
      headers: { "X-Argus": "1" },
    });
    if (frozen) {
      let a = data.alerts.find((x) => x.id === +el.dataset.alert);
      if (a) {
        data.stats.active +=
          Number(a.state === "Closed") - Number(el.value === "Closed");
        a.state = el.value;
        render();
      }
    } else refresh();
  } catch {
    alert("Could not update alert.");
    inspect(caseID);
  }
};
function choices() {
  const actions = [
    ...tabs.map((t, i) => [
      "Show " + t,
      () => setTab(t, [3, 0, 4, 4, 3][i], i !== 1),
    ]),
    ["Open casebook", journal],
    ["Sensor details", details],
    ["Toggle motion", () => $("motion").click()],
    [frozen ? "Resume view" : "Freeze view", () => $("freeze").click()],
    ["Export visible rows", () => $("save").click()],
  ];
  $("choices").replaceChildren();
  for (let [s, fn] of actions)
    if (s.toLowerCase().includes($("command").value.toLowerCase())) {
      let b = document.createElement("button");
      b.textContent = s;
      b.onclick = () => {
        $("palette").close();
        if (data) fn();
      };
      $("choices").append(b);
    }
}
$("cmd").onclick = () => {
  $("command").value = "";
  choices();
  $("palette").showModal();
  $("command").focus();
};
$("command").oninput = choices;
document.onclick = (e) => {
  const a = e.target.closest("button,tr[data-id],dialog");
  if (!a) return;
  if (e.target === a && a.tagName === "DIALOG") {
    let r = a.getBoundingClientRect();
    if (
      e.clientX < r.left ||
      e.clientY < r.top ||
      e.clientX > r.right ||
      e.clientY > r.bottom
    )
      a.close();
  }
  if (a.classList.contains("close")) $("drawer").close();
  const d = a.dataset;
  if (a.id === "record") {
    const saved = $("saved");
    api("/notes", {
      method: "POST",
      headers: { "X-Argus": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ id: caseID, note: $("memo").value }),
    })
      .then(
        () =>
          (saved.textContent = $("memo")?.value.trim()
            ? "Saved locally"
            : "Note cleared"),
      )
      .catch(() => (saved.textContent = "Save failed"));
  }
  if (d.id) inspect(+d.id);
  if (d.tab)
    setTab(d.tab, [3, 0, 4, 4, 3][tabs.indexOf(d.tab)], d.tab !== "Network");
  if (d.sort) {
    desc = sort === +d.sort ? !desc : true;
    sort = +d.sort;
    drawTable();
  }
  if (d.metric) {
    let i = +d.metric;
    setTab(
      i === 3 ? "Network" : "Processes",
      [0, 2, 3, 0][i],
      i === 1 || i === 2,
    );
  }
};
document.onkeydown = (e) => {
  if (e.key === "Enter" && e.target === $("command"))
    $("choices").firstChild?.click();
  if (e.key === "Enter" && e.target.matches("tr[data-id]")) e.target.click();
  if (document.querySelector("dialog[open]")) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    $("cmd").click();
  }
  if (e.key === "/" && e.target !== $("query")) {
    e.preventDefault();
    $("query").focus();
  }
};
refresh();
setInterval(refresh, 2000);
const canvas = $("field"),
  ctx = canvas.getContext("2d");
let cursor = null,
  hit,
  frame = 0,
  phase = 0,
  dirty = true;
const wave = (u, v, t) =>
  0.52 +
  0.23 * Math.sin(u * 6.6 + v * 3 + t) +
  0.1 * Math.cos(u * 12.5 - v * 4.1 + t * 0.8) +
  v * 0.29;
function paint(now) {
  requestAnimationFrame(paint);
  if (document.hidden || now - frame < 42) return;
  if (
    (!motion || frozen) &&
    !dirty &&
    canvas.dataset.sample === String(live?.ts)
  )
    return;
  dirty = false;
  canvas.dataset.sample = live?.ts;
  if (motion && !frozen) phase += Math.min(now - frame, 100) * 0.00027;
  frame = now;
  let w = canvas.clientWidth,
    h = canvas.clientHeight,
    r = Math.min(2, devicePixelRatio);
  if (
    canvas.width !== Math.round(w * r) ||
    canvas.height !== Math.round(h * r)
  ) {
    canvas.width = w * r;
    canvas.height = h * r;
  }
  ctx.setTransform(r, 0, 0, r, 0, 0);
  ctx.clearRect(0, 0, w, h);
  let start = innerWidth <= 730 ? 0 : w * 0.32,
    span = w - start;
  const warp = (x, y) =>
    cursor
      ? Math.exp(-((x - cursor.x) ** 2 + (y - cursor.y) ** 2) / 10000) * 24
      : 0;
  const grad = ctx.createLinearGradient(start, 0, w, 0);
  for (let [s, c] of [
    [0, "#526eff00"],
    [0.19, "#6462ff"],
    [0.43, "#a480ff"],
    [0.7, "#537dff"],
    [0.86, "#65ddff"],
    [1, "#5daaff00"],
  ])
    grad.addColorStop(s, c);
  ctx.globalCompositeOperation = "lighter";
  ctx.fillStyle = ctx.strokeStyle = grad;
  for (let j = 0; j < 61; j++) {
    let v = j / 60 - 0.5;
    ctx.beginPath();
    for (let k = 0; k <= 160; k++) {
      let u = k / 160,
        x = start + span * u,
        y = h * wave(u, v, phase);
      y -= warp(x, y);
      ctx.lineTo(x, y);
      if ((k + j) % 3 === 0) {
        ctx.globalAlpha = 0.46;
        ctx.fillRect(x, y, 1.25, 1.25);
      }
    }
    ctx.globalAlpha = 0.14 + 0.12 * Math.cos(v * 9);
    ctx.lineWidth = 0.75;
    ctx.stroke();
  }
  ctx.globalAlpha = 1;
  hit = null;
  let best = 225;
  for (let p of live?.processes || []) {
    let u = 0.15 + 0.79 * ((p.pid * 0.61803398875) % 1),
      v = ((p.pid * 0.41421356) % 1) - 0.5;
    let x = start + span * u,
      y = h * wave(u, v, phase);
    y -= warp(x, y);
    const rad = 1.8 + Math.min(4, Math.sqrt(p.rss / 1048576) / 6);
    let glow = ctx.createRadialGradient(x, y, 0, x, y, rad * 4);
    glow.addColorStop(0, "#719affaa");
    glow.addColorStop(1, "#496fff00");
    ctx.fillStyle = glow;
    ctx.fillRect(x - rad * 4, y - rad * 4, rad * 8, rad * 8);
    ctx.fillStyle = "#afcaff";
    ctx.beginPath();
    ctx.arc(x, y, rad, 0, Math.PI * 2);
    ctx.fill();
    let dist = cursor ? (x - cursor.x) ** 2 + (y - cursor.y) ** 2 : Infinity;
    if (dist < best) {
      hit = p;
      best = dist;
    }
  }
  ctx.globalCompositeOperation = "source-over";
  canvas.style.cursor = hit ? "pointer" : "default";
  $("caption").textContent = hit
    ? file(hit) + "　PID " + hit.pid + "　↗"
    : live
      ? "Process field　/　Hover to inspect"
      : "";
}
canvas.onpointerdown = (e) => {
  cursor = { x: e.offsetX, y: e.offsetY };
  dirty = true;
};
canvas.onpointermove = (e) => {
  cursor = { x: e.offsetX, y: e.offsetY };
  dirty = true;
};
canvas.onpointerleave = () => {
  cursor = null;
  dirty = true;
};
canvas.onclick = () => {
  if (hit) inspect(hit.id);
};
window.onresize = () => (dirty = true);
requestAnimationFrame(paint);
