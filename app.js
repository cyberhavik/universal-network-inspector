"use strict";
const $ = (s) => document.querySelector(s);
const token = location.hash.slice(1) || sessionStorage.keyValue;
if (token) sessionStorage.keyValue = token;
history.replaceState(null, "", "/");
const views = {
  Overview: [
    "inet",
    "Network overview",
    "Connected peers, open services and traffic on this host. Select a card to explore.",
    "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  ],
  Diagnostics: [
    "diagnose",
    "Host diagnostics",
    "Local configuration checks. No test packets are sent.",
    "M2 12h5l3-9 4 18 3-9h5",
  ],
  "Docker checks": [
    "dockercheck",
    "Docker diagnostics",
    "Host prerequisites for bridge egress. Container connectivity is unverified.",
    "M3 4h18v16H3zM7 12l3 3 7-7",
  ],
  Security: [
    "security",
    "Security indicators",
    "Review listening services and visibility gaps. These findings do not establish compromise.",
    "M12 2 2 21h20zM12 9v4m0 4v.5",
  ],
  Topology: [
    "topology",
    "Network topology",
    "Select a relationship to inspect it. Links represent socket associations and default routes, not packet traces.",
    "M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4M5 16v-4h14v4",
  ],
  Connections: [
    "inet",
    "Connections",
    "Select a connection to see its executable, account and parent. TIME_WAIT means the socket has closed. A prior match is historical evidence only.",
    "M3 7h18l-5-5M21 17H3l5 5",
  ],
  DNS: [
    "dns",
    "DNS",
    "Resolver configuration and visible sockets using port 53. No query history is collected.",
    "M2 12h20M12 2a10 10 0 1 0 .01 0M12 2q-9 10 0 20q9-10 0-20",
  ],
  Ports: [
    "inet",
    "Listening ports",
    "TCP listeners and bound UDP sockets. A local bind does not establish external reachability.",
    "M6 3v6m12-6v6M4 9h16v3a8 8 0 0 1-16 0zM12 20v3",
  ],
  Sockets: [
    "unix",
    "Unix sockets",
    "Local interprocess communication, including unnamed sockets.",
    "M8 3H3v18h5M16 3h5v18h-5M8 12h8m-4-4 4 4-4 4",
  ],
  Interfaces: [
    "interfaces",
    "Interfaces",
    "Addresses, link state and maximum transmission unit.",
    "M2 4h20v12H2zM7 21h10m-5-5v5M6 8h4",
  ],
  Routes: [
    "routes",
    "Routing tables",
    "IPv4 and IPv6 routes across all tables in the current network namespace.",
    "M5 21V3m0 5h13l-4-4m4 4-4 4M5 16h15",
  ],
  Namespaces: [
    "namespaces",
    "Network namespaces",
    "Namespaces visible to the current user. Socket inspection stays in the current namespace.",
    "M2 3h8v8H2zM14 13h8v8h-8zM6 11v6h8",
  ],
  Firewall: [
    "firewall",
    "Firewall rules",
    "Compare live and saved policies. Select a source to filter or check its status. Refreshes every 30 seconds.",
    "M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6",
  ],
  VPNs: [
    "vpn",
    "VPNs",
    "Active NetworkManager VPN, WireGuard and tunnel profiles. Unmanaged tunnels may be absent.",
    "M5 10h14v12H5zM8 10V6a4 4 0 0 1 8 0v4M12 15v3",
  ],
  "Container sockets": [
    "workloads",
    "Container sockets",
    "Visible TCP and UDP owners across container network namespaces. Docker names require access to the local daemon. Empty results can reflect limited permissions.",
    "M4 6l8-4 8 4v12l-8 4-8-4zM4 6l8 5 8-5M12 11v11M3 12h5m8 0h5",
  ],
  Containers: [
    "containers",
    "Container networks",
    "Networks and attached containers reported by the local Docker daemon.",
    "M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10",
  ],
};
let view = "Overview",
  rows = [],
  page = 0,
  sort = "",
  dir = 1,
  paused = false,
  version = 0,
  busy = false,
  samples = [],
  at = 0;
const colors = ["#589cff", "#26d4b8", "#b194ff", "#768cae"];
const el = (tag, value) => {
  const n = document.createElement(tag);
  n.textContent = value;
  return n;
};
for (const [name, v] of Object.entries(views)) {
  if (name === "Overview" || name === "Firewall")
    $("nav").append(
      el("label", name === "Overview" ? "MONITOR" : "INFRASTRUCTURE"),
    );
  const b = el("button", name);
  b.insertAdjacentHTML(
    "afterbegin",
    '<svg viewBox="0 0 24 24"><path d="' + v[3] + '"/></svg>',
  );
  b.onclick = () => openView(name);
  $("nav").append(b);
}
function openView(name) {
  pendingFilter = "";
  view = name;
  version++;
  busy = false;
  page = 0;
  sort = "";
  rows = [];
  at = 0;
  $("nav")
    .querySelectorAll("button")
    .forEach((b) => b.classList.toggle("active", b.textContent === name));
  $("#crumb").textContent = name;
  $("#title").textContent = views[name][1];
  $("#subtitle").textContent = views[name][2];
  $("#overview").hidden = name !== "Overview";
  $("#heading").textContent =
    name === "Overview" ? "Current connections" : views[name][1];
  $("#search").value = "";
  $("#filter").replaceChildren();
  $("#ownerFilter").value = "";
  $("#ownerFilter").hidden = ![
    "Overview",
    "Connections",
    "Ports",
    "Sockets",
    "Container sockets",
  ].includes(name);
  $("#search").placeholder = $("#ownerFilter").hidden
    ? "Search records…"
    : "Process, PID, service, IP…";
  $("#backend").replaceChildren();
  $("#backend").hidden = true;
  $("#coverage").hidden = true;
  $("#fwSummary").hidden = $("#fwSource").hidden = $("#fwMode").hidden = true;
  $("#fwMode").value = "entries";
  firewall = null;
  $(".sheet").classList.toggle("rules", view === "Firewall");
  $("#error").hidden = true;
  $("#cards").replaceChildren();
  $("#legend").replaceChildren();
  $("#states").replaceChildren();
  for (const c of document.querySelectorAll("canvas"))
    c.getContext("2d").clearRect(0, 0, c.width, c.height);
  render();
  refresh();
}
async function get(source) {
  const r = await fetch("/api/" + source, {
    headers: { Authorization: "Bearer " + token },
    signal: AbortSignal.timeout(40000),
  });
  if (r.status === 401)
    throw Error(
      "Session key missing or expired. Use the private link printed by the launcher.",
    );
  if (!r.ok) throw Error("Collector unavailable");
  const result = await r.json();
  if (result.error) throw Error(result.error);
  return result;
}
const connected = (r) => r.Remote !== "—",
  bound = (r) => ["LISTEN", "BOUND"].includes(r.State);
let firewall = null;
function renderFirewallSources(data) {
  firewall = firewallSnapshot(data);
  const { sources, raw, entries } = firewall;
  const backend = $("#backend"),
    previous = backend.value,
    summary = $("#coverage");
  backend.hidden =
    summary.hidden =
    $("#fwMode").hidden =
    $("#fwSummary").hidden =
      false;
  backend.replaceChildren(new Option("All backends", ""));
  summary.replaceChildren();
  const counts = new Map();
  for (const [name, s] of sources) {
    counts.set(s.state, (counts.get(s.state) || 0) + 1);
    backend.add(new Option(name, name));
    const button = el("button", name);
    button.append(
      el(
        "small",
        s.state === "Observed"
          ? s.entries + " entries · " + s.lines + " lines"
          : s.state,
      ),
    );
    button.className = s.state === "Not installed" ? "absent" : s.state;
    button.title = s.message || "Filter by " + name;
    button.onclick = () => {
      backend.value = backend.value === name ? "" : name;
      $("#search").value = "";
      page = 0;
      render();
    };
    summary.append(button);
  }
  backend.value = sources.has(previous) ? previous : "";
  $("#fwSummary").textContent = [
    entries.length.toLocaleString() + " policy entries",
    raw.length.toLocaleString() + " raw lines",
    ...[...counts].map(
      ([key, n]) =>
        n + " " + (key === "Observed" ? "with output" : key.toLowerCase()),
    ),
  ].join(" · ");
}
$("#fwMode").onchange = () => {
  if (!firewall) return;
  rows = firewall[$("#fwMode").value];
  sort = "";
  page = 0;
  render();
};

async function refresh() {
  if (busy) return;
  busy = true;
  const id = version;
  $("#health").textContent = "Updating…";
  try {
    const result = await get(views[view][0]);
    if (id !== version) return;
    if (result.host) {
      $("#hostname").textContent = result.host;
      $("#serverName").textContent = result.host;
    }
    if (typeof result.elevated === "boolean") {
      $("#access").textContent = result.elevated
        ? "Admin collectors · Read only"
        : "Limited access · Read only";
      $("#stop").hidden = false;
    }
    const data = result.data;
    let next = data,
      warning = "";
    if (view === "Firewall") {
      renderFirewallSources(data);
      next = firewall[$("#fwMode").value];
    }

    if (view === "Overview" || view === "Connections")
      next = data.filter(connected);
    if (view === "Ports") next = data.filter(bound);
    if (view === "DNS") {
      next = data.map((r) => ({
        Type: r.Directive,
        Value: r.Value,
        Source: r.Source,
      }));
      try {
        const inet = await get("inet");
        next.push(
          ...inet.data
            .filter((r) => [r.Local, r.Remote].some((v) => v.endsWith(":53")))
            .map((r) => ({
              Type: r.Protocol,
              Value: r.Local + " → " + r.Remote,
              Source: r.Process + " · " + r.PID,
            })),
        );
      } catch (e) {
        warning = "DNS sockets unavailable. " + e.message;
      }
    }
    if (view === "Overview") {
      try {
        const t = await get("traffic");
        if (id !== version) return;
        if (!samples.length || t.data[0] > samples.at(-1)[0])
          samples.push(t.data);
        samples = samples.filter((s) => t.data[0] - s[0] <= 60);
      } catch (e) {
        warning = "Traffic unavailable. " + e.message;
        samples = [];
      }
      if (id !== version) return;
      const [links, alerts] = await Promise.allSettled([
        get("interfaces"),
        get("security"),
      ]);
      if (id !== version) return;
      dashboard(
        data,
        links.value?.data.length ?? "—",
        alerts.value?.data.length ?? "—",
      );
    }
    if (id !== version) return;
    if (next[0]?.Attribution && !sort) {
      const rank = { Live: 0, "Prior match": 1, Unresolved: 2, Closed: 3 };
      next.sort((a, b) => rank[a.Attribution] - rank[b.Attribution]);
    }
    rows = next;
    at = result.at;
    $("#error").hidden = !warning;
    $("#error").textContent = warning;
    $("#health").textContent =
      (paused ? "Paused · " : "Updated ") +
      new Date(at * 1000).toLocaleTimeString();
    const filter = $("#filter"),
      prev = filter.value;
    const key =
      view === "Firewall"
        ? null
        : ["State", "Type", "Driver", "Protocol", "Relationship"].find(
            (k) => rows[0]?.[k] != null,
          );
    filter.dataset.key = key || "";
    filter.hidden = !key;
    filter.replaceChildren(
      new Option("All " + (key === "State" ? "states" : "types"), ""),
    );
    if (key)
      for (const v of [...new Set(rows.map((r) => r[key]))].sort())
        filter.add(new Option(v, v));
    if (prev && ![...filter.options].some((o) => o.value === prev))
      filter.add(new Option(prev, prev));
    filter.value = prev;
    render();
  } catch (e) {
    if (id !== version) return;
    $("#health").textContent = "Unavailable";
    $("#error").hidden = false;
    $("#error").textContent =
      e.message +
      (at
        ? " · Showing last snapshot from " +
          new Date(at * 1000).toLocaleTimeString()
        : " · No snapshot available.");
    render();
  } finally {
    if (id === version) busy = false;
  }
}
function dashboard(data, links, alerts) {
  const counts = [
    data.filter((r) => r.State === "ESTABLISHED").length,
    data.filter((r) => r.State === "LISTEN").length,
    data.filter((r) => r.State === "BOUND").length,
  ];
  counts.push(data.length - counts.reduce((a, b) => a + b, 0));
  $("#cards").replaceChildren();
  for (const [label, value, target] of [
    ["Connections", data.filter(connected).length, "Connections"],
    ["Listening TCP", counts[1], "Ports"],
    ["Interfaces", links, "Interfaces"],
    ["Indicators", alerts, "Security"],
  ]) {
    const b = el("button", label);
    b.append(el("span", "↗"), el("strong", value));
    b.onclick = () => {
      openView(target);
      if (target === "Ports")
        pendingFilter = label === "Bound UDP" ? "BOUND" : "LISTEN";
    };
    $("#cards").append(b);
  }
  const ctx = $("#ring").getContext("2d");
  ctx.clearRect(0, 0, 150, 150);
  let angle = -Math.PI / 2;
  $("#states").replaceChildren();
  counts.forEach((n, i) => {
    const end = angle + (2 * Math.PI * n) / (data.length || 1);
    ctx.beginPath();
    ctx.arc(75, 75, 62, angle, end);
    ctx.strokeStyle = colors[i];
    ctx.lineWidth = 18;
    ctx.stroke();
    angle = end;
    const d = el("div", ["Established", "Listening", "Bound", "Other"][i]);
    const dot = el("i", "");
    dot.className = "c" + i;
    d.prepend(dot);
    d.append(el("b", n));
    $("#states").append(d);
  });
  ctx.textAlign = "center";
  ctx.fillStyle = "#edf4ff";
  ctx.font = "bold 25px sans-serif";
  ctx.fillText(data.length, 75, 76);
  ctx.font = "12px sans-serif";
  ctx.fillStyle = "#a8bad4";
  ctx.fillText("IP sockets", 75, 95);
  plot();
}
function rate(n) {
  return n >= 1048576
    ? (n / 1048576).toFixed(1) + " MB/s"
    : n >= 1024
      ? (n / 1024).toFixed(1) + " KB/s"
      : Math.round(n) + " B/s";
}
function plot() {
  const c = $("#plot"),
    w = c.clientWidth;
  if (!w) return;
  c.width = w * 2;
  c.height = 296;
  const ctx = c.getContext("2d");
  ctx.scale(2, 2);
  const values = samples.slice(1).map(([t, a, b], i) => {
    const [p, x, y] = samples[i];
    return [
      t,
      Math.max(0, a - x) / (t - p),
      Math.max(0, b - y) / (t - p),
      t - p,
    ];
  });
  const max = Math.max(1, ...values.flatMap((v) => v.slice(1, 3))) * 1.1;
  ctx.font = "10px sans-serif";
  ctx.fillStyle = "#9eb1cd";
  for (let i = 0; i <= 3; i++) {
    let y = 10 + i * 37;
    ctx.fillText(rate((max * (3 - i)) / 3), 0, y + 3);
    ctx.fillStyle = "#2a3a53";
    ctx.fillRect(68, y, w - 68, 1);
    ctx.fillStyle = "#9eb1cd";
  }
  ctx.fillText("−60s", 68, 142);
  ctx.fillText("−30s", w / 2 + 20, 142);
  ctx.fillText("Now", w - 23, 142);
  $("#legend").replaceChildren();
  if (!values.length) {
    $("#legend").textContent = "Waiting for traffic samples…";
    return;
  }
  for (let j = 1; j <= 2; j++) {
    const d = el(
      "span",
      (j === 1 ? "Received  " : "Sent  ") + rate(values.at(-1)[j]),
    );
    const dot = el("i", "");
    dot.className = "c" + (j - 1);
    d.prepend(dot);
    $("#legend").append(d);
    ctx.strokeStyle = colors[j - 1];
    ctx.lineWidth = 2;
    ctx.beginPath();
    values.forEach((v, i) => {
      const x = w - 2 - ((values.at(-1)[0] - v[0]) * (w - 70)) / 60,
        y = 121 - (111 * v[j]) / max;
      if (!i || v[3] > 8) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
      ctx.fillStyle = colors[j - 1];
      ctx.fillRect(x - 1.5, y - 1.5, 3, 3);
    });
    ctx.stroke();
  }
}
let pendingFilter = "";
function filtered() {
  const term = $("#search").value.trim().toLowerCase(),
    f = $("#filter");
  const group = $("#ownerFilter").value;
  const list = rows.filter(
    (r) =>
      (!group ||
        r.Attribution === group ||
        (group === "Containers" && r.Container && r.Container !== "—") ||
        (group === "Systemd units" &&
          r["Service / scope"] &&
          r["Service / scope"] !== "—")) &&
      (view !== "Firewall" ||
        !$("#backend").value ||
        r.Backend === $("#backend").value) &&
      (!f.value || r[f.dataset.key] === f.value) &&
      (/^pid:\d+$/.test(term)
        ? String(r.PID).split(", ").includes(term.slice(4))
        : Object.values(r).join(" ").toLowerCase().includes(term)),
  );
  if (sort)
    list.sort(
      (a, b) =>
        dir *
        String(a[sort]).localeCompare(String(b[sort]), undefined, {
          numeric: true,
        }),
    );
  return list;
}
function details(r) {
  const dl = $("dl");
  dl.replaceChildren();
  if (r.Attribution) {
    const note = el(
      "div",
      {
        Live: "UNI matched the socket inode to visible process file descriptors. A parent started or adopted the process. It may not use this socket.",
        Closed:
          "Linux retained the TCP endpoints after close. There is no current PID. UNI did not observe a previous owner for this tuple.",
        "Prior match":
          "An earlier sample matched both endpoints and the network namespace. Ports can be reused, so this is not proof of ownership.",
        Unresolved:
          "No matching process descriptor was visible. The process may have exited, permissions may be limited, or the kernel may own the socket.",
      }[r.Attribution],
    );
    note.className = "ownerNote";
    dl.append(note);
    if (r.Attribution === "Live") {
      for (const pid of String(r.PID)
        .split(", ")
        .filter((v) => /^\d+$/.test(v))) {
        const b = el("button", "Show PID " + pid + " in this view");
        b.onclick = () => {
          $("dialog").close();
          $("#search").value = "pid:" + pid;
          $("#filter").value = "";
          $("#ownerFilter").value = "";
          page = 0;
          render();
        };
        dl.append(b);
      }
    }
    if (r["Earlier owner"] !== "—") {
      dl.append(
        el("dt", "Previously observed"),
        el("dd", r["Earlier owner"]),
        el("dt", "Last seen"),
        el("dd", new Date(r["Last observed"] * 1000).toLocaleString()),
      );
    }
  }
  for (const [key, value] of Object.entries(r)) {
    if (key === "Earlier owner" || key === "Last observed") continue;
    let v = value;

    dl.append(el("dt", key), el("dd", v));
  }
  $("dialog").showModal();
}
function render() {
  if (pendingFilter && at) {
    if (![...$("#filter").options].some((o) => o.value === pendingFilter))
      $("#filter").add(new Option(pendingFilter, pendingFilter));
    $("#filter").value = pendingFilter;
    pendingFilter = "";
  }
  if (view === "Firewall") {
    const backend = $("#backend");
    const selected = firewall?.sources.get(backend.value);
    const info = $("#fwSource");
    info.hidden = !selected || selected.state === "Observed";
    info.textContent = info.hidden
      ? ""
      : selected.name + " · " + selected.state + " · " + selected.message;
    $("#heading").textContent =
      $("#fwMode").value === "raw" ? "Raw output" : "Policy entries";
    $("#note").textContent = "";
    Array.from($("#coverage").children).forEach((button, i) => {
      button.setAttribute(
        "aria-pressed",
        String(backend.selectedIndex === i + 1),
      );
    });
  }
  const edgePanel = $("#edges");
  edgePanel.hidden = view !== "Topology";
  edgePanel.replaceChildren();
  if (view === "Topology") {
    const edges = filtered().slice(page * 20, page * 20 + 5);
    for (const edge of edges) {
      const row = el("button", "");
      row.append(
        el("strong", edge.From),
        el("small", edge.Relationship),
        el("strong", edge.To === "—" ? edge["Local endpoint"] : edge.To),
      );
      row.onclick = () => details(edge);
      edgePanel.append(row);
    }
  }
  const list = filtered(),
    cols = rows[0]?.Attribution
      ? [
          "Process",
          "PID",
          "Service / scope",
          "Container",
          "Protocol",
          "Type",
          "Local",
          "Remote",
          "Path",
          "State",
          "Attribution",
          "Account",
          "Interface",
        ].filter((k) => k in rows[0])
      : Object.keys(rows[0] || {}).filter((k) => k !== "Original"),
    size = 20;
  page = Math.min(page, Math.max(0, Math.ceil(list.length / size) - 1));
  const head = el("tr", "");
  $("thead").replaceChildren(head);
  $("tbody").replaceChildren();
  for (const k of cols) {
    const th = el("th", ""),
      b = el("button", k + (sort === k ? (dir === 1 ? " ↑" : " ↓") : ""));
    b.onclick = () => {
      dir = sort === k ? -dir : 1;
      sort = k;
      page = 0;
      render();
    };
    th.append(b);
    head.append(th);
  }
  for (const r of list.slice(page * size, page * size + size)) {
    const tr = el("tr", "");
    tr.tabIndex = 0;
    tr.onclick = () => details(r);
    tr.onkeydown = (e) => {
      if (e.key === "Enter") details(r);
    };
    for (const k of cols) {
      const td = el("td", r[k]);
      td.title = String(r[k] ?? "");
      if (k === "Process" && r.Attribution === "Prior match") {
        td.append(el("small", r["Earlier owner"]));
        td.title = "Earlier observation · " + r["Earlier owner"];
      }
      if (k === "State" || k === "Attribution") {
        const s = el("span", r[k]);
        s.className = "badge " + r[k];
        td.replaceChildren(s);
      }
      tr.append(td);
    }
    $("tbody").append(tr);
  }
  $("#count").textContent = !at
    ? $("#error").hidden
      ? "Loading…"
      : "Unavailable"
    : list.length
      ? page * size +
        1 +
        "–" +
        Math.min(list.length, (page + 1) * size) +
        " of " +
        list.length
      : "No matching records";
  $("#prev").disabled = !page;
  $("#next").disabled = (page + 1) * size >= list.length;
  $("#export").disabled = !at || !list.length;
  $("#note").textContent =
    view === "Firewall"
      ? "Entries include rules, defaults and nonempty settings. Sources can overlap. Select a row for its original text or switch to Raw output for every line."
      : [
            "Overview",
            "Connections",
            "Sockets",
            "Container sockets",
            "Ports",
          ].includes(view)
        ? "Select a row to inspect ownership. Search pid:123 for an exact PID. A service or scope describes the process group." +
          (view === "Overview"
            ? " Traffic includes all non-loopback interfaces and may count virtual links twice."
            : "")
        : "";
}
$("#close").onclick = () => $("dialog").close();
$("#ownerFilter").onchange =
  $("#backend").onchange =
  $("#search").oninput =
  $("#filter").onchange =
    () => {
      page = 0;
      render();
    };
$("#prev").onclick = () => {
  page--;
  render();
};
$("#next").onclick = () => {
  page++;
  render();
};
$("#refresh").onclick = refresh;
$("#pause").onclick = () => {
  paused = !paused;
  $("#pause").textContent = paused ? "Resume" : "Pause";
  if (!paused) refresh();
  else {
    version++;
    busy = false;
    $("#health").textContent = "Paused";
  }
};
$("#export").onclick = () => {
  const a = el("a", "");
  a.href = URL.createObjectURL(
    new Blob(
      [
        JSON.stringify(
          { view, captured: new Date(at * 1000), records: filtered() },
          null,
          2,
        ),
      ],
      { type: "application/json" },
    ),
  );
  a.download = view + "-" + Math.floor(at) + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
window.onresize = () => {
  if (view === "Overview") plot();
};
openView("Overview");
$("#stop").onclick = async () => {
  if (
    !confirm(
      "Stop UNI for this session? All connected dashboards will disconnect.",
    )
  )
    return;
  $("#stop").disabled = true;
  paused = true;
  version++;
  busy = false;
  try {
    const response = await fetch("/api/stop", {
      method: "POST",
      headers: { Authorization: "Bearer " + token },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok)
      throw Error("Stop failed. Run uni status in your terminal.");
    clearInterval(poll);
    sessionStorage.removeItem("keyValue");
    const panel = el("section", "");
    panel.className = "stopped";
    panel.append(
      el("h1", "UNI stopped"),
      el("p", "You can close this tab. Run uni start to open a new session."),
    );
    document.body.replaceChildren(panel);
  } catch (e) {
    $("#error").hidden = false;
    $("#error").textContent = e.message;
    $("#stop").disabled = false;
    $("#pause").textContent = "Resume";
  }
};
const poll = setInterval(() => {
  if (
    !paused &&
    !document.hidden &&
    !$("dialog").open &&
    (view !== "Firewall" || Date.now() / 1000 - at >= 30)
  )
    refresh();
}, 3000);
