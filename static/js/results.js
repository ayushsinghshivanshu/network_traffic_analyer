(() => {
  const { h, api, fmt, showError, pill } = NTA;
  const $ = (id) => document.getElementById(id);
  const SEV = ["critical", "high", "medium", "low"];
  const COLORS = { critical: "#ff4d5e", high: "#ff8a3d", medium: "#f5c542", low: "#4da3ff", ok: "#34d399" };
  const PALETTE = ["#38bdf8", "#34d399", "#f5c542", "#ff8a3d", "#a78bfa", "#f472b6", "#2dd4bf", "#fb7185", "#94a3b8", "#60a5fa"];

  Chart.defaults.color = "#8392a8";
  Chart.defaults.borderColor = "#1f2a3a";
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.plugins.legend.labels.boxWidth = 10;

  const aid = $("resBody").dataset.aid;

  (async () => {
    try {
      const r = await api(`/api/analyses/${aid}`);
      render(r);
      $("resBody").hidden = false;
    } catch (e) { showError($("resError"), e.message); }
    $("resLoading").hidden = true;
  })();

  function render(r) {
    const s = r.summary;
    $("resTitle").textContent = r.pcap_name;
    $("resMeta").textContent = `Analyzed ${fmt.date(r.created_at)} · ${fmt.num(s.packets)} packets`;
    const file = (n) => `/api/analyses/${aid}/files/${n}`;
    $("resActions").append(
      h("a", { class: "btn", href: file("dashboard.html"), target: "_blank", rel: "noopener" }, "Open engine report"),
      h("a", { class: "btn", href: file("findings.csv") }, "findings.csv"),
      h("a", { class: "btn", href: file("timeline.csv") }, "timeline.csv"),
      h("a", { class: "btn", href: file("protocols.csv") }, "protocols.csv"),
      h("a", { class: "btn primary", href: "/pcap-manager" }, "Back to files"));

    const kpi = (v, l) => h("div", { class: "kpi" }, h("b", {}, v), h("span", {}, l));
    $("kpis").replaceChildren(
      kpi(fmt.num(s.packets), "Total packets"), kpi(fmt.bytes(s.bytes), "Total traffic"),
      kpi(fmt.duration(s.duration_s), "Duration"), kpi(`${s.pps.toLocaleString()}`, "Packets / second"),
      kpi(s.kbps.toLocaleString(), "Avg throughput (kbps)"), kpi(r.findings.length, "Findings"));

    risk(r); timeline(r); findings(r);
    doughnut("protoChart", r.protocols); doughnut("transportChart", r.transport);
    sizes(r);
    hbar("srcChart", r.top_sources, "#38bdf8"); hbar("dstChart", r.top_destinations, "#34d399");
    $("convRows").replaceChildren(...r.conversations.map((c) => h("tr", {},
      h("td", { class: "mono" }, c.src), h("td", { class: "mono" }, c.dst), h("td", {}, c.proto), h("td", { class: "num mono" }, fmt.bytes(c.bytes)))));
  }

  function risk(r) {
    const score = r.risk.score, color = r.risk.label === "Critical" ? COLORS.critical : r.risk.label === "Elevated" ? COLORS.high : COLORS.ok;
    new Chart($("riskChart"), { type: "doughnut",
      data: { datasets: [{ data: [score, 100 - score], backgroundColor: [color, "#1b2638"], borderWidth: 0 }] },
      options: { rotation: 270, circumference: 180, cutout: "78%", plugins: { legend: { display: false }, tooltip: { enabled: false } } } });
    $("riskNum").replaceChildren(h("b", { style: `color:${color}` }, score), h("span", {}, `/ 100 · ${r.risk.label}`));
    $("sevRow").replaceChildren(...SEV.map((k) => h("div", {}, h("b", { style: `color:${COLORS[k]}` }, r.severity_counts[k]), h("span", { class: "muted" }, k))));
  }

  function timeline(r) {
    const t = r.timeline, labels = t.packets.map((_, i) => i * t.step_s);
    new Chart($("timelineChart"), { type: "line",
      data: { labels, datasets: [
        { label: "Packets", data: t.packets, borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,.12)", fill: true, pointRadius: 0, tension: .25, borderWidth: 1.6, yAxisID: "y" },
        { label: "Bytes", data: t.bytes, borderColor: "#f5c542", pointRadius: 0, tension: .25, borderWidth: 1.4, yAxisID: "y1" }] },
      options: { interaction: { mode: "index", intersect: false },
        scales: { x: { title: { display: true, text: t.step_s > 1 ? `Seconds (each point = ${t.step_s}s)` : "Seconds" }, ticks: { maxTicksLimit: 12 } },
          y: { beginAtZero: true, title: { display: true, text: `Packets per ${t.step_s > 1 ? t.step_s + "s" : "second"}` } },
          y1: { beginAtZero: true, position: "right", grid: { drawOnChartArea: false }, ticks: { callback: (v) => fmt.bytes(v) } } } } });
  }

  function findings(r) {
    const all = r.findings; let current = "all";
    $("noFindings").hidden = all.length > 0; $("findingsTbl").hidden = all.length === 0;
    const rows = () => {
      const list = current === "all" ? all : all.filter((a) => a.sev === current);
      $("findingsRows").replaceChildren(...list.map((a) => h("tr", {},
        h("td", {}, pill(a.sev)),
        h("td", {}, h("b", {}, a.type), h("div", { class: "fix" }, "Suggested fix: " + a.fix)),
        h("td", {}, h("span", { class: "mitre" }, a.mitre)),
        h("td", { class: "mono" }, a.src),
        h("td", { class: "num mono" }, a.t == null ? "–" : a.t),
        h("td", {}, a.detail))));
    };
    const chips = [["all", `All (${all.length})`], ...SEV.filter((k) => r.severity_counts[k]).map((k) => [k, `${k[0].toUpperCase() + k.slice(1)} (${r.severity_counts[k]})`])];
    const bar = $("sevFilters");
    const draw = () => bar.replaceChildren(...chips.map(([k, label]) => {
      const b = h("button", { class: "chip", type: "button", "aria-pressed": String(k === current) }, label);
      b.addEventListener("click", () => { current = k; draw(); rows(); });
      return b;
    }));
    if (all.length) { draw(); rows(); }
  }

  function doughnut(id, items) {
    new Chart($(id), { type: "doughnut",
      data: { labels: items.map((i) => i.name), datasets: [{ data: items.map((i) => i.packets), backgroundColor: PALETTE, borderColor: "#111823", borderWidth: 2 }] },
      options: { cutout: "58%", plugins: { legend: { position: "right" },
        tooltip: { callbacks: { label: (c) => ` ${c.label}: ${fmt.num(c.raw)} packets` } } } } });
  }

  function sizes(r) {
    const z = r.sizes;
    new Chart($("sizeChart"), { type: "bar",
      data: { labels: z.hist.map((b) => `${b.start}+`), datasets: [{ label: "Packets", data: z.hist.map((b) => b.count), backgroundColor: "#a78bfa", borderRadius: 3 }] },
      options: { plugins: { legend: { display: false } }, scales: { x: { title: { display: true, text: "Packet size (bytes)" } }, y: { beginAtZero: true } } } });
    $("sizeStats").textContent = `Min ${z.min} B · Avg ${z.avg} B · Max ${z.max} B`;
  }

  function hbar(id, items, color) {
    new Chart($(id), { type: "bar",
      data: { labels: items.map((i) => i.ip), datasets: [{ data: items.map((i) => i.bytes), backgroundColor: color, borderRadius: 3 }] },
      options: { indexAxis: "y", plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => " " + fmt.bytes(c.raw) } } },
        scales: { x: { beginAtZero: true, ticks: { callback: (v) => fmt.bytes(v) } } } } });
  }
})();
