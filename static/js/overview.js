(() => {
  const { h, api, fmt, showError, pill } = NTA;
  const $ = (id) => document.getElementById(id);
  const SEV = ["critical", "high", "medium", "low"];

  (async () => {
    try { render(await api("/api/overview")); $("ovBody").hidden = false; }
    catch (e) { showError($("ovError"), e.message); }
    $("ovLoading").hidden = true;
  })();

  function render(d) {
    const root = $("ovBody");
    if (!d.latest) {
      root.replaceChildren(h("section", { class: "card cta" },
        h("div", {}, h("h2", {}, "Get started"),
          h("p", {}, d.pcap_count ? `You have ${d.pcap_count} uploaded file${d.pcap_count > 1 ? "s" : ""} but no analysis yet. Pick one and click Analyze.`
                                  : "No analysis has been run yet. Upload a PCAP file to see packet statistics, protocol breakdown and detected threats here.")),
        h("a", { class: "btn primary", href: "/pcap-manager" }, d.pcap_count ? "Open PCAP Manager" : "Upload a PCAP file")));
      return;
    }
    const L = d.latest, s = L.summary;
    const kpi = (v, l) => h("div", { class: "kpi" }, h("b", {}, v), h("span", {}, l));
    const bars = (() => {
      const max = Math.max(...L.protocols.map((p) => p.packets));
      return L.protocols.slice(0, 6).map((p) => h("div", { class: "mini-bar" },
        h("span", {}, p.name), h("div", { class: "bar" }, h("i", { style: `width:${p.packets / max * 100}%` })), h("span", { class: "mono num" }, fmt.num(p.packets))));
    })();
    root.replaceChildren(
      h("section", { class: "kpis" },
        kpi(fmt.num(d.pcap_count), "Uploaded files"), kpi(fmt.num(d.analysis_count), "Analyses run"),
        kpi(`${L.risk.score}/100`, "Latest risk score"), kpi(fmt.num(s.packets), "Latest packets"), kpi(L.findings.length, "Latest findings")),
      h("div", { class: "ov-grid" },
        h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Security status"), pill(L.risk.label)),
          h("p", { class: "muted small" }, `${L.pcap_name} · ${fmt.date(L.created_at)}`),
          h("div", { class: "sev-row" }, ...SEV.map((k) => h("div", {}, h("b", {}, L.severity_counts[k]), h("span", { class: "muted" }, k)))),
          h("p", { style: "margin-top:14px" }, h("a", { href: `/analysis/${L.id}` }, "Open full results")),
        ),
        h("section", { class: "card" }, h("h2", {}, "Top protocols in latest capture"), ...bars)),
      h("section", { class: "card", style: "margin-top:16px" }, h("div", { class: "card-head" }, h("h2", {}, "Recent analyses")),
        h("div", { class: "table-wrap" }, h("table", { class: "tbl" },
          h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "When"), h("th", { class: "num" }, "Packets"), h("th", {}, "Risk"), h("th", { class: "num" }, "Findings"), h("th", {}, ""))),
          h("tbody", {}, ...d.recent.map((a) => h("tr", {}, h("td", {}, a.pcap_name), h("td", {}, fmt.date(a.created_at)),
            h("td", { class: "num mono" }, fmt.num(a.packets)), h("td", {}, pill(a.risk.label)), h("td", { class: "num" }, a.findings),
            h("td", {}, h("a", { href: `/analysis/${a.id}` }, "View")))))))));
  }
})();
