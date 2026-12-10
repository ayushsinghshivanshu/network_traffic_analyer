(() => {
  const { h, api, fmt, toast, showError, pill } = NTA;
  const $ = (id) => document.getElementById(id);
  const dz = $("dropzone"), input = $("fileInput");

  // ---------- upload ----------
  dz.addEventListener("click", () => input.click());
  dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("over"); }));
  dz.addEventListener("drop", (e) => { if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); });
  input.addEventListener("change", () => { if (input.files[0]) upload(input.files[0]); input.value = ""; });

  function upload(file) {
    showError($("uploadError"), "");
    if (!/\.(pcap|cap)$/i.test(file.name)) return showError($("uploadError"), "Only .pcap and .cap files are accepted.");
    const form = new FormData(); form.append("file", file);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/pcaps"); xhr.setRequestHeader("X-Requested-With", "NTA");
    $("progress").hidden = false; $("progressBar").style.width = "0";
    $("progressText").textContent = `Uploading ${file.name}…`;
    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      $("progressBar").style.width = (e.loaded / e.total * 100) + "%";
      $("progressText").textContent = `Uploading ${file.name}: ${fmt.bytes(e.loaded)} of ${fmt.bytes(e.total)}`;
    };
    xhr.onerror = () => { $("progress").hidden = true; showError($("uploadError"), "Upload failed: cannot reach the server."); };
    xhr.onload = () => {
      $("progress").hidden = true;
      let data = {}; try { data = JSON.parse(xhr.responseText); } catch { /* ignore */ }
      if (xhr.status === 201) { toast(`${data.name} uploaded`); load(); }
      else if (xhr.status === 401) location.href = "/login";
      else showError($("uploadError"), data.error || `Upload failed (${xhr.status}).`);
    };
    xhr.send(form);
  }

  // ---------- file list ----------
  async function load() {
    try {
      const { pcaps } = await api("/api/pcaps");
      showError($("listError"), ""); render(pcaps);
    } catch (e) { $("loading").hidden = true; showError($("listError"), e.message); }
  }

  function render(files) {
    $("loading").hidden = true;
    $("fileTable").hidden = !files.length; $("emptyState").hidden = files.length > 0;
    $("fileCount").textContent = files.length ? `${files.length} file${files.length > 1 ? "s" : ""}` : "";
    $("fileRows").replaceChildren(...files.map(row));
  }

  function row(f) {
    const la = f.latest_analysis;
    const analyzeBtn = h("button", { class: "btn primary", type: "button" }, "Analyze");
    analyzeBtn.addEventListener("click", () => analyze(f, analyzeBtn));
    const del = h("button", { class: "btn danger", type: "button" }, "Delete");
    del.addEventListener("click", async () => {
      if (!confirm(`Delete ${f.name} and its analysis results?`)) return;
      try { await api(`/api/pcaps/${f.id}`, { method: "DELETE" }); toast("File deleted"); load(); }
      catch (e) { toast(e.message, true); }
    });
    return h("tr", {},
      h("td", {}, h("div", { class: "file-name" }, f.name)),
      h("td", { class: "num mono" }, fmt.bytes(f.size)),
      h("td", {}, fmt.date(f.uploaded_at)),
      h("td", {}, la ? h("span", {}, pill(la.risk.label), " ", h("a", { href: `/analysis/${la.id}` }, "View results"),
                          h("div", { class: "muted small" }, `${la.findings} finding${la.findings === 1 ? "" : "s"} · ${fmt.date(la.created_at)}`))
                     : h("span", { class: "muted" }, "Not analyzed")),
      h("td", {}, h("div", { class: "actions" }, analyzeBtn, del)));
  }

  async function analyze(f, btn) {
    const label = btn.textContent;
    btn.disabled = true; btn.replaceChildren(h("span", { class: "spin" }), " Analyzing…");
    showError($("listError"), "");
    try {
      const res = await api(`/api/pcaps/${f.id}/analyze`, { method: "POST" });
      location.href = `/analysis/${res.id}`;
    } catch (e) {
      btn.disabled = false; btn.textContent = label;
      showError($("listError"), `${f.name}: ${e.message}`);
    }
  }

  load();
})();
