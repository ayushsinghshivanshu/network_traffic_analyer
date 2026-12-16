(() => {
  const { h, api, fmt, toast, showError } = NTA;
  const $ = id => document.getElementById(id);
  let running = false, timer = null, startedAt = null;
  const error = msg => showError($("captureError"), msg || "");

  function duration(seconds) {
    const m = Math.floor(seconds / 60), s = seconds % 60;
    return `${String(m).padStart(2,"0")}:${String(s).padStart(2,"0")}`;
  }

  async function loadInterfaces() {
    error("");
    $("refreshInterfaces").disabled = true;
    $("interfaceSelect").replaceChildren(h("option", { value: "" }, "Loading interfaces…"));
    try {
      const data = await api("/api/live-capture/interfaces");
      $("interfaceSelect").replaceChildren(...data.interfaces.map(i =>
        h("option", { value: i.name }, i.description ? `${i.name} — ${i.description}` : i.name)));
      if (!data.interfaces.length) $("interfaceSelect").replaceChildren(h("option", { value: "" }, "No interfaces found"));
    } catch (e) {
      $("interfaceSelect").replaceChildren(h("option", { value: "" }, "Could not load interfaces"));
      error(e.message);
    } finally { $("refreshInterfaces").disabled = false; }
  }

  function updateStatus(s) {
    running = !!s.running;
    const sessionActive = !!s.session_active || running;
    $("captureState").textContent = running ? "● Capturing" : (sessionActive ? "Capture process stopped" : "Not running");
    $("captureState").style.color = running ? "var(--ok)" : "";
    $("captureInterface").textContent = s.interface || "—";
    $("captureDuration").textContent = duration(s.elapsed_seconds || 0);
    $("captureBytes").textContent = fmt.bytes(s.bytes_written || 0);
    $("startCapture").disabled = running;
    $("stopCapture").disabled = !sessionActive;
    $("interfaceSelect").disabled = sessionActive;
    if (running && !timer) timer = setInterval(refreshStatus, 1000);
    if (!running && timer) { clearInterval(timer); timer = null; }
  }

  async function refreshStatus() {
    try { const status = await api("/api/live-capture/status"); updateStatus(status); if (status.error) error(status.error); }
    catch (e) { error(e.message); }
  }

  $("refreshInterfaces").addEventListener("click", loadInterfaces);
  $("startCapture").addEventListener("click", async () => {
    const interfaceName = $("interfaceSelect").value;
    if (!interfaceName) return error("Select a network interface first.");
    error("");
    $("startCapture").disabled = true;
    try {
      const status = await api("/api/live-capture/start", { method: "POST", body: JSON.stringify({ interface: interfaceName }) });
      startedAt = Date.now();
      updateStatus(status);
      toast(`Live capture started on ${interfaceName}`);
    } catch (e) {
      $("startCapture").disabled = false;
      error(e.message);
    }
  });

  $("stopCapture").addEventListener("click", async () => {
    if (!running) return;
    error("");
    $("stopCapture").disabled = true;
    $("stopCapture").textContent = "Saving capture…";
    try {
      const data = await api("/api/live-capture/stop", { method: "POST" });
      updateStatus({ running: false });
      toast("Capture saved. Starting analysis…");
      const result = await api(`/api/pcaps/${data.pcap.id}/analyze`, { method: "POST" });
      location.href = `/analysis/${result.id}`;
    } catch (e) {
      error(e.message);
      await refreshStatus();
    } finally {
      $("stopCapture").textContent = "Stop & analyze";
    }
  });

  loadInterfaces();
  refreshStatus();
  window.addEventListener("beforeunload", () => { if (timer) clearInterval(timer); });
})();
