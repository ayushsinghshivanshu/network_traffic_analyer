/* Shared helpers: DOM builder, API client, formatters, toasts, mobile nav. No dependencies. */
const NTA = (() => {
  // h("div", {class:"x", onclick:fn}, child, "text") : builds nodes with textContent, so data can never inject HTML
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "class") el.className = v;
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return el;
  }

  async function api(path, opts = {}) {
    const headers = { "X-Requested-With": "NTA" };
    if (opts.body && !(opts.body instanceof FormData)) headers["Content-Type"] = "application/json";
    const init = { method: opts.method || "GET", headers, body: opts.body };
    let resp;
    try { resp = await fetch(path, init); } catch { throw new Error("Cannot reach the server. Is the app still running?"); }
    if (resp.status === 401) { location.href = "/login"; throw new Error("Authentication required."); }
    let data = null;
    try { data = await resp.json(); } catch { /* non-JSON error */ }
    if (!resp.ok) throw new Error((data && data.error) || `Request failed (${resp.status}).`);
    return data;
  }

  const fmt = {
    bytes(n) {
      if (n < 1024) return `${n} B`;
      const u = ["KB", "MB", "GB", "TB"]; let i = -1;
      do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
      return `${n.toFixed(n >= 100 ? 0 : 1)} ${u[i]}`;
    },
    num: (n) => Number(n).toLocaleString(),
    date(iso) { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); },
    duration(s) {
      if (s < 60) return `${s}s`;
      const m = Math.floor(s / 60); if (m < 60) return `${m}m ${s % 60}s`;
      return `${Math.floor(m / 60)}h ${m % 60}m`;
    },
  };

  function toast(message, isError) {
    const t = h("div", { class: "toast" + (isError ? " err" : ""), role: "status" }, message);
    document.getElementById("toasts").append(t);
    setTimeout(() => t.remove(), isError ? 7000 : 3500);
  }

  function showError(el, msg) { el.textContent = msg; el.hidden = !msg; }

  const pill = (sev) => h("span", { class: `pill ${sev}` }, sev);

  // mobile sidebar
  const side = document.getElementById("sidebar"), scrim = document.getElementById("scrim"), btn = document.getElementById("menuBtn");
  function setNav(open) { side.classList.toggle("open", open); scrim.classList.toggle("show", open); btn.setAttribute("aria-expanded", open); }
  btn.addEventListener("click", () => setNav(!side.classList.contains("open")));
  scrim.addEventListener("click", () => setNav(false));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") setNav(false); });

  return { h, api, fmt, toast, showError, pill };
})();
