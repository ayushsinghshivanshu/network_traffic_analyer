# Web dashboard: design and roadmap

The dashboard is a thin Flask layer around the existing engine. `Analyser.py`, `Detectors.py` and
`Dashboard.py` keep doing all parsing, detection and report writing. The CLI still works exactly as before.

## Run it
```bash
pip install -r requirements.txt
python app.py                      # http://127.0.0.1:5000
python -m pytest tests             # needs: pip install -r requirements-dev.txt
```
| Variable | Purpose | Default |
|---|---|---|
| `NTA_ACCESS_KEY` | Require a login for every page and API call. **Mandatory** if you bind to a non-local address (the app refuses to start otherwise). | off |
| `NTA_HOST` / `NTA_PORT` | Listen address | `127.0.0.1` / `5000` |
| `NTA_MAX_UPLOAD_MB` | Upload limit | `200` |
| `NTA_SECRET_KEY` | Session signing key (set it so logins survive restarts) | random per start |

## Architecture
```
Browser (HTML/CSS/vanilla JS, Chart.js bundled locally)
   │  fetch /api/...  (JSON)
Flask  app.py → webapp/
   ├─ views.py        HTML pages (thin, data loaded via the API)
   ├─ api.py          JSON endpoints
   ├─ auth.py         optional access key + CSRF header check
   ├─ features.py     navigation registry (sidebar, UPCOMING badges, info pages)
   ├─ storage.py      uploads/ and output/ (random ids, JSON metadata)
   ├─ validation.py   header checks for uploaded files
   └─ services/engine.py   ADAPTER: calls Analyser.analyze() and reshapes its stats dict
        │
Existing engine: Analyser.py (parser + stats) → Detectors.py (findings, risk) → Dashboard.py (HTML report)
```
Rule: no parsing or detection logic in `webapp/`. If a page needs data the engine does not expose,
add it to the engine's `stats` dict (additive), then pass it through `services/engine.py`.

### Changes made to existing files (`Analyser.py`, +10/-1 lines)
1. `analyze()` now **returns** its `stats` dict (it returned nothing before).
2. `stats` gained `transport`, `dst_talkers` and `size` (the web UI needs destination stats, transport split and min/avg/max size).
3. `MAX_DURATION` guard: a capture with corrupt timestamps spanning more than 7 days raises a clear `ValueError`
   instead of allocating a gigantic per-second timeline.

### API
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/pcaps` | List uploads (name, size, upload date, latest analysis) |
| POST | `/api/pcaps` | Upload (multipart field `file`) |
| DELETE | `/api/pcaps/<id>` | Delete a file and its analyses |
| POST | `/api/pcaps/<id>/analyze` | Run the engine; returns the analysis summary |
| GET | `/api/analyses` · `/api/analyses/<id>` | History list · full result JSON |
| GET | `/api/analyses/<id>/files/<name>` | `findings.csv`, `timeline.csv`, `protocols.csv`, `dashboard.html` (engine outputs) |
| GET | `/api/overview` | Aggregates for the Overview page |

### Security measures
- Extension allow-list (`.pcap`, `.cap`) **and** magic-number check; pcapng gets a specific, helpful message.
- Files are stored under random 32-hex ids; the user's filename is sanitised and kept only as a label. Ids are regex-validated on every route (no path traversal). Server paths are never returned.
- Download endpoint serves a fixed whitelist of names only. The engine's `dashboard.html` is served with `Content-Security-Policy: sandbox`.
- All HTML built in JavaScript uses `textContent` (no `innerHTML`), so capture-derived strings cannot inject markup.
- State-changing API calls require an `X-Requested-With` header (CSRF defence); strict CSP, `nosniff`, no caching of API responses.
- Binds to localhost by default; Flask debug mode is never enabled.
- Corrupt input: truncated files, header-only files, bogus timestamps and non-PCAP data all return a clear message, never a stack trace.

## Implemented workspaces
Packet Explorer, Traffic Analysis, Threat Detection, Network Map, and Reports & History are available from the sidebar. They reuse saved analysis JSON through `/api/analyses` and `/api/analyses/<id>`. The interface uses a formal light palette. The packet index stores parsed header metadata (not payload contents) for up to 5,000 packets per capture.

## Roadmap
| Phase | Scope | Status |
|---|---|---|
| 1 | Layout, sidebar, navigation, UPCOMING pages | ✅ done |
| 2 | PCAP upload and file management | ✅ done |
| 3 | Flask ↔ existing analyzer integration | ✅ done |
| 4 | Real analysis results (stats, charts, findings, risk, engine outputs) | ✅ done |
| 5 | Live capture (needs `scapy` or `tcpdump` + elevated privileges), Settings | planned |
| 6 | Packet Explorer, Traffic Analysis, Threat Detection pages | ✅ done |
| 7 | Network Map, Reports & History | ✅ done |
| 8 | Testing, optimisation, polish | in progress |

### Known limitations and notes for later phases
- **pcapng** is rejected (engine reads classic pcap only). Phase 5/6 could add conversion or a pcapng reader in the engine.
- Packet Explorer indexes parsed packet metadata for the first 5,000 packets per analysis. It deliberately does not store packet payload bytes. Threat evidence links findings to nearby indexed packets by source host and event time; this is a useful navigation aid, not a full packet-forensic correlation.
- Analysis runs **synchronously** inside the request (a 1 MB capture takes well under a second). For very large files, Phase 8 should move it to a background thread with a status endpoint.
- Live capture will be the first feature that needs privileges; it must stay behind `NTA_ACCESS_KEY` and never run on a public interface.
- The login has no rate limiting; it is meant for a trusted LAN, not the open internet.
- `README.md` uses `analyzer.py` in its examples but the file is `Analyser.py`; that only works on case-insensitive filesystems (Windows/macOS).
