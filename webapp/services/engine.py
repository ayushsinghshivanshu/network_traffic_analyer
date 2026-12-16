"""Adapter between Flask and the existing analysis engine (Analyser.py / Detectors.py).

No parsing or detection logic lives here. We call Analyser.analyze() and reshape the
stats dict it returns into JSON for the browser.
"""
import contextlib
import io
import threading

import Analyser            # existing engine (PCAP parser + report/CSV/dashboard writer)
from Detectors import ORDER

TIMELINE_POINTS = 600      # downsample long captures so the browser stays fast
_lock = threading.Lock()   # the engine prints to stdout; serialise runs so output capture is safe


class AnalysisError(Exception):
    """Message is safe to show to the user."""


def run_analysis(pcap_path, out_dir):
    try:
        with _lock, contextlib.redirect_stdout(io.StringIO()):
            stats = Analyser.analyze(str(pcap_path), str(out_dir), png=False, show=False)
    except ValueError as exc:                      # engine's own, user-friendly errors
        raise AnalysisError(str(exc)) from exc
    except Exception as exc:                       # truncated / malformed captures
        raise AnalysisError("The capture could not be parsed. The file may be corrupted or truncated.") from exc
    if not stats:
        raise AnalysisError("The capture contains no packets.")
    return shape(stats)


def _downsample(rows):
    step = -(-len(rows) // TIMELINE_POINTS)        # ceiling division
    packets, volume = [], []
    for i in range(0, len(rows), step):
        chunk = rows[i:i + step]
        packets.append(sum(r[0] for r in chunk))
        volume.append(sum(r[1] for r in chunk))
    return dict(step_s=step, packets=packets, bytes=volume)


def shape(s):
    counts = {sev: 0 for sev in ORDER}
    for a in s["alerts"]:
        counts[a["sev"]] += 1
    return dict(
        summary=dict(packets=s["packets"], bytes=s["bytes"], duration_s=s["duration"],
                     pps=round(s["pps"], 2), kbps=round(s["kbps"], 2), generated=s["generated"]),
        risk=s["risk"],
        severity_counts=counts,
        protocols=[dict(name=k, packets=v) for k, v in s["apps"].items()],
        transport=[dict(name=k, packets=v) for k, v in s["transport"].items()],
        sizes=dict(s["size"], hist=[dict(start=a, count=b) for a, b in s["hist"]]),
        top_sources=[dict(ip=ip, bytes=b) for ip, b in s["talkers"]],
        top_destinations=[dict(ip=ip, bytes=b) for ip, b in s["dst_talkers"]],
        conversations=[dict(src=a, dst=b, proto=p, bytes=n) for a, b, p, n in s["convs"]],
        timeline=_downsample(s["timeline"]),
        findings=s["alerts"],
        packets_index=s.get("packets_index", []),
        files=["findings.csv", "timeline.csv", "protocols.csv", "dashboard.html"],
    )
