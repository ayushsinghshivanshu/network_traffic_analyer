"""Single source of truth for navigation.

To ship a feature: implement its route, then change status "upcoming" -> "ready" and set
`endpoint`. The sidebar badge disappears and the info page is no longer used. Nothing else changes.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Feature:
    key: str
    label: str
    icon: str
    section: str                       # "MAIN MENU" | "CONFIGURATION"
    status: str = "upcoming"           # "ready" | "upcoming"
    endpoint: str = ""                 # Flask endpoint, required when ready
    phase: int = 0
    purpose: str = ""
    provides: tuple = field(default_factory=tuple)
    benefit: str = ""


FEATURES = [
    Feature("overview", "Overview", "overview", "MAIN MENU", "ready", "views.overview"),
    Feature("live-capture", "Live Capture", "capture", "MAIN MENU", "ready", "views.live_capture",
            purpose="Capture network traffic straight from a network interface instead of preparing a PCAP file by hand.",
            provides=("Start, pause, resume and stop controls for a capture session",
                      "Packets listed in real time while the capture runs",
                      "Save the captured traffic as a PCAP file that flows into the same analysis engine"),
            benefit="You can go from 'something looks wrong right now' to an analysed capture without leaving the browser or running tcpdump."),
    Feature("pcap-manager", "PCAP Manager", "folder", "MAIN MENU", "ready", "views.pcap_manager"),
    Feature("packet-explorer", "Packet Explorer", "search", "MAIN MENU", "ready", "views.packet_explorer",
            purpose="Inspect a capture one packet at a time, the way you would in Wireshark.",
            provides=("A packet list with source and destination IP, protocol, ports and size",
                      "A detail view with header fields for the selected packet",
                      "Filtering by address, protocol or port"),
            benefit="When a finding looks suspicious you can drill down to the exact packets instead of trusting a summary."),
    Feature("traffic-analysis", "Traffic Analysis", "chart", "MAIN MENU", "ready", "views.traffic_analysis",
            purpose="A dedicated workspace for understanding how traffic behaves across a whole capture.",
            provides=("Protocol distribution and packet-size statistics",
                      "Source and destination IP statistics with a time range selector",
                      "Traffic-pattern charts such as rate over time and busiest conversations"),
            benefit="It helps you spot unusual bursts, unexpected protocols and dominant hosts before looking at individual alerts."),
    Feature("threat-detection", "Threat Detection", "shield", "MAIN MENU", "ready", "views.threat_detection",
            purpose="A focused view of everything the detection engine considers suspicious.",
            provides=("All findings with severity, MITRE ATT&CK technique and the reason for each detection",
                      "Related packet evidence for each finding",
                      "Filtering and sorting by severity, source host and detection type"),
            benefit="Triage becomes faster because each alert explains why it fired and links to the packets behind it. "
                    "A summary of findings is already shown on every analysis result page."),
    Feature("network-map", "Network Map", "network", "MAIN MENU", "ready", "views.network_map",
            purpose="Show who is talking to whom as a graph of communicating IP addresses.",
            provides=("Nodes for hosts and edges for source to destination relationships",
                      "Highlighting of nodes involved in detected threats",
                      "Zoom, pan and click-through to a host's traffic"),
            benefit="Scans, sweeps and command-and-control patterns are much easier to see as a shape than as a table."),
    Feature("reports", "Reports & History", "report", "MAIN MENU", "ready", "views.reports",
            purpose="Keep a record of every analysis you have run and revisit it later.",
            provides=("A list of previous analysis sessions with date, file and risk score",
                      "Re-open any saved report",
                      "Export reports (CSV today, more formats later)"),
            benefit="You can compare captures over time and hand a finished report to someone else without re-running the analysis."),
    Feature("settings", "Settings", "settings", "CONFIGURATION", phase=5,
            purpose="Central place for application and capture configuration.",
            provides=("Network interface selection for live capture",
                      "Capture options such as filters and file size limits",
                      "Detection threshold tuning (the engine's CFG values)"),
            benefit="You can adapt the tool to your network, for example to reduce false positives, without editing Python files."),
    Feature("about", "About", "info", "CONFIGURATION", "ready", "views.about"),
]

BY_KEY = {f.key: f for f in FEATURES}
