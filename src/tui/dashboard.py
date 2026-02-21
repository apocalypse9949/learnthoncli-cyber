"""
LEARTHO -- Threat Intelligence Dashboard (TUI)
Real-time terminal dashboard with live system telemetry,
IOC analysis, alert management, and device monitoring.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Header,
    Footer,
    Static,
    DataTable,
    Label,
    Input,
    RichLog,
    TabbedContent,
    TabPane,
)
from textual import work

from src.database.models import init_db
from src.database.storage import Storage
from src.utils.system_collector import (
    get_device_info,
    get_system_metrics,
    get_active_connections,
)


# ── Colors ─────────────────────────────────────────────────────────────
C_ACCENT  = "#3b82f6"
C_DIM     = "#4a5568"
C_TEXT    = "#e2e8f0"
C_GREEN   = "#22c55e"
C_RED     = "#ef4444"
C_ORANGE  = "#f59e0b"
C_YELLOW  = "#eab308"

SEV_C = {"critical": C_RED, "high": C_ORANGE, "medium": C_YELLOW, "low": C_GREEN}
TYP_C = {"ip": "#38bdf8", "url": "#c084fc", "domain": "#34d399", "sha256": "#fbbf24"}

REFRESH_INTERVAL = 5   # seconds between auto-refreshes
CLOCK_INTERVAL   = 1   # seconds between clock ticks


# ══════════════════════════════════════════════════════════════════════
#  MAIN APP
# ══════════════════════════════════════════════════════════════════════

class LearthoDashboard(App):
    TITLE = "LEARTHO"
    SUB_TITLE = "Threat Intelligence Command Center"

    CSS = """
    Screen {
        background: #0c1018;
        overflow-y: auto;
    }

    Header {
        background: #0f1520;
        color: #3b82f6;
    }

    Footer {
        background: #0f1520;
    }

    /* ── Stats row ─────────────────────────────────── */
    #stats-row {
        height: 3;
        margin: 1 2 0 2;
        layout: horizontal;
    }

    .stat-box {
        width: 1fr;
        height: 3;
        content-align: center middle;
        text-align: center;
        background: #111921;
        border: round #1e2a3a;
    }

    /* ── Top row ───────────────────────────────────── */
    #top-row {
        height: 1fr;
        min-height: 14;
        margin: 1 2 0 2;
        layout: horizontal;
    }

    #device-panel {
        width: 2fr;
        background: #111921;
        border: round #1e2a3a;
        padding: 1 2;
        overflow-y: auto;
        margin-right: 1;
    }

    #alerts-panel {
        width: 3fr;
        background: #111921;
        border: round #1e2a3a;
        padding: 1 2;
    }

    /* ── Bottom row ────────────────────────────────── */
    #bottom-row {
        height: 1fr;
        min-height: 14;
        margin: 1 2 1 2;
        layout: horizontal;
    }

    #ioc-panel {
        width: 3fr;
        background: #111921;
        border: round #1e2a3a;
        padding: 1 2;
        margin-right: 1;
    }

    #right-panel {
        width: 2fr;
        background: #111921;
        border: round #1e2a3a;
        padding: 1 2;
    }

    /* ── Common ─────────────────────────────────────── */
    .card-title {
        color: #3b82f6;
        text-style: bold;
        margin-bottom: 1;
    }

    DataTable {
        height: 1fr;
        background: #111921;
    }

    DataTable > .datatable--header {
        background: #161d27;
        color: #3b82f6;
        text-style: bold;
    }

    DataTable > .datatable--cursor {
        background: #1a2332;
    }

    #search-box {
        height: 3;
        margin-bottom: 1;
        background: #0f1520;
        border: tall #1e2a3a;
        color: #e2e8f0;
    }

    #search-box:focus {
        border: tall #3b82f6;
    }

    #status-line {
        height: 1;
        dock: bottom;
        background: #0f1520;
        color: #4a5568;
        padding: 0 2;
    }

    RichLog {
        height: 1fr;
        background: #111921;
        color: #94a3b8;
    }

    TabbedContent { height: 1fr; }
    ContentSwitcher { height: 1fr; }
    TabPane { padding: 0; }
    Tabs { background: #111921; }
    Tab { color: #4a5568; background: #111921; }
    Tab.-active { color: #3b82f6; text-style: bold; background: #161d27; }
    Underline { color: #3b82f6 !important; }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit", priority=True),
        Binding("r", "refresh_data", "Refresh"),
        Binding("p", "toggle_live", "Pause/Resume"),
        Binding("f", "load_feeds", "Load Feeds"),
        Binding("b", "scan_browser", "Scan Browser"),
        Binding("slash", "focus_search", "Search"),
    ]

    def compose(self) -> ComposeResult:
        yield Header()

        # -- Stats row: LIVE indicator + system vitals + threat counts
        with Horizontal(id="stats-row"):
            yield Static("", id="s-live", classes="stat-box")
            yield Static("", id="s-cpu", classes="stat-box")
            yield Static("", id="s-ram", classes="stat-box")
            yield Static("", id="s-iocs", classes="stat-box")
            yield Static("", id="s-alerts", classes="stat-box")
            yield Static("", id="s-conns", classes="stat-box")

        # -- Top row: Device info + Alerts/Activity
        with Horizontal(id="top-row"):
            with VerticalScroll(id="device-panel"):
                yield Label("DEVICE & SYSTEM", classes="card-title")
                yield Static("Loading...", id="device-content")

            with Vertical(id="alerts-panel"):
                yield Label("ALERTS & ACTIVITY", classes="card-title")
                with TabbedContent("Alerts", "Connections", "Log"):
                    with TabPane("Alerts"):
                        yield DataTable(id="alert-tbl")
                    with TabPane("Connections"):
                        yield DataTable(id="conn-tbl")
                    with TabPane("Log"):
                        yield RichLog(id="activity-log", markup=True, wrap=True)

        # -- Bottom row: IOC browser + Threat overview
        with Horizontal(id="bottom-row"):
            with Vertical(id="ioc-panel"):
                yield Label("IOC DATABASE", classes="card-title")
                yield Input(placeholder="Filter IOCs...", id="search-box")
                yield DataTable(id="ioc-tbl")

            with VerticalScroll(id="right-panel"):
                yield Label("THREAT OVERVIEW", classes="card-title")
                yield Static("Loading...", id="overview-content")

        yield Static("", id="status-line")
        yield Footer()

    # ── Lifecycle ──────────────────────────────────────────────────────

    def on_mount(self) -> None:
        # Suppress all logging so Rich output doesn't bleed into TUI
        root = logging.getLogger()
        root.handlers.clear()
        root.addHandler(logging.NullHandler())
        root.setLevel(logging.CRITICAL)
        for name in ("full_tis", "src", "urllib3", "requests"):
            lg = logging.getLogger(name)
            lg.handlers.clear()
            lg.addHandler(logging.NullHandler())
            lg.setLevel(logging.CRITICAL)

        init_db()
        self._init_tables()

        # Real-time state
        self._live = True
        self._tick = 0
        self._started = datetime.now()
        self._device_info = get_device_info()
        self._prev_net_sent = 0
        self._prev_net_recv = 0

        self._log(f"System: {self._device_info['hostname']} ({self._device_info['os']})")
        self._log(f"IP: {self._device_info['local_ip']}  |  User: {self._device_info['user']}")
        self._log("Keys: [r] refresh  [p] pause  [f] feeds  [b] browser  [/] search  [q] quit")

        self.action_refresh_data()

        # Start real-time timers
        self.set_interval(REFRESH_INTERVAL, self._auto_refresh)
        self.set_interval(CLOCK_INTERVAL, self._tick_clock)

    def _init_tables(self) -> None:
        at = self.query_one("#alert-tbl", DataTable)
        at.add_columns("TIME", "IOC", "RULE", "RISK")
        at.cursor_type = "row"

        it = self.query_one("#ioc-tbl", DataTable)
        it.add_columns("VALUE", "TYPE", "SOURCE", "SEV", "CONF", "SEEN")
        it.cursor_type = "row"

        ct = self.query_one("#conn-tbl", DataTable)
        ct.add_columns("PROCESS", "LOCAL", "REMOTE", "STATUS")
        ct.cursor_type = "row"

    def _log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        try:
            self.query_one("#activity-log", RichLog).write(f"[{C_DIM}]{ts}[/]  {msg}")
        except Exception:
            pass

    def _status(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        try:
            self.query_one("#status-line", Static).update(f"[{C_DIM}][{ts}][/]  {msg}")
        except Exception:
            pass

    # ── Live timers ───────────────────────────────────────────────────

    def _auto_refresh(self) -> None:
        if self._live:
            self._do_refresh()

    def _tick_clock(self) -> None:
        self._tick += 1
        now = datetime.now().strftime("%H:%M:%S")
        uptime = datetime.now() - self._started
        mins = int(uptime.total_seconds()) // 60
        secs = int(uptime.total_seconds()) % 60

        if self._live:
            dot = "[#22c55e]>>>[/]" if self._tick % 2 == 0 else "[#166534]>>>[/]"
            label = f"{dot} [bold #22c55e]LIVE[/]"
        else:
            label = f"[{C_DIM}]||| PAUSED[/]"

        self.query_one("#s-live", Static).update(label)

        # Update system vitals every tick
        try:
            metrics = get_system_metrics()
            cpu = metrics["cpu_percent"]
            cpu_c = C_RED if cpu > 80 else C_ORANGE if cpu > 50 else C_GREEN
            self.query_one("#s-cpu", Static).update(
                f"[bold {cpu_c}]{cpu:.0f}%[/]  [{C_DIM}]CPU[/]"
            )
            mem = metrics["mem_percent"]
            mem_c = C_RED if mem > 85 else C_ORANGE if mem > 60 else C_GREEN
            self.query_one("#s-ram", Static).update(
                f"[bold {mem_c}]{mem:.0f}%[/]  [{C_DIM}]RAM[/]"
            )
        except Exception:
            pass

        self._status(
            f"{now}  |  uptime {mins:02d}:{secs:02d}  |  "
            f"{'LIVE' if self._live else 'PAUSED'}  |  "
            f"refresh every {REFRESH_INTERVAL}s  |  "
            f"{self._device_info['hostname']}"
        )

    def action_toggle_live(self) -> None:
        self._live = not self._live
        state = "RESUMED" if self._live else "PAUSED"
        self._log(f"Auto-refresh [bold]{state}[/]")

    # ── Data refresh ──────────────────────────────────────────────────

    def action_refresh_data(self) -> None:
        self._status("Refreshing...")
        self._do_refresh()

    @work(thread=True)
    def _do_refresh(self) -> None:
        storage = Storage()
        try:
            stats = storage.get_ioc_stats()
            alerts = storage.get_recent_alerts(limit=30)
            iocs = storage.get_all_iocs(limit=200)
            alert_total = storage.get_alert_count()
        finally:
            storage.close()

        metrics = get_system_metrics()
        connections = get_active_connections(limit=30)

        self.call_from_thread(
            self._apply, stats, alerts, iocs, alert_total, metrics, connections
        )

    def _apply(
        self, stats: dict, alerts: list, iocs: list,
        alert_total: int, metrics: dict, connections: list
    ) -> None:
        # Stat cards
        self.query_one("#s-iocs", Static).update(
            f"[bold {C_ACCENT}]{stats['total']:,}[/]  [{C_DIM}]IOCs[/]"
        )
        ac = C_RED if alert_total > 0 else C_GREEN
        self.query_one("#s-alerts", Static).update(
            f"[bold {ac}]{alert_total:,}[/]  [{C_DIM}]ALERTS[/]"
        )
        self.query_one("#s-conns", Static).update(
            f"[bold #38bdf8]{len(connections)}[/]  [{C_DIM}]CONNS[/]"
        )

        # Device panel
        self.query_one("#device-content", Static).update(
            self._build_device(metrics)
        )

        # Alerts table
        at = self.query_one("#alert-tbl", DataTable)
        at.clear()
        for a in alerts:
            ts = a.timestamp.strftime("%m/%d %H:%M") if a.timestamp else "--"
            risk = a.risk_score or 0
            rc = C_RED if risk >= 90 else C_ORANGE if risk >= 70 else C_YELLOW
            at.add_row(ts, (a.ioc_value or "")[:42], (a.rule_name or "")[:36], f"[{rc}]{risk:.0f}[/]")

        # Connections table
        ct = self.query_one("#conn-tbl", DataTable)
        ct.clear()
        for c in connections:
            # Check if remote IP matches any IOC
            storage = Storage()
            threat = storage.get_ioc(c["remote_ip"])
            storage.close()
            proc_color = C_RED if threat else C_TEXT
            ct.add_row(
                f"[{proc_color}]{c['process']}[/]",
                c["local"],
                f"[{proc_color}]{c['remote']}[/]",
                c["status"],
            )
            if threat:
                self._log(
                    f"[bold {C_RED}]THREAT DETECTED[/] active connection to "
                    f"[bold]{c['remote_ip']}[/] by {c['process']} "
                    f"(IOC: {threat.source}, {threat.severity})"
                )

        # IOC table
        self._iocs = iocs
        self._render_iocs(iocs)

        # Overview panel
        self.query_one("#overview-content", Static).update(
            self._build_overview(stats)
        )

        self._status(
            f"Ready -- {stats['total']:,} IOCs  |  {alert_total:,} Alerts  |  "
            f"{len(connections)} active connections"
        )

    def _build_device(self, metrics: dict) -> str:
        """Build the device & system panel with real data."""
        di = self._device_info
        lines = []

        # Identity
        lines.append(f"[bold {C_ACCENT}]HOST IDENTITY[/]")
        lines.append(f"  Hostname    [{C_TEXT}]{di['hostname']}[/]")
        lines.append(f"  OS          [{C_TEXT}]{di['os']}[/]")
        lines.append(f"  Arch        [{C_TEXT}]{di['arch']}[/]")
        lines.append(f"  Local IP    [{C_TEXT}]{di['local_ip']}[/]")
        lines.append(f"  User        [{C_TEXT}]{di['user']}[/]")
        lines.append(f"  Python      [{C_TEXT}]{di['python']}[/]")
        lines.append("")

        # CPU
        cpu = metrics["cpu_percent"]
        cpu_bar_len = int(cpu / 100 * 20)
        cpu_c = C_RED if cpu > 80 else C_ORANGE if cpu > 50 else C_GREEN
        cpu_bar = "\u2588" * cpu_bar_len + "\u2591" * (20 - cpu_bar_len)
        lines.append(f"[bold {C_ACCENT}]CPU[/]  [{cpu_c}]{cpu_bar}[/]  [{cpu_c}]{cpu:.1f}%[/]  ({metrics['cpu_count']} cores)")

        # Memory
        mem = metrics["mem_percent"]
        mem_bar_len = int(mem / 100 * 20)
        mem_c = C_RED if mem > 85 else C_ORANGE if mem > 60 else C_GREEN
        mem_bar = "\u2588" * mem_bar_len + "\u2591" * (20 - mem_bar_len)
        lines.append(f"[bold {C_ACCENT}]RAM[/]  [{mem_c}]{mem_bar}[/]  [{mem_c}]{metrics['mem_used_gb']}/{metrics['mem_total_gb']} GB[/]")

        # Disk
        dsk = metrics["disk_percent"]
        dsk_bar_len = int(dsk / 100 * 20)
        dsk_c = C_RED if dsk > 90 else C_ORANGE if dsk > 70 else C_GREEN
        dsk_bar = "\u2588" * dsk_bar_len + "\u2591" * (20 - dsk_bar_len)
        lines.append(f"[bold {C_ACCENT}]DSK[/]  [{dsk_c}]{dsk_bar}[/]  [{dsk_c}]{metrics['disk_used_gb']}/{metrics['disk_total_gb']} GB[/]")
        lines.append("")

        # Network
        lines.append(f"[bold {C_ACCENT}]NETWORK I/O[/]")
        lines.append(f"  Sent        [{C_TEXT}]{metrics['net_sent_mb']:,.0f} MB[/]")
        lines.append(f"  Received    [{C_TEXT}]{metrics['net_recv_mb']:,.0f} MB[/]")
        lines.append(f"  Processes   [{C_TEXT}]{metrics['process_count']}[/]")
        lines.append(f"  Boot        [{C_TEXT}]{metrics['boot_time']}[/]")

        return "\n".join(lines)

    def _build_overview(self, stats: dict) -> str:
        lines: list[str] = []
        total = stats["total"] or 1

        # Severity
        lines.append(f"[bold {C_ACCENT}]SEVERITY[/]")
        for sev in ("critical", "high", "medium", "low"):
            cnt = stats["by_severity"].get(sev, 0)
            w = int((cnt / total) * 24) if total else 0
            c = SEV_C.get(sev, C_TEXT)
            bar = "\u2588" * w
            lines.append(f"  [{c}]{sev.upper():<10}[/] [{c}]{bar:<24}[/]  {cnt:>6,}")
        lines.append("")

        # Type
        lines.append(f"[bold {C_ACCENT}]IOC TYPE[/]")
        for typ in ("ip", "url", "domain", "sha256"):
            cnt = stats["by_type"].get(typ, 0)
            w = int((cnt / total) * 24) if total else 0
            c = TYP_C.get(typ, C_TEXT)
            bar = "\u2588" * w
            lines.append(f"  [{c}]{typ.upper():<10}[/] [{c}]{bar:<24}[/]  {cnt:>6,}")
        lines.append("")

        # MITRE
        lines.append(self._build_mitre_inline())
        lines.append("")

        # Sources
        lines.append(f"[bold {C_ACCENT}]FEED SOURCES[/]")
        for src, cnt in sorted(stats["by_source"].items(), key=lambda x: -x[1]):
            ind = f"[{C_GREEN}]ACTIVE[/]" if cnt > 0 else f"[{C_DIM}]EMPTY[/]"
            lines.append(f"  {ind}  [bold]{src:<14}[/]  {cnt:>6,} IOCs")

        return "\n".join(lines)

    def _build_mitre_inline(self) -> str:
        from src.utils.mitre import MitreMapper

        NAMES = {
            "T1584": "Compromise Infra",
            "T1071": "App Layer Protocol",
            "T1486": "Data Encrypted",
            "T1490": "Inhibit Recovery",
            "T1566": "Phishing",
            "T1078": "Valid Accounts",
            "T1095": "Non-Std Port",
            "T1595": "Active Scanning",
            "T1190": "Exploit Public App",
        }

        iocs = getattr(self, "_iocs", [])
        counts: dict[str, int] = {}
        for ioc in iocs:
            tags = json.loads(ioc.tags) if ioc.tags else []
            for tid in MitreMapper.get_techniques(tags):
                counts[tid] = counts.get(tid, 0) + 1

        if not counts:
            return f"[bold {C_ACCENT}]MITRE ATT&CK[/]\n  [{C_DIM}]No techniques mapped yet[/]"

        mx = max(counts.values()) or 1
        lines = [f"[bold {C_ACCENT}]MITRE ATT&CK[/]"]
        for tid, cnt in sorted(counts.items(), key=lambda x: -x[1]):
            name = NAMES.get(tid, "Unknown")
            w = int((cnt / mx) * 18)
            bar = "\u2593" * w
            clr = C_RED if cnt / mx > 0.7 else C_ORANGE if cnt / mx > 0.4 else "#38bdf8"
            lines.append(f"  [{C_TEXT}]{tid}[/] {name:<20} [{clr}]{bar:<18}[/] {cnt:>4,}")

        return "\n".join(lines)

    def _render_iocs(self, iocs: list) -> None:
        tbl = self.query_one("#ioc-tbl", DataTable)
        tbl.clear()
        for ioc in iocs:
            sv = ioc.severity or "low"
            sc = SEV_C.get(sv, C_TEXT)
            tc = TYP_C.get(ioc.type, C_TEXT)
            last = ioc.last_seen.strftime("%m/%d %H:%M") if ioc.last_seen else "--"
            conf = f"{ioc.confidence:.0%}" if ioc.confidence else "--"
            tbl.add_row(
                (ioc.value or "")[:50],
                f"[{tc}]{(ioc.type or '').upper()}[/]",
                ioc.source or "",
                f"[{sc}]{sv.upper()}[/]",
                conf,
                last,
            )

    # ── Search ────────────────────────────────────────────────────────

    def action_focus_search(self) -> None:
        self.query_one("#search-box", Input).focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "search-box":
            return
        q = event.value.lower().strip()
        pool = getattr(self, "_iocs", [])
        if not q:
            self._render_iocs(pool)
            return
        hits = [i for i in pool
                if q in (i.value or "").lower()
                or q in (i.type or "").lower()
                or q in (i.source or "").lower()
                or q in (i.severity or "").lower()]
        self._render_iocs(hits)

    # ── Actions ───────────────────────────────────────────────────────

    def action_load_feeds(self) -> None:
        self._status("Ingesting threat feeds...")
        self._log("[bold]Starting feed ingestion...[/]")
        self._ingest()

    @work(thread=True)
    def _ingest(self) -> None:
        from src.core.threat_ingestor import ThreatIngestor
        ThreatIngestor().run()
        self.call_from_thread(self._feeds_done)

    def _feeds_done(self) -> None:
        self._log(f"[{C_GREEN}]Feed ingestion complete.[/]")
        self.action_refresh_data()

    def action_scan_browser(self) -> None:
        self._status("Scanning browsers...")
        self._log("[bold]Starting browser scan...[/]")
        self._scan()

    @work(thread=True)
    def _scan(self) -> None:
        from src.core.browser_ingestor import BrowserIngestor
        results = BrowserIngestor().run()
        self.call_from_thread(self._scan_done, results)

    def _scan_done(self, results: dict) -> None:
        h = len(results.get("history", []))
        c = len(results.get("cookies", []))
        d = len(results.get("downloads", []))
        t = len(results.get("threats_found", []))
        tc = C_RED if t else C_GREEN
        self._log(
            f"Browser scan: {h} history, {c} cookies, {d} downloads, [{tc}]{t} threats[/]"
        )
        self.action_refresh_data()


def run_dashboard():
    """Launch the TUI dashboard."""
    app = LearthoDashboard()
    app.run()
