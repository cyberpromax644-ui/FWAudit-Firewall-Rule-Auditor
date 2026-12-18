import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os
import sys
import subprocess
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from parser import parse_rules
from checks import audit_rules
from report import generate_report
from database.history import initialize_database, save_audit, get_audit_history


# ---------------------------------------------------------------------
# FWAudit — GUI redesign only
# Backend modules, database schema, CSV parser and audit checks are
# intentionally left unchanged.
# ---------------------------------------------------------------------

BG = "#080D18"
SIDEBAR = "#0B1220"
PANEL = "#111B2D"
PANEL_ALT = "#162238"
BORDER = "#22314A"
TEXT = "#F1F5FC"
MUTED = "#91A0B8"
BLUE = "#438BFF"
PURPLE = "#9874FF"
CYAN = "#39C6D8"
GREEN = "#31C48D"
ORANGE = "#F4AE54"
RED = "#F16D78"


class FWAuditApp:
    def __init__(self, root):
        self.root = root
        self.root.title("FWAudit | Firewall Rule Auditor")
        self.root.geometry("1440x900")
        self.root.minsize(1120, 720)
        self.root.configure(bg=BG)

        self.total_rules = 0
        self.total_audits = 0
        self.last_audit_time = "Not available"
        self.last_findings = []
        self.current_report = None
        self.audit_completed = False
        self.selected_file = None

        self.reports_dir = os.path.join(BASE_DIR, "reports")
        os.makedirs(self.reports_dir, exist_ok=True)
        self.report_history = []
        self.audit_history = []

        initialize_database()
        self.load_report_history()
        self.refresh_audit_history()
        self.setup_style()
        self.create_layout()
        self.show_dashboard()

    # --------------------------- Data --------------------------------

    def refresh_audit_history(self):
        self.audit_history = get_audit_history()
        self.total_audits = len(self.audit_history)

    def load_report_history(self):
        self.report_history = []
        for name in sorted(os.listdir(self.reports_dir), reverse=True):
            path = os.path.join(self.reports_dir, name)
            if os.path.isfile(path) and name.lower().endswith(".txt"):
                self.report_history.append(path)

    def severity_counts(self):
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.last_findings:
            severity = str(finding.get("severity", "")).upper()
            if severity in counts:
                counts[severity] += 1
        return counts

    def security_score(self):
        """Transparent heuristic based on the most recent audit findings."""
        if not self.audit_completed and not self.audit_history:
            return None
        counts = self.severity_counts()
        penalty = (
            counts["CRITICAL"] * 25
            + counts["HIGH"] * 12
            + counts["MEDIUM"] * 5
            + counts["LOW"] * 2
        )
        return max(0, min(100, 100 - penalty))

    def latest_audit_label(self):
        if self.audit_history:
            return str(self.audit_history[0].get("audit_date", self.last_audit_time))
        return self.last_audit_time

    # --------------------------- Styling ------------------------------

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "FWAudit.Treeview",
            background=PANEL,
            foreground=TEXT,
            fieldbackground=PANEL,
            rowheight=36,
            borderwidth=0,
            font=("DejaVu Sans", 9),
        )
        style.configure(
            "FWAudit.Treeview.Heading",
            background=PANEL_ALT,
            foreground="#C9D5E8",
            relief="flat",
            borderwidth=0,
            font=("DejaVu Sans", 9, "bold"),
            padding=(10, 11),
        )
        style.map(
            "FWAudit.Treeview",
            background=[("selected", "#263E68")],
            foreground=[("selected", "#FFFFFF")],
        )
        style.configure(
            "FWAudit.Horizontal.TProgressbar",
            troughcolor=PANEL_ALT,
            background=BLUE,
            bordercolor=PANEL_ALT,
            lightcolor=BLUE,
            darkcolor=BLUE,
        )

    # --------------------------- Layout --------------------------------

    def create_layout(self):
        self.sidebar = tk.Frame(self.root, bg=SIDEBAR, width=244)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=SIDEBAR)
        brand.pack(fill="x", padx=22, pady=(28, 30))

        logo = tk.Canvas(brand, width=42, height=42, bg=SIDEBAR,
                         highlightthickness=0)
        logo.pack(side="left")
        logo.create_oval(3, 3, 39, 39, fill="#172C50", outline=BLUE, width=2)
        logo.create_text(21, 21, text="F", fill="#FFFFFF",
                         font=("DejaVu Sans", 19, "bold"))
        brand_text = tk.Frame(brand, bg=SIDEBAR)
        brand_text.pack(side="left", padx=10)
        tk.Label(brand_text, text="FWAudit", bg=SIDEBAR, fg=TEXT,
                 font=("DejaVu Sans", 19, "bold")).pack(anchor="w")
        tk.Label(brand_text, text="FIREWALL RULE AUDITOR", bg=SIDEBAR,
                 fg=MUTED, font=("DejaVu Sans", 7, "bold")).pack(anchor="w", pady=(2, 0))

        tk.Label(self.sidebar, text="WORKSPACE", bg=SIDEBAR, fg="#63738D",
                 font=("DejaVu Sans", 8, "bold")).pack(anchor="w", padx=25, pady=(0, 10))

        self.nav_buttons = {}
        nav_items = [
            ("◈", "Dashboard", self.show_dashboard),
            ("＋", "New Audit", self.show_audit),
            ("▤", "Audit History", self.show_history),
            ("▧", "Reports", self.show_reports),
            ("ⓘ", "About FWAudit", self.show_about),
        ]
        for icon, label, command in nav_items:
            button = tk.Button(
                self.sidebar, text=f"   {icon}     {label}",
                command=command, anchor="w", bg=SIDEBAR, fg="#B6C3D8",
                activebackground="#172743", activeforeground="#FFFFFF",
                relief="flat", bd=0, padx=18, pady=14,
                font=("DejaVu Sans", 10, "bold"), cursor="hand2",
            )
            button.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[label] = button

        spacer = tk.Frame(self.sidebar, bg=SIDEBAR)
        spacer.pack(fill="both", expand=True)

        read_card = tk.Frame(self.sidebar, bg="#111E32",
                             highlightbackground="#203653", highlightthickness=1)
        read_card.pack(fill="x", padx=15, pady=18)
        tk.Label(read_card, text="●  READ-ONLY MODE", bg="#111E32",
                 fg=GREEN, font=("DejaVu Sans", 8, "bold")).pack(anchor="w", padx=13, pady=(12, 5))
        tk.Label(read_card, text="Configuration files are\nanalyzed, never modified.",
                 bg="#111E32", fg=MUTED, justify="left",
                 font=("DejaVu Sans", 8)).pack(anchor="w", padx=13, pady=(0, 12))

        self.sidebar_footer = tk.Label(
            self.sidebar, text="FWAudit  •  Defensive security",
            bg=SIDEBAR, fg="#64748B", font=("DejaVu Sans", 8)
        )
        self.sidebar_footer.pack(anchor="w", padx=20, pady=(0, 18))

        self.workspace = tk.Frame(self.root, bg=BG)
        self.workspace.pack(side="right", fill="both", expand=True)

        self.topbar = tk.Frame(self.workspace, bg="#0C1423",
                               highlightbackground=BORDER, highlightthickness=1, height=62)
        self.topbar.pack(fill="x")
        self.topbar.pack_propagate(False)

        self.page_name = tk.Label(self.topbar, text="Security Overview",
                                  bg="#0C1423", fg=TEXT,
                                  font=("DejaVu Sans", 10, "bold"))
        self.page_name.pack(side="left", padx=30)

        self.status_text = tk.Label(
            self.topbar, text="●  READ-ONLY ANALYSIS",
            bg="#0C1423", fg=GREEN, font=("DejaVu Sans", 8, "bold")
        )
        self.status_text.pack(side="right", padx=(8, 28))
        tk.Label(self.topbar, text="FIREWALL STATUS",
                 bg="#0C1423", fg=MUTED,
                 font=("DejaVu Sans", 7, "bold")).pack(side="right", padx=(20, 0))

        self.main = tk.Frame(self.workspace, bg=BG)
        self.main.pack(fill="both", expand=True)

    def set_active_nav(self, selected):
        for name, button in self.nav_buttons.items():
            if name == selected:
                button.configure(bg="#192B4A", fg="#FFFFFF",
                                 highlightthickness=0)
            else:
                button.configure(bg=SIDEBAR, fg="#B6C3D8")

    def clear_page(self, page_title="FWAudit"):
        for widget in self.main.winfo_children():
            widget.destroy()
        self.page_name.configure(text=page_title)

    def page_heading(self, title, subtitle, action_text=None, action=None):
        header = tk.Frame(self.main, bg=BG)
        header.pack(fill="x", padx=32, pady=(27, 20))
        left = tk.Frame(header, bg=BG)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text=title, bg=BG, fg=TEXT,
                 font=("DejaVu Sans", 23, "bold")).pack(anchor="w")
        tk.Label(left, text=subtitle, bg=BG, fg=MUTED,
                 font=("DejaVu Sans", 9)).pack(anchor="w", pady=(6, 0))
        if action_text and action:
            self.primary_button(header, action_text, action).pack(side="right", padx=2)

    def panel(self, parent, title=None, subtitle=None):
        outer = tk.Frame(parent, bg=PANEL, highlightbackground=BORDER,
                         highlightthickness=1)
        if title:
            heading = tk.Frame(outer, bg=PANEL)
            heading.pack(fill="x", padx=18, pady=(15, 2))
            tk.Label(heading, text=title, bg=PANEL, fg=TEXT,
                     font=("DejaVu Sans", 10, "bold")).pack(anchor="w")
            if subtitle:
                tk.Label(outer, text=subtitle, bg=PANEL, fg=MUTED,
                         font=("DejaVu Sans", 8)).pack(anchor="w", padx=18, pady=(2, 8))
        return outer

    def primary_button(self, parent, text, command):
        return tk.Button(
            parent, text=text, command=command, bg=BLUE, fg="#FFFFFF",
            activebackground="#2E70D8", activeforeground="#FFFFFF",
            relief="flat", bd=0, padx=17, pady=10,
            font=("DejaVu Sans", 9, "bold"), cursor="hand2"
        )

    def secondary_button(self, parent, text, command):
        return tk.Button(
            parent, text=text, command=command, bg=PANEL_ALT, fg="#D6E2F5",
            activebackground="#263A59", activeforeground="#FFFFFF",
            relief="flat", bd=0, padx=14, pady=9,
            font=("DejaVu Sans", 9, "bold"), cursor="hand2"
        )

    def stat_card(self, parent, title, value, note, accent):
        card = tk.Frame(parent, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        card.pack(side="left", fill="both", expand=True, padx=6, pady=5)
        stripe = tk.Frame(card, bg=accent, height=3)
        stripe.pack(fill="x")
        body = tk.Frame(card, bg=PANEL)
        body.pack(fill="both", expand=True, padx=15, pady=14)
        tk.Label(body, text=title.upper(), bg=PANEL, fg=MUTED,
                 font=("DejaVu Sans", 8, "bold")).pack(anchor="w")
        value_label = tk.Label(body, text=str(value), bg=PANEL, fg=TEXT,
                               font=("DejaVu Sans", 23, "bold"))
        value_label.pack(anchor="w", pady=(8, 2))
        tk.Label(body, text=note, bg=PANEL, fg=accent,
                 font=("DejaVu Sans", 8)).pack(anchor="w")
        return value_label

    # --------------------------- Dashboard ----------------------------

    def show_dashboard(self):
        self.refresh_audit_history()
        self.load_report_history()
        self.set_active_nav("Dashboard")
        self.clear_page("Security Overview")
        self.page_heading(
            "Security Dashboard",
            "A clear view of your latest firewall configuration audit.",
            "＋  Start New Audit", self.show_audit
        )

        counts = self.severity_counts()
        score = self.security_score()
        score_text = f"{score}/100" if score is not None else "—"
        score_note = "Latest audit score" if score is not None else "Run an audit to calculate"

        cards1 = tk.Frame(self.main, bg=BG)
        cards1.pack(fill="x", padx=26)
        cards2 = tk.Frame(self.main, bg=BG)
        cards2.pack(fill="x", padx=26, pady=(2, 8))

        self.stat_card(cards1, "Total Firewall Rules",
                       self.total_rules if self.audit_completed else "—",
                       "Rules in latest audit", BLUE)
        self.stat_card(cards1, "Critical Findings", counts["CRITICAL"],
                       "Requires urgent review", RED)
        self.stat_card(cards1, "High Risk", counts["HIGH"],
                       "Priority remediation", ORANGE)

        self.stat_card(cards2, "Medium Risk", counts["MEDIUM"],
                       "Review recommended", PURPLE)
        self.stat_card(cards2, "Low Risk", counts["LOW"],
                       "Informational / lower risk", CYAN)
        self.stat_card(cards2, "Security Score", score_text,
                       score_note, GREEN)

        lower = tk.Frame(self.main, bg=BG)
        lower.pack(fill="both", expand=True, padx=32, pady=(10, 12))

        severity_panel = self.panel(
            lower, "Finding Severity",
            "Distribution from the most recently completed audit"
        )
        severity_panel.pack(side="left", fill="both", expand=True, padx=(0, 8))
        self.draw_severity_chart(severity_panel, counts)

        trend_panel = self.panel(
            lower, "Audit Trends",
            "Findings recorded in recent audit history"
        )
        trend_panel.pack(side="left", fill="both", expand=True, padx=(8, 0))
        self.draw_trend_chart(trend_panel)

        footer = tk.Frame(self.main, bg=BG)
        footer.pack(fill="x", padx=34, pady=(0, 18))
        latest = self.latest_audit_label()
        tk.Label(footer, text=f"LAST AUDIT   {latest}",
                 bg=BG, fg=MUTED, font=("DejaVu Sans", 8, "bold")).pack(side="left")
        tk.Label(footer, text="Read-only analysis • No firewall rules are changed",
                 bg=BG, fg=GREEN, font=("DejaVu Sans", 8)).pack(side="right")

    def draw_severity_chart(self, parent, counts):
        chart = tk.Canvas(parent, bg=PANEL, height=210, highlightthickness=0)
        chart.pack(fill="both", expand=True, padx=14, pady=(5, 14))
        chart.bind("<Configure>", lambda event: self._draw_severity_canvas(chart, counts))
        self._draw_severity_canvas(chart, counts)

    def _draw_severity_canvas(self, canvas, counts):
        canvas.delete("all")
        width = max(canvas.winfo_width(), 320)
        total = sum(counts.values())
        colors = [("CRITICAL", RED), ("HIGH", ORANGE),
                  ("MEDIUM", PURPLE), ("LOW", CYAN)]
        y = 22
        for label, color in colors:
            value = counts[label]
            canvas.create_oval(8, y + 2, 18, y + 12, fill=color, outline="")
            canvas.create_text(28, y + 7, text=label.title(), fill=MUTED,
                               anchor="w", font=("DejaVu Sans", 9))
            canvas.create_text(width - 45, y + 7, text=str(value), fill=TEXT,
                               anchor="e", font=("DejaVu Sans", 9, "bold"))
            bar_x, bar_y = 28, y + 19
            bar_w = max(80, width - 85)
            canvas.create_rectangle(bar_x, bar_y, bar_x + bar_w, bar_y + 7,
                                    fill=PANEL_ALT, outline="")
            fraction = value / total if total else 0
            if fraction:
                canvas.create_rectangle(bar_x, bar_y,
                                        bar_x + bar_w * fraction, bar_y + 7,
                                        fill=color, outline="")
            y += 43
        if total == 0:
            canvas.create_text(width / 2, 195, text="No findings to visualize yet",
                               fill=MUTED, font=("DejaVu Sans", 9))

    def draw_trend_chart(self, parent):
        canvas = tk.Canvas(parent, bg=PANEL, height=210, highlightthickness=0)
        canvas.pack(fill="both", expand=True, padx=14, pady=(5, 14))
        canvas.bind("<Configure>", lambda event: self._draw_trend_canvas(canvas))
        self._draw_trend_canvas(canvas)

    def _draw_trend_canvas(self, canvas):
        canvas.delete("all")
        width = max(canvas.winfo_width(), 320)
        height = max(canvas.winfo_height(), 210)
        history = list(reversed(self.audit_history[:8]))
        left, right, top, bottom = 32, width - 18, 18, height - 35
        if not history:
            canvas.create_text(width / 2, height / 2,
                               text="Complete an audit to build trend history",
                               fill=MUTED, font=("DejaVu Sans", 9))
            return
        values = [int(item.get("total_findings", 0) or 0) for item in history]
        max_value = max(max(values), 1)
        for step in range(4):
            y = top + (bottom - top) * step / 3
            canvas.create_line(left, y, right, y, fill=BORDER, dash=(2, 4))
        points = []
        for index, value in enumerate(values):
            x = left + (right - left) * (index / max(len(values) - 1, 1))
            y = bottom - (bottom - top) * value / max_value
            points.append((x, y))
            canvas.create_text(x, bottom + 15, text=str(index + 1),
                               fill=MUTED, font=("DejaVu Sans", 8))
        if len(points) > 1:
            for a, b in zip(points, points[1:]):
                canvas.create_line(a[0], a[1], b[0], b[1],
                                   fill=BLUE, width=3, smooth=True)
        for x, y in points:
            canvas.create_oval(x - 4, y - 4, x + 4, y + 4,
                               fill=PURPLE, outline="#FFFFFF", width=1)
        canvas.create_text(left, height - 7, text="Older",
                           fill=MUTED, anchor="w", font=("DejaVu Sans", 8))
        canvas.create_text(right, height - 7, text="Recent",
                           fill=MUTED, anchor="e", font=("DejaVu Sans", 8))

    # --------------------------- New Audit ----------------------------

    def show_audit(self):
        self.set_active_nav("New Audit")
        self.clear_page("New Firewall Audit")
        self.page_heading("New Audit", "Import a firewall CSV export and run a read-only security assessment.")

        content = tk.Frame(self.main, bg=BG)
        content.pack(fill="both", expand=True, padx=32, pady=(0, 20))

        upload = self.panel(content, "Import Firewall Configuration",
                            "Select a CSV export. FWAudit analyzes the file without changing firewall settings.")
        upload.pack(fill="x", pady=(0, 14))

        upload_inner = tk.Frame(upload, bg=PANEL)
        upload_inner.pack(fill="x", padx=18, pady=15)
        tk.Label(upload_inner, text="⇧", bg="#192E50", fg=BLUE,
                 font=("DejaVu Sans", 22, "bold"), width=3, pady=6).pack(side="left", padx=(0, 14))
        file_info = tk.Frame(upload_inner, bg=PANEL)
        file_info.pack(side="left", fill="x", expand=True)
        tk.Label(file_info, text="Firewall CSV file", bg=PANEL, fg=TEXT,
                 font=("DejaVu Sans", 10, "bold")).pack(anchor="w")
        self.file_label = tk.Label(file_info, text="No file selected",
                                   bg=PANEL, fg=MUTED, font=("DejaVu Sans", 8))
        self.file_label.pack(anchor="w", pady=(4, 0))
        self.secondary_button(upload_inner, "Browse CSV", self.select_file).pack(side="right")

        self.progress = ttk.Progressbar(content, mode="indeterminate",
                                         style="FWAudit.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(0, 12))

        results_panel = self.panel(content, "Audit Findings",
                                   "Results from the most recently selected firewall CSV.")
        results_panel.pack(fill="both", expand=True)

        table_wrap = tk.Frame(results_panel, bg=PANEL)
        table_wrap.pack(fill="both", expand=True, padx=15, pady=12)
        columns = ("rule", "severity", "issue", "evidence")
        self.results = ttk.Treeview(table_wrap, columns=columns,
                                    show="headings", height=12,
                                    style="FWAudit.Treeview")
        headings = {"rule": "RULE ID", "severity": "SEVERITY",
                    "issue": "SECURITY ISSUE", "evidence": "EVIDENCE"}
        widths = {"rule": 90, "severity": 110, "issue": 230, "evidence": 520}
        for column in columns:
            self.results.heading(column, text=headings[column])
            self.results.column(column, width=widths[column],
                                anchor="w", stretch=True)
        yscroll = ttk.Scrollbar(table_wrap, orient="vertical",
                                command=self.results.yview)
        self.results.configure(yscrollcommand=yscroll.set)
        self.results.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")
        self.results.tag_configure("CRITICAL", foreground=RED)
        self.results.tag_configure("HIGH", foreground=ORANGE)
        self.results.tag_configure("MEDIUM", foreground=PURPLE)
        self.results.tag_configure("LOW", foreground=CYAN)

        actions = tk.Frame(content, bg=BG)
        actions.pack(fill="x", pady=(12, 0))
        tk.Label(actions, text="Audit runs automatically after selecting a CSV.",
                 bg=BG, fg=MUTED, font=("DejaVu Sans", 8)).pack(side="left")
        self.primary_button(actions, "Save Audit Report", self.save_report).pack(side="right")

        if self.selected_file:
            self.file_label.configure(text=os.path.basename(self.selected_file))

    def select_file(self):
        filename = filedialog.askopenfilename(
            title="Select Firewall CSV",
            filetypes=[("CSV Files", "*.csv")]
        )
        if not filename:
            return

        self.selected_file = filename
        if hasattr(self, "file_label") and self.file_label.winfo_exists():
            self.file_label.config(text=os.path.basename(filename))
        if hasattr(self, "progress") and self.progress.winfo_exists():
            self.progress.start(12)
            self.root.update_idletasks()

        try:
            rules = parse_rules(filename)
            findings = audit_rules(rules)

            self.total_rules = len(rules)
            self.last_findings = findings
            self.audit_completed = True
            self.last_audit_time = datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")

            if hasattr(self, "results") and self.results.winfo_exists():
                for item in self.results.get_children():
                    self.results.delete(item)
                for finding in findings:
                    severity = str(finding.get("severity", "")).upper()
                    self.results.insert(
                        "", "end",
                        values=(finding.get("rule", ""),
                                finding.get("severity", ""),
                                finding.get("issue", ""),
                                finding.get("evidence", "")),
                        tags=(severity,)
                    )

            save_audit("CSV Import", "Firewall CSV", len(rules), findings)
            self.refresh_audit_history()

            if hasattr(self, "progress") and self.progress.winfo_exists():
                self.progress.stop()

            messagebox.showinfo(
                "Audit Completed",
                f"Rules analyzed: {len(rules)}\n"
                f"Findings detected: {len(findings)}\n\n"
                "Audit history saved successfully."
            )
        except (OSError, ValueError, KeyError) as error:
            if hasattr(self, "progress") and self.progress.winfo_exists():
                self.progress.stop()
            messagebox.showerror("Audit Error", str(error))

    # --------------------------- Audit History ------------------------

    def show_history(self):
        self.refresh_audit_history()
        self.set_active_nav("Audit History")
        self.clear_page("Audit History")
        self.page_heading("Audit History", "Review previously completed firewall configuration audits.")

        if not self.audit_history:
            empty = self.panel(self.main, "No audit history yet",
                               "Your completed audits will appear here.")
            empty.pack(fill="x", padx=32, pady=10)
            return

        wrap = self.panel(self.main, "Previous Audits",
                          f"{len(self.audit_history)} audit record(s) stored in the local SQLite database.")
        wrap.pack(fill="both", expand=True, padx=32, pady=(0, 24))
        table_frame = tk.Frame(wrap, bg=PANEL)
        table_frame.pack(fill="both", expand=True, padx=16, pady=15)
        columns = ("id", "platform", "firewall", "rules", "findings", "date", "status")
        table = ttk.Treeview(table_frame, columns=columns, show="headings",
                             height=16, style="FWAudit.Treeview")
        headings = {"id": "ID", "platform": "PLATFORM", "firewall": "FIREWALL",
                    "rules": "RULES", "findings": "FINDINGS",
                    "date": "AUDIT DATE", "status": "STATUS"}
        widths = {"id": 55, "platform": 120, "firewall": 135,
                  "rules": 75, "findings": 90, "date": 190, "status": 100}
        for column in columns:
            table.heading(column, text=headings[column])
            table.column(column, width=widths[column], anchor="w")
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        for audit in self.audit_history:
            table.insert("", "end", values=(
                audit.get("id", ""), audit.get("platform", ""),
                audit.get("firewall_type", ""), audit.get("total_rules", ""),
                audit.get("total_findings", ""), audit.get("audit_date", ""),
                audit.get("status", "")
            ))
        table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    # --------------------------- Reports ------------------------------

    def save_report(self):
        if not self.audit_completed:
            messagebox.showwarning("No Audit", "Please perform an audit first.")
            return
        output = filedialog.asksaveasfilename(
            title="Save Audit Report",
            initialdir=self.reports_dir,
            defaultextension=".txt",
            filetypes=[("Text Report", "*.txt")]
        )
        if not output:
            return
        try:
            generate_report(self.last_findings, self.total_rules, output)
            self.current_report = output
            self.load_report_history()
            messagebox.showinfo("Report Saved", f"Report saved successfully:\n{output}")
        except OSError as error:
            messagebox.showerror("Save Error", str(error))

    def show_reports(self):
        self.load_report_history()
        self.set_active_nav("Reports")
        self.clear_page("Audit Reports")
        self.page_heading("Reports", "Open, review and manage reports generated by FWAudit.",
                          "Open Reports Folder", self.open_reports_folder)

        if not self.report_history:
            empty = self.panel(self.main, "No reports saved yet",
                               "Run an audit and save its report to see it listed here.")
            empty.pack(fill="x", padx=32, pady=10)
            return

        listing = self.panel(self.main, "Saved Reports",
                             f"{len(self.report_history)} text report(s) in the reports folder.")
        listing.pack(fill="both", expand=True, padx=32, pady=(0, 24))
        for path in self.report_history:
            row = tk.Frame(listing, bg=PANEL_ALT,
                           highlightbackground=BORDER, highlightthickness=1)
            row.pack(fill="x", padx=16, pady=6)
            tk.Label(row, text="▤", bg=PANEL_ALT, fg=PURPLE,
                     font=("DejaVu Sans", 17), padx=14, pady=9).pack(side="left")
            tk.Label(row, text=os.path.basename(path), bg=PANEL_ALT, fg=TEXT,
                     font=("DejaVu Sans", 9, "bold")).pack(side="left", fill="x", expand=True)
            self.secondary_button(row, "View Report",
                                  lambda p=path: self.view_report(p)).pack(side="right", padx=(5, 10), pady=8)
            tk.Button(row, text="Delete", command=lambda p=path: self.delete_report(p),
                      bg="#3B202B", fg="#FF9AA5", activebackground="#572633",
                      activeforeground="#FFFFFF", relief="flat", bd=0,
                      padx=12, pady=9, font=("DejaVu Sans", 8, "bold"),
                      cursor="hand2").pack(side="right", padx=5, pady=8)

    def delete_report(self, path):
        confirm = messagebox.askyesno(
            "Delete Report",
            f"Are you sure you want to delete {os.path.basename(path)}?"
        )
        if not confirm:
            return
        try:
            os.remove(path)
            self.load_report_history()
            self.show_reports()
            messagebox.showinfo("Deleted", "Report deleted successfully.")
        except OSError as error:
            messagebox.showerror("Delete Error", str(error))

    def view_report(self, path):
        try:
            with open(path, "r", encoding="utf-8") as file:
                content = file.read()
            window = tk.Toplevel(self.root)
            window.title("FWAudit | Report Viewer")
            window.geometry("900x680")
            window.configure(bg=BG)
            header = tk.Frame(window, bg=SIDEBAR, height=55)
            header.pack(fill="x")
            header.pack_propagate(False)
            tk.Label(header, text=os.path.basename(path), bg=SIDEBAR,
                     fg=TEXT, font=("DejaVu Sans", 10, "bold")).pack(side="left", padx=20, pady=15)
            text_frame = tk.Frame(window, bg=BG)
            text_frame.pack(fill="both", expand=True, padx=16, pady=16)
            text_box = tk.Text(
                text_frame, bg=PANEL, fg="#D8E2F1",
                insertbackground=TEXT, font=("DejaVu Sans Mono", 9),
                wrap="word", relief="flat", padx=16, pady=16,
                spacing1=3, spacing3=3
            )
            scroll = ttk.Scrollbar(text_frame, orient="vertical", command=text_box.yview)
            text_box.configure(yscrollcommand=scroll.set)
            text_box.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            text_box.insert("1.0", content)
            text_box.config(state="disabled")
        except OSError as error:
            messagebox.showerror("Report Error", str(error))

    def open_reports_folder(self):
        try:
            if sys.platform.startswith("linux"):
                subprocess.Popen(["xdg-open", self.reports_dir])
            elif sys.platform == "win32":
                os.startfile(self.reports_dir)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", self.reports_dir])
        except OSError as error:
            messagebox.showerror("Folder Error", str(error))

    # --------------------------- About --------------------------------

    def show_about(self):
        self.set_active_nav("About FWAudit")
        self.clear_page("About FWAudit")
        self.page_heading("About FWAudit", "Firewall Rule Auditor • Defensive security")

        intro = self.panel(self.main, "FWAudit",
                           "A read-only firewall configuration auditing application.")
        intro.pack(fill="x", padx=32, pady=(0, 14))
        tk.Label(
            intro,
            text=("FWAudit analyzes firewall CSV exports to help identify potentially risky "
                  "rules and configuration issues. It stores audit history locally using SQLite "
                  "and can generate a text audit report.\n\n"
                  "The application does not connect to or modify a live firewall. "
                  "All analysis is performed on the imported configuration data."),
            bg=PANEL, fg="#C4D0E2", justify="left", wraplength=850,
            font=("DejaVu Sans", 9), padx=20, pady=18
        ).pack(anchor="w")

        checks = self.panel(self.main, "Current Security Checks",
                            "Checks provided by the existing audit engine.")
        checks.pack(fill="x", padx=32, pady=(0, 14))
        items = [
            "Any-to-Any Allow Rules",
            "Management Port Exposure",
            "Potential Shadowed Rules",
            "Deny Rules with Logging Disabled",
        ]
        for index, item in enumerate(items, 1):
            line = tk.Frame(checks, bg=PANEL)
            line.pack(fill="x", padx=20, pady=7)
            tk.Label(line, text=f"{index:02d}", bg="#1B3153", fg=BLUE,
                     font=("DejaVu Sans", 8, "bold"), padx=9, pady=5).pack(side="left")
            tk.Label(line, text=item, bg=PANEL, fg=TEXT,
                     font=("DejaVu Sans", 9)).pack(side="left", padx=12)

        tech = self.panel(self.main, "Technology Stack")
        tech.pack(fill="x", padx=32, pady=(0, 20))
        tk.Label(tech, text="Python  •  Tkinter  •  SQLite  •  ReportLab",
                 bg=PANEL, fg=PURPLE, font=("DejaVu Sans", 10, "bold"),
                 padx=20, pady=18).pack(anchor="w")


if __name__ == "__main__":
    root = tk.Tk()
    app = FWAuditApp(root)
    root.mainloop()

