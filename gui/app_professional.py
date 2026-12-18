import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os, sys, subprocess, html, csv
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from parser import parse_rules
from checks import audit_rules
from report import generate_report
from database.history import initialize_database, save_audit, get_audit_history

# FWAudit GUI-only redesign. Existing parser, checks, database and CLI are unchanged.
BG="#080D18"; SIDE="#0B1220"; PANEL="#111B2D"; PANEL2="#17243A"
BORDER="#263650"; WHITE="#F2F6FD"; MUTED="#91A0B8"
BLUE="#438BFF"; PURPLE="#9874FF"; CYAN="#39C6D8"
GREEN="#31C48D"; ORANGE="#F4AE54"; RED="#F16D78"

def open_path(path):
    """Open a file or folder with the operating system's default application."""

    target = os.path.abspath(os.fspath(path))

    if not os.path.exists(target):
        raise FileNotFoundError(target)

    if sys.platform.startswith("linux"):
        subprocess.Popen(["xdg-open", target])

    elif sys.platform == "darwin":
        subprocess.Popen(["open", target])

    elif sys.platform == "win32":
        os.startfile(target)

    else:
        raise OSError(
            f"Unsupported operating system: {sys.platform}"
        )


class FWAuditApp:
    def __init__(self, root):
        self.root=root
        root.title("FWAudit | Professional Firewall Rule Auditor")
        root.geometry("1480x920"); root.minsize(1120,720); root.configure(bg=BG)
        self.total_rules=0; self.total_audits=0; self.last_audit_time="Not available"
        self.last_findings=[]; self.current_report=None; self.audit_completed=False; self.audit_scope="Not available"
        self.selected_file=None; self.last_platform="CSV Import"; self.last_firewall="Firewall CSV"
        self.reports_dir=os.path.join(BASE_DIR,"reports"); os.makedirs(self.reports_dir,exist_ok=True)
        self.audit_history=[]; self.report_history=[]
        initialize_database(); self.refresh_data(); self.setup_style(); self.build_shell()
        self.show_dashboard()

    def refresh_data(self):
        self.audit_history=get_audit_history() or []
        self.total_audits=len(self.audit_history)
        self.load_report_history()

    def load_report_history(self):
        self.report_history=[]
        for name in sorted(os.listdir(self.reports_dir),reverse=True):
            path=os.path.join(self.reports_dir,name)
            if os.path.isfile(path) and name.lower().endswith((".txt",".pdf",".html",".csv")):
                self.report_history.append(path)

    def setup_style(self):
        s=ttk.Style(); s.theme_use("clam")
        s.configure("FA.Treeview",background=PANEL,foreground=WHITE,fieldbackground=PANEL,
                    rowheight=36,borderwidth=0,font=("DejaVu Sans",9))
        s.configure("FA.Treeview.Heading",background=PANEL2,foreground="#DCE6F5",
                    relief="flat",font=("DejaVu Sans",9,"bold"),padding=10)
        s.map("FA.Treeview",background=[("selected","#294675")],foreground=[("selected","white")])
        s.configure("FA.Vertical.TScrollbar",background=PANEL2,troughcolor=BG,arrowcolor=MUTED)
        s.configure("FA.Horizontal.TProgressbar",troughcolor=PANEL2,background=BLUE,
                    bordercolor=PANEL2,lightcolor=BLUE,darkcolor=BLUE)

    def build_shell(self):
        self.sidebar=tk.Frame(self.root,bg=SIDE,width=250); self.sidebar.pack(side="left",fill="y")
        self.sidebar.pack_propagate(False)
        brand=tk.Frame(self.sidebar,bg=SIDE); brand.pack(fill="x",padx=20,pady=(25,28))
        logo=tk.Canvas(brand,width=44,height=44,bg=SIDE,highlightthickness=0); logo.pack(side="left")
        logo.create_oval(3,3,41,41,fill="#172C50",outline=BLUE,width=2)
        logo.create_text(22,22,text="F",fill="white",font=("DejaVu Sans",20,"bold"))
        b=tk.Frame(brand,bg=SIDE); b.pack(side="left",padx=10)
        tk.Label(b,text="FWAudit",bg=SIDE,fg=WHITE,font=("DejaVu Sans",19,"bold")).pack(anchor="w")
        tk.Label(b,text="FIREWALL RULE AUDITOR",bg=SIDE,fg=MUTED,font=("DejaVu Sans",7,"bold")).pack(anchor="w")
        self.nav={}
        groups=[
            ("OVERVIEW",[("◈","Dashboard",self.show_dashboard)]),
            ("AUDIT WORKSPACE",[("＋","New Audit",self.show_audit),("▦","Findings",self.show_findings),
                               ("⌁","Vulnerability Assessment",self.show_vulnerabilities)]),
            ("MANAGEMENT",[("▧","Manage Rules",self.show_manage_rules),
                           ("◷","Audit History",self.show_history),("▤","Reports",self.show_reports),
                           ("⇄","Compare Audits",self.show_compare)]),
            ("SYSTEM",[("ⓘ","About FWAudit",self.show_about)])
        ]
        for group,items in groups:
            tk.Label(self.sidebar,text=group,bg=SIDE,fg="#62738E",
                     font=("DejaVu Sans",8,"bold")).pack(anchor="w",padx=23,pady=(10,6))
            for icon,label,func in items:
                btn=tk.Button(self.sidebar,text=f"  {icon}    {label}",command=func,anchor="w",
                    bg=SIDE,fg="#B9C6DA",activebackground="#1A2B48",activeforeground="white",
                    relief="flat",bd=0,padx=13,pady=11,font=("DejaVu Sans",9,"bold"),cursor="hand2")
                btn.pack(fill="x",padx=10,pady=2); self.nav[label]=btn
        tk.Frame(self.sidebar,bg=SIDE).pack(fill="both",expand=True)
        mode=tk.Frame(self.sidebar,bg="#111F32",highlightbackground="#263B59",highlightthickness=1)
        mode.pack(fill="x",padx=14,pady=14)
        tk.Label(mode,text="●  READ-ONLY MODE",bg="#111F32",fg=GREEN,
                 font=("DejaVu Sans",8,"bold")).pack(anchor="w",padx=12,pady=(11,4))
        tk.Label(mode,text="Imported configuration is analyzed.\nFirewall settings are never changed.",
                 bg="#111F32",fg=MUTED,justify="left",font=("DejaVu Sans",8)).pack(anchor="w",padx=12,pady=(0,11))
        tk.Label(self.sidebar,text="FWAudit • Defensive Security",bg=SIDE,fg="#62738E",
                 font=("DejaVu Sans",8)).pack(anchor="w",padx=19,pady=(0,15))

        self.work=tk.Frame(self.root,bg=BG); self.work.pack(side="right",fill="both",expand=True)
        top=tk.Frame(self.work,bg="#0C1423",height=60,highlightbackground=BORDER,highlightthickness=1)
        top.pack(fill="x"); top.pack_propagate(False)
        self.top_title=tk.Label(top,text="Security Overview",bg="#0C1423",fg=WHITE,
                                font=("DejaVu Sans",10,"bold")); self.top_title.pack(side="left",padx=28)
        tk.Label(top,text="LOCAL FILE ANALYSIS",bg="#0C1423",fg=MUTED,
                 font=("DejaVu Sans",7,"bold")).pack(side="right",padx=(10,25))
        tk.Label(top,text="●  READ-ONLY",bg="#0C1423",fg=GREEN,
                 font=("DejaVu Sans",8,"bold")).pack(side="right")
        self.main=tk.Frame(self.work,bg=BG); self.main.pack(fill="both",expand=True)

    def active(self,name,title):
        for n,b in self.nav.items(): b.configure(bg="#1A2B48" if n==name else SIDE,fg="white" if n==name else "#B9C6DA")
        self.top_title.configure(text=title)
        for w in self.main.winfo_children(): w.destroy()

    def heading(self,title,sub,button=None,cmd=None):
        f=tk.Frame(self.main,bg=BG); f.pack(fill="x",padx=30,pady=(24,17))
        left=tk.Frame(f,bg=BG); left.pack(side="left",fill="x",expand=True)
        tk.Label(left,text=title,bg=BG,fg=WHITE,font=("DejaVu Sans",22,"bold")).pack(anchor="w")
        tk.Label(left,text=sub,bg=BG,fg=MUTED,font=("DejaVu Sans",9)).pack(anchor="w",pady=(5,0))
        if button: self.btn(f,button,cmd).pack(side="right",padx=2)

    def panel(self,parent,title,subtitle=""):
        p=tk.Frame(parent,bg=PANEL,highlightbackground=BORDER,highlightthickness=1)
        h=tk.Frame(p,bg=PANEL); h.pack(fill="x",padx=16,pady=(13,3))
        tk.Label(h,text=title,bg=PANEL,fg=WHITE,font=("DejaVu Sans",10,"bold")).pack(anchor="w")
        if subtitle: tk.Label(p,text=subtitle,bg=PANEL,fg=MUTED,font=("DejaVu Sans",8)).pack(anchor="w",padx=16,pady=(2,7))
        return p

    def btn(self,parent,text,command,secondary=False):
        return tk.Button(parent,text=text,command=command,bg=PANEL2 if secondary else BLUE,
            fg="#DCE7F7" if secondary else "white",activebackground="#2B4164" if secondary else "#2F70D3",
            activeforeground="white",relief="flat",bd=0,padx=14,pady=9,
            font=("DejaVu Sans",9,"bold"),cursor="hand2")

    def counts(self):
        c={"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        for x in self.last_findings:
            sev=str(x.get("severity","")).upper()
            if sev in c: c[sev]+=1
        return c

    def score(self):
        if not self.audit_completed: return None
        c=self.counts()
        return max(0,100-(c["CRITICAL"]*25+c["HIGH"]*12+c["MEDIUM"]*5+c["LOW"]*2))

    def stat(self,parent,title,value,note,color):
        f=tk.Frame(parent,bg=PANEL,highlightbackground=BORDER,highlightthickness=1)
        f.pack(side="left",fill="both",expand=True,padx=5,pady=5)
        tk.Frame(f,bg=color,height=3).pack(fill="x")
        inner=tk.Frame(f,bg=PANEL); inner.pack(fill="both",expand=True,padx=13,pady=12)
        tk.Label(inner,text=title.upper(),bg=PANEL,fg=MUTED,font=("DejaVu Sans",8,"bold")).pack(anchor="w")
        tk.Label(inner,text=str(value),bg=PANEL,fg=WHITE,font=("DejaVu Sans",22,"bold")).pack(anchor="w",pady=(7,1))
        tk.Label(inner,text=note,bg=PANEL,fg=color,font=("DejaVu Sans",8)).pack(anchor="w")

    # Dashboard with 6 cards, donut-style pie and audit trend plot
    def show_dashboard(self):
        self.refresh_data(); self.active("Dashboard","Security Overview")
        self.heading("Security Dashboard","Firewall posture overview based on the latest imported audit.",
                     "＋  New Audit",self.show_audit)
        c=self.counts()
        for values in [
            [("Total Firewall Rules",self.total_rules if self.audit_completed else "—","Latest analyzed file",BLUE),
             ("Critical Findings",c["CRITICAL"],"Urgent review",RED),
             ("High Risk",c["HIGH"],"Priority review",ORANGE)],
            [("Medium Risk",c["MEDIUM"],"Review recommended",PURPLE),
             ("Low Risk",c["LOW"],"Lower severity",CYAN),
             ("Security Score",f'{self.score()}/100' if self.score() is not None else "—","Heuristic estimate",GREEN)]
        ]:
            row=tk.Frame(self.main,bg=BG); row.pack(fill="x",padx=25)
            for v in values: self.stat(row,*v)
        charts=tk.Frame(self.main,bg=BG); charts.pack(fill="both",expand=True,padx=30,pady=(10,8))
        left=self.panel(charts,"Finding Severity","Severity distribution from latest audit")
        left.pack(side="left",fill="both",expand=True,padx=(0,7))
        right=self.panel(charts,"Audit Activity","Finding totals from saved audit records")
        right.pack(side="left",fill="both",expand=True,padx=(7,0))
        self.pie(left,c); self.trend(right)
        foot=tk.Frame(self.main,bg=BG); foot.pack(fill="x",padx=32,pady=(0,15))
        last=self.audit_history[0].get("audit_date","Not available") if self.audit_history else self.last_audit_time
        tk.Label(foot,text=f"LAST AUDIT   {last}",bg=BG,fg=MUTED,font=("DejaVu Sans",8,"bold")).pack(side="left")
        tk.Label(foot,text="Read-only • No live firewall connection",bg=BG,fg=GREEN,font=("DejaVu Sans",8)).pack(side="right")

    def pie(self,parent,c):
        cv=tk.Canvas(parent,bg=PANEL,height=245,highlightthickness=0); cv.pack(fill="both",expand=True,padx=10,pady=8)
        def draw(_=None):
            cv.delete("all"); w=max(cv.winfo_width(),350); total=sum(c.values())
            colors=[RED,ORANGE,PURPLE,CYAN]; labels=["Critical","High","Medium","Low"]
            vals=[c[k.upper()] for k in labels]
            x0,y0=25,25; d=155; start=90
            if total:
                for val,col in zip(vals,colors):
                    extent=360*val/total
                    if extent: cv.create_arc(x0,y0,x0+d,y0+d,start=start,extent=-extent,fill=col,outline=PANEL,width=2,style="pieslice")
                    start-=extent
                cv.create_oval(x0+43,y0+43,x0+d-43,y0+d-43,fill=PANEL,outline=PANEL)
                cv.create_text(x0+d/2,y0+d/2-7,text=str(total),fill=WHITE,font=("DejaVu Sans",19,"bold"))
                cv.create_text(x0+d/2,y0+d/2+15,text="FINDINGS",fill=MUTED,font=("DejaVu Sans",7,"bold"))
            else:
                cv.create_oval(x0,y0,x0+d,y0+d,outline=BORDER,width=18)
                cv.create_text(x0+d/2,y0+d/2,text="No data",fill=MUTED,font=("DejaVu Sans",10))
            lx=215
            for i,(lab,val,col) in enumerate(zip(labels,vals,colors)):
                yy=52+i*42
                cv.create_oval(lx,yy,lx+10,yy+10,fill=col,outline="")
                cv.create_text(lx+19,yy+5,text=lab,anchor="w",fill=MUTED,font=("DejaVu Sans",9))
                cv.create_text(w-22,yy+5,text=str(val),anchor="e",fill=WHITE,font=("DejaVu Sans",9,"bold"))
        cv.bind("<Configure>",draw); draw()

    def trend(self,parent):
        cv=tk.Canvas(parent,bg=PANEL,height=245,highlightthickness=0); cv.pack(fill="both",expand=True,padx=10,pady=8)
        def draw(_=None):
            cv.delete("all"); w=max(cv.winfo_width(),350); h=max(cv.winfo_height(),230)
            records=list(reversed(self.audit_history[:8]))
            if not records:
                cv.create_text(w/2,h/2,text="Complete audits to populate this chart",fill=MUTED,font=("DejaVu Sans",9)); return
            vals=[int(a.get("total_findings",0) or 0) for a in records]; maxv=max(max(vals),1)
            l,r,t,b=35,w-18,20,h-38
            for i in range(4):
                y=t+(b-t)*i/3; cv.create_line(l,y,r,y,fill=BORDER,dash=(2,4))
            pts=[]
            for i,v in enumerate(vals):
                x=l+(r-l)*i/max(len(vals)-1,1); y=b-(b-t)*v/maxv; pts.append((x,y))
            for a,z in zip(pts,pts[1:]): cv.create_line(*a,*z,fill=BLUE,width=3,smooth=True)
            for x,y in pts: cv.create_oval(x-4,y-4,x+4,y+4,fill=PURPLE,outline="white")
            cv.create_text(l,b+17,text="Older",anchor="w",fill=MUTED,font=("DejaVu Sans",8))
            cv.create_text(r,b+17,text="Recent",anchor="e",fill=MUTED,font=("DejaVu Sans",8))
        cv.bind("<Configure>",draw); draw()

    # New Audit
    def show_audit(self):
        self.active("New Audit","New Firewall Audit")
        self.heading("New Audit","Import and audit firewall configurations across supported platforms.")
        p=self.panel(self.main,"Configuration Import","Read-only CSV, Linux firewall and Windows Firewall JSON imports.")
        p.pack(fill="x",padx=30,pady=(0,12))
        row=tk.Frame(p,bg=PANEL); row.pack(fill="x",padx=17,pady=15)
        tk.Label(row,text="⇧",bg="#1A3154",fg=BLUE,font=("DejaVu Sans",22,"bold"),padx=12,pady=5).pack(side="left",padx=(0,12))
        info=tk.Frame(row,bg=PANEL); info.pack(side="left",fill="x",expand=True)
        tk.Label(info,text="Firewall CSV",bg=PANEL,fg=WHITE,font=("DejaVu Sans",10,"bold")).pack(anchor="w")
        self.file_label=tk.Label(info,text=os.path.basename(self.selected_file) if self.selected_file else "No file selected",
                                 bg=PANEL,fg=MUTED,font=("DejaVu Sans",8)); self.file_label.pack(anchor="w",pady=4)
        self.btn(row,"Browse CSV",self.select_file,True).pack(side="right")


        self.progress=ttk.Progressbar(self.main,mode="indeterminate",style="FA.Horizontal.TProgressbar")
        self.progress.pack(fill="x",padx=30,pady=(0,12))
        tablepanel=self.panel(self.main,"Audit Findings","Findings detected by the existing FWAudit security engine.")
        tablepanel.pack(fill="both",expand=True,padx=30,pady=(0,18))
        self.results=self.make_table(tablepanel,[("rule","RULE ID",90),("severity","SEVERITY",110),("issue","SECURITY ISSUE",240),("evidence","EVIDENCE",600)],height=12)
        actions=tk.Frame(self.main,bg=BG); actions.pack(fill="x",padx=30,pady=(0,15))
        tk.Label(actions,text="Select a firewall CSV configuration to audit.",bg=BG,fg=MUTED,font=("DejaVu Sans",8)).pack(side="left")
        self.btn(actions,"Generate Detailed Report",self.save_report).pack(side="right")

    def make_table(self,parent,cols,height=14):
        wrap=tk.Frame(parent,bg=PANEL); wrap.pack(fill="both",expand=True,padx=14,pady=12)
        names=[x[0] for x in cols]; tree=ttk.Treeview(wrap,columns=names,show="headings",height=height,style="FA.Treeview")
        for key,label,width in cols: tree.heading(key,text=label); tree.column(key,width=width,anchor="w",stretch=True)
        sy=ttk.Scrollbar(wrap,orient="vertical",command=tree.yview,style="FA.Vertical.TScrollbar")
        tree.configure(yscrollcommand=sy.set); tree.pack(side="left",fill="both",expand=True); sy.pack(side="right",fill="y")
        for sev,col in [("CRITICAL",RED),("HIGH",ORANGE),("MEDIUM",PURPLE),("LOW",CYAN)]: tree.tag_configure(sev,foreground=col)
        return tree


    def select_file(self):
        filename=filedialog.askopenfilename(title="Select Firewall CSV",filetypes=[("CSV Files","*.csv")])
        if not filename: return
        self.selected_file=filename
        if hasattr(self,"file_label") and self.file_label.winfo_exists(): self.file_label.configure(text=os.path.basename(filename))
        if hasattr(self,"progress") and self.progress.winfo_exists(): self.progress.start(12); self.root.update_idletasks()
        try:
            rules=parse_rules(filename); findings=audit_rules(rules)
            self.total_rules=len(rules); self.last_findings=findings; self.audit_completed=True
            self.last_audit_time=datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")
            self.last_platform="CSV Import"; self.last_firewall="Firewall CSV"
            if hasattr(self,"results") and self.results.winfo_exists():
                for i in self.results.get_children(): self.results.delete(i)
                for f in findings:
                    sev=str(f.get("severity","")).upper()
                    self.results.insert("","end",values=(f.get("rule",""),f.get("severity",""),f.get("issue",""),f.get("evidence","")),tags=(sev,))
            save_audit("CSV Import","Firewall CSV",len(rules),findings); self.refresh_data()
            if hasattr(self,"progress") and self.progress.winfo_exists(): self.progress.stop()
            messagebox.showinfo("Audit Completed",f"Rules analyzed: {len(rules)}\nFindings detected: {len(findings)}\nAudit history saved.")
        except (OSError,ValueError,KeyError) as e:
            if hasattr(self,"progress") and self.progress.winfo_exists(): self.progress.stop()
            messagebox.showerror("Audit Error",str(e))

    # Findings and vulnerability screens use actual current-session findings only.
    def show_findings(self):
        self.active("Findings","Security Findings"); self.heading("Security Findings","Detailed findings from the latest audit.")
        if not self.audit_completed:
            self.empty_state("No current findings","Import a firewall CSV to populate the findings register."); return
        p=self.panel(self.main,"Findings Register",f"{len(self.last_findings)} finding(s) in the latest imported file.")
        p.pack(fill="both",expand=True,padx=30,pady=(0,20))
        self.results=self.make_table(p,[("rule","RULE",80),("severity","SEVERITY",110),("issue","ISSUE",250),("evidence","EVIDENCE",570)],16)
        for f in self.last_findings:
            sev=str(f.get("severity","")).upper()
            self.results.insert("","end",values=(f.get("rule",""),f.get("severity",""),f.get("issue",""),f.get("evidence","")),tags=(sev,))

    def show_vulnerabilities(self):
        self.active("Vulnerability Assessment","Vulnerability Assessment")
        self.heading("Vulnerability Assessment","Risk-oriented view of findings produced by the existing audit checks.")
        if not self.audit_completed:
            self.empty_state("Assessment unavailable","Run an audit first. No sample vulnerabilities are fabricated."); return
        c=self.counts(); score=self.score()
        summary=self.panel(self.main,"Assessment Summary","Calculated from the latest audit findings; this is a heuristic, not a certified security rating.")
        summary.pack(fill="x",padx=30,pady=(0,12))
        line=tk.Frame(summary,bg=PANEL); line.pack(fill="x",padx=18,pady=15)
        for label,val,col in [("HEURISTIC SCORE",f"{score}/100",GREEN),("CRITICAL",c["CRITICAL"],RED),("HIGH",c["HIGH"],ORANGE),("MEDIUM",c["MEDIUM"],PURPLE),("LOW",c["LOW"],CYAN)]:
            item=tk.Frame(line,bg=PANEL); item.pack(side="left",expand=True,fill="x")
            tk.Label(item,text=label,bg=PANEL,fg=MUTED,font=("DejaVu Sans",8,"bold")).pack(anchor="w")
            tk.Label(item,text=str(val),bg=PANEL,fg=col,font=("DejaVu Sans",18,"bold")).pack(anchor="w",pady=5)
        detail=self.panel(self.main,"Detected Vulnerability / Configuration Findings","The application does not infer CVE identifiers or exploitability beyond its configured checks.")
        detail.pack(fill="both",expand=True,padx=30,pady=(0,20))
        for f in self.last_findings:
            sev=str(f.get("severity","")).upper()
            r=tk.Frame(detail,bg=PANEL2); r.pack(fill="x",padx=14,pady=4)
            tk.Label(r,text=sev,bg=PANEL2,fg={"CRITICAL":RED,"HIGH":ORANGE,"MEDIUM":PURPLE,"LOW":CYAN}.get(sev,MUTED),
                     font=("DejaVu Sans",8,"bold"),width=10).pack(side="left",padx=8,pady=10)
            tk.Label(r,text=str(f.get("issue","")),bg=PANEL2,fg=WHITE,font=("DejaVu Sans",9,"bold")).pack(side="left",padx=8)

    def empty_state(self,title,sub):
        p=self.panel(self.main,title,sub); p.pack(fill="x",padx=30,pady=8)

    # History / compare
    def show_history(self):
        self.refresh_data(); self.active("Audit History","Audit History")
        self.heading("Audit History","Previously completed firewall CSV audits.")
        if not self.audit_history: self.empty_state("No audit history","Completed audits will appear here."); return
        p=self.panel(self.main,"Audit Records",f"{len(self.audit_history)} record(s) stored in SQLite.")
        p.pack(fill="both",expand=True,padx=30,pady=(0,20))
        tree=self.make_table(p,[("id","ID",55),("platform","PLATFORM",120),("firewall","FIREWALL",140),("rules","RULES",80),("findings","FINDINGS",90),("date","DATE / TIME",190),("status","STATUS",100)],16)
        for a in self.audit_history:
            tree.insert("","end",values=(a.get("id",""),a.get("platform",""),a.get("firewall_type",""),a.get("total_rules",""),a.get("total_findings",""),a.get("audit_date",""),a.get("status","")))

    def show_compare(self):
        self.refresh_data(); self.active("Compare Audits","Compare Audits")
        self.heading("Compare Audits","Side-by-side summary of saved audit records.")
        if len(self.audit_history)<2: self.empty_state("Not enough audit records","At least two saved audits are required for a comparison."); return
        p=self.panel(self.main,"Recent Audit Comparison","Comparison is limited to summary fields stored by the existing database.")
        p.pack(fill="both",expand=True,padx=30,pady=(0,20))
        tree=self.make_table(p,[("id","AUDIT ID",80),("date","DATE / TIME",200),("rules","RULES",100),("findings","FINDINGS",120),("status","STATUS",120)],12)
        for a in self.audit_history[:10]:
            tree.insert("","end",values=(a.get("id",""),a.get("audit_date",""),a.get("total_rules",""),a.get("total_findings",""),a.get("status","")))

    # Report content is assembled from real current audit fields.
    def report_data(self):
        c=self.counts(); score=self.score()
        total=len(self.last_findings)
        scope=getattr(self, "audit_scope", "Not available")
        rating=("Not assessed" if score is None else
                "Low observed finding score" if score>=85 else
                "Moderate observed finding score" if score>=65 else
                "Elevated observed finding score" if score>=40 else "High observed finding score")
        return {"date":self.last_audit_time,"scope":scope,"rules":self.total_rules,
                "findings":total,"counts":c,"score":score,"rating":rating,
                "items":self.last_findings}

    def report_text(self):
        d=self.report_data(); c=d["counts"]
        lines=[
            "FWAudit | FIREWALL SECURITY AUDIT REPORT",
            "="*64,"EXECUTIVE SUMMARY",
            f"Action / Audit Date & Time: {d['date']}",
            f"Scope: Imported CSV file — {d['scope']}",
            "Analysis Mode: Read-only imported firewall configuration",
            f"Firewall Rules Analyzed: {d['rules']}",
            f"Total Findings: {d['findings']}",
            f"Security Rating: {d['rating']}",
            f"Heuristic Security Score: {d['score'] if d['score'] is not None else 'Not available'}",
            "", "SEVERITY SUMMARY",
            f"Critical: {c['CRITICAL']}",f"High: {c['HIGH']}",
            f"Medium: {c['MEDIUM']}",f"Low: {c['LOW']}",
            "", "VULNERABILITY / CONFIGURATION FINDINGS",
            "-"*64
        ]
        if not d["items"]: lines.append("No findings were returned by the configured checks.")
        for i,f in enumerate(d["items"],1):
            lines += [f"{i}. {f.get('issue','Finding')}",
                      f"   Rule: {f.get('rule','Not specified')}",
                      f"   Severity: {f.get('severity','Not specified')}",
                      f"   Evidence: {f.get('evidence','Not specified')}",""]
        lines += ["TECHNICAL DETAILS",
                  "Checks represented are those implemented in the existing FWAudit checks module.",
                  "The report does not claim live firewall verification, CVE mapping, or exploit validation.",
                  "The imported configuration was not modified.","",
                  "LIMITATIONS",
                  "The rating is a simple heuristic based on finding severity counts, not a certified risk score.",
                  "Scope details are limited to the imported file and fields available to the current GUI."]
        return "\n".join(lines)

    def save_report(self):
        if not self.audit_completed:
            messagebox.showwarning("No Audit","Please import and audit a firewall CSV first."); return
        path=filedialog.asksaveasfilename(title="Save FWAudit Detailed Report",initialdir=self.reports_dir,
            defaultextension=".pdf",filetypes=[("PDF Report","*.pdf"),("CSV Report","*.csv"),("HTML Report","*.html"),("Text Report","*.txt")])
        if not path: return
        ext=os.path.splitext(path)[1].lower()
        try:
            text=self.report_text()
            if ext==".txt":
                # Preserve the existing report generator for its native TXT output.
                generate_report(self.last_findings,self.total_rules,path)
                # Add GUI-available audit metadata and detailed sections.
                with open(path,"a",encoding="utf-8") as f: f.write("\n\n"+text)
            elif ext==".csv":
                fields = ["rule", "severity", "issue", "evidence"]

                with open(path, "w", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(f, fieldnames=fields)
                    writer.writeheader()

                    writer.writerows(
                        {
                            field: item.get(field, "")
                            for field in fields
                        }
                        for item in self.last_findings
                    )

            elif ext==".html":
                body=html.escape(text)
                with open(path,"w",encoding="utf-8") as f:
                    f.write("""<!doctype html><html><head><meta charset="utf-8"><title>FWAudit Report</title>
                    <style>body{background:#08111f;color:#e7eef9;font:15px Arial;margin:40px}
                    main{max-width:1000px;margin:auto;background:#111d30;padding:32px;border:1px solid #293b58;border-radius:14px}
                    h1{color:#79aaff}pre{white-space:pre-wrap;line-height:1.65;font:14px monospace}</style></head>
                    <body><main><h1>FWAudit Security Audit</h1><pre>"""+body+"</pre></main></body></html>")
            elif ext==".pdf":
                from reportlab.lib.pagesizes import A4
                from reportlab.lib import colors
                from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
                from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
                from reportlab.lib.units import mm
                doc=SimpleDocTemplate(path,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm)
                styles=getSampleStyleSheet()
                title=ParagraphStyle("FTitle",parent=styles["Title"],textColor=colors.HexColor("#2457A6"),spaceAfter=16)
                normal=ParagraphStyle("FBody",parent=styles["Code"],fontName="Courier",fontSize=8.2,leading=12,textColor=colors.HexColor("#18243A"))
                story=[Paragraph("FWAudit — Firewall Security Audit Report",title),Spacer(1,5)]
                for line in text.splitlines():
                    story.append(Paragraph(html.escape(line) if line else "&nbsp;",normal))
                doc.build(story)
            else: raise ValueError("Choose PDF, HTML or TXT format.")
            self.current_report=path; self.load_report_history()
            messagebox.showinfo("Report Saved",f"Detailed report saved:\n{path}")
        except ImportError:
            messagebox.showerror("PDF Dependency Missing","PDF export needs ReportLab. Choose HTML or TXT, or install python3-reportlab.")
        except (OSError,ValueError) as e: messagebox.showerror("Report Error",str(e))

    def show_reports(self):
        self.load_report_history(); self.active("Reports","Reports & Exports")
        self.heading("Reports & Exports","Executive summaries, vulnerability findings and technical audit details.",
                     "Open Reports Folder",self.open_reports_folder)
        if self.audit_completed:
            p=self.panel(self.main,"Current Audit Report","Save a detailed report using the actual latest audit results.")
            p.pack(fill="x",padx=30,pady=(0,12))
            row=tk.Frame(p,bg=PANEL); row.pack(fill="x",padx=16,pady=14)
            tk.Label(row,text=f"{os.path.basename(self.selected_file or 'Imported CSV')}  •  {self.last_audit_time}",
                     bg=PANEL,fg=WHITE,font=("DejaVu Sans",9,"bold")).pack(side="left")
            self.btn(row,"Save / Export Report",self.save_report).pack(side="right")
        p=self.panel(self.main,"Saved Reports","Open or delete reports saved in the reports folder.")
        p.pack(fill="both",expand=True,padx=30,pady=(0,20))
        if not self.report_history:
            tk.Label(p,text="No saved reports yet.",bg=PANEL,fg=MUTED,font=("DejaVu Sans",9)).pack(anchor="w",padx=18,pady=18)
        for path in self.report_history:
            r=tk.Frame(p,bg=PANEL2); r.pack(fill="x",padx=14,pady=5)
            tk.Label(r,text="▤",bg=PANEL2,fg=PURPLE,font=("DejaVu Sans",17),padx=12,pady=8).pack(side="left")
            tk.Label(r,text=os.path.basename(path),bg=PANEL2,fg=WHITE,font=("DejaVu Sans",9,"bold")).pack(side="left",fill="x",expand=True)
            self.btn(r,"View",lambda p=path:self.view_report(p),True).pack(side="right",padx=6,pady=7)
            tk.Button(r,text="Delete",command=lambda p=path:self.delete_report(p),bg="#40222D",fg="#FF9BA7",
                      activebackground="#592A39",relief="flat",bd=0,padx=11,pady=8,
                      font=("DejaVu Sans",8,"bold"),cursor="hand2").pack(side="right",padx=5,pady=7)

    def view_report(self,path):
        try:
            with open(path,"r",encoding="utf-8") as f: content=f.read()
            self.report_window(path,content)
        except UnicodeDecodeError:
            # PDF is opened with the system's configured PDF viewer.
            try: open_path(path)
            except OSError as e: messagebox.showerror("Open Report",str(e))
        except OSError as e: messagebox.showerror("Open Report",str(e))

    def report_window(self,path,content):
        win=tk.Toplevel(self.root); win.title("FWAudit | Report Viewer"); win.geometry("900x700"); win.configure(bg=BG)
        head=tk.Frame(win,bg=SIDE,height=55); head.pack(fill="x"); head.pack_propagate(False)
        tk.Label(head,text=os.path.basename(path),bg=SIDE,fg=WHITE,font=("DejaVu Sans",10,"bold")).pack(side="left",padx=18,pady=15)
        frame=tk.Frame(win,bg=BG); frame.pack(fill="both",expand=True,padx=14,pady=14)
        t=tk.Text(frame,bg=PANEL,fg="#DCE6F5",insertbackground=WHITE,font=("DejaVu Sans Mono",9),
                  wrap="word",relief="flat",padx=16,pady=16)
        sy=ttk.Scrollbar(frame,orient="vertical",command=t.yview); t.configure(yscrollcommand=sy.set)
        t.pack(side="left",fill="both",expand=True); sy.pack(side="right",fill="y")
        t.insert("1.0",content); t.configure(state="disabled")

    def delete_report(self,path):
        if not messagebox.askyesno("Delete Report",f"Delete {os.path.basename(path)}?"): return
        try: os.remove(path); self.show_reports()
        except OSError as e: messagebox.showerror("Delete Error",str(e))

    def open_reports_folder(self):
        try: open_path(self.reports_dir)
        except (OSError,AttributeError) as e: messagebox.showerror("Folder Error",str(e))

    def show_about(self):
        self.active("About FWAudit","About FWAudit")
        self.heading("About FWAudit","Firewall Rule Auditor • Defensive security")
        p=self.panel(self.main,"FWAudit","Read-only firewall configuration analysis.")
        p.pack(fill="x",padx=30,pady=(0,12))
        tk.Label(p,text=("FWAudit imports firewall CSV exports, analyzes rules using its configured checks, "
                         "and stores audit summaries in SQLite. It does not connect to or modify a live firewall.\n\n"
                         "Current checks: Any-to-Any Allow Rules; Management Port Exposure; Potential Shadowed Rules; "
                         "Deny Rules with Logging Disabled.\n\nTechnology: Python, Tkinter, SQLite and ReportLab."),
                 bg=PANEL,fg="#C7D4E7",justify="left",wraplength=900,font=("DejaVu Sans",9),
                 padx=20,pady=20).pack(anchor="w")


    # ---------------------------------------------------------
    # MANAGE RULES - LOCAL CSV DATASET MANAGEMENT
    # ---------------------------------------------------------

    def show_manage_rules(self):
        self.active("Manage Rules", "Manage Firewall Rules")
        self.heading(
            "Manage Firewall Rules",
            "Manage your local CSV dataset. Live firewall settings are never changed.",
            "＋  Load CSV",
            self.load_rules_file
        )

        toolbar = tk.Frame(self.main, bg=BG)
        toolbar.pack(fill="x", padx=30, pady=(0, 12))

        self.btn(toolbar, "＋ Add Rule", self.add_rule).pack(side="left", padx=(0, 7))
        self.btn(toolbar, "Edit Selected", self.edit_rule, True).pack(side="left", padx=7)
        self.btn(toolbar, "Delete Selected", self.delete_rule, True).pack(side="left", padx=7)
        self.btn(toolbar, "Save Changes", self.save_rules, True).pack(side="left", padx=7)
        self.btn(toolbar, "Run Audit", self.audit_managed_rules).pack(side="right")

        self.rules_file_label = tk.Label(
            self.main,
            text=f"File: {self.rules_file if hasattr(self, 'rules_file') else 'No CSV loaded'}",
            bg=BG, fg=MUTED, font=("DejaVu Sans", 8)
        )
        self.rules_file_label.pack(anchor="w", padx=32, pady=(0, 8))

        p = self.panel(
            self.main,
            "Firewall Rule Dataset",
            "Select a row to edit or delete. Changes remain local until saved."
        )
        p.pack(fill="both", expand=True, padx=30, pady=(0, 20))

        columns = (
            "rule_id", "source", "destination",
            "port", "protocol", "action", "logging"
        )

        table_frame = tk.Frame(p, bg=PANEL)
        table_frame.pack(fill="both", expand=True, padx=12, pady=12)

        self.rules_tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            style="FA.Treeview",
            height=15
        )

        for col in columns:
            self.rules_tree.heading(col, text=col.replace("_", " ").title())
            self.rules_tree.column(col, width=130, anchor="center")

        yscroll = ttk.Scrollbar(
            table_frame, orient="vertical",
            command=self.rules_tree.yview
        )
        self.rules_tree.configure(yscrollcommand=yscroll.set)

        self.rules_tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")

        self.rules_data = []
        self.rules_headers = [
            "rule_id", "source", "destination",
            "port", "protocol", "action", "logging"
        ]

        if getattr(self, "selected_file", None):
            try:
                self.read_rules_file(self.selected_file)
            except (OSError, ValueError, KeyError) as e:
                messagebox.showerror("CSV Error", str(e))

    def load_rules_file(self):
        filename = filedialog.askopenfilename(
            title="Select Firewall Rules CSV",
            filetypes=[("CSV Files", "*.csv")]
        )
        if not filename:
            return

        try:
            self.read_rules_file(filename)
            self.selected_file = filename
            self.rules_file = filename
            self.rules_file_label.configure(text=f"File: {filename}")
        except (OSError, ValueError, KeyError) as e:
            messagebox.showerror("CSV Error", str(e))

    def read_rules_file(self, filename):
        with open(filename, "r", newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)

            if not reader.fieldnames:
                raise ValueError("CSV file has no header.")

            headers = [h.strip().lower() for h in reader.fieldnames]

            required = {
                "rule_id", "source", "destination",
                "port", "protocol", "action", "logging"
            }

            if not required.issubset(headers):
                missing = required - set(headers)
                raise ValueError(
                    "Missing required columns: " + ", ".join(sorted(missing))
                )

            rows = []
            for row in reader:
                if None in row:
                    raise ValueError("A CSV row contains extra values.")

                normalized = {}
                for key in headers:
                    normalized[key] = (row.get(key) or "").strip()

                rows.append(normalized)

        self.rules_headers = headers
        self.rules_data = rows
        self.refresh_rules_table()

        self.rules_file = filename
        if hasattr(self, "rules_file_label"):
            self.rules_file_label.configure(text=f"File: {filename}")

    def refresh_rules_table(self):
        if not hasattr(self, "rules_tree"):
            return

        self.rules_tree.delete(*self.rules_tree.get_children())

        for index, rule in enumerate(self.rules_data):
            values = [
                rule.get(col, "")
                for col in (
                    "rule_id", "source", "destination",
                    "port", "protocol", "action", "logging"
                )
            ]
            self.rules_tree.insert("", "end", iid=str(index), values=values)

    def rule_editor(self, title, existing=None):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry("520x590")
        win.configure(bg=BG)
        win.transient(self.root)
        win.grab_set()

        tk.Label(
            win, text=title, bg=BG, fg=WHITE,
            font=("DejaVu Sans", 16, "bold")
        ).pack(anchor="w", padx=24, pady=(20, 5))

        tk.Label(
            win,
            text="Enter the firewall rule information.",
            bg=BG, fg=MUTED,
            font=("DejaVu Sans", 9)
        ).pack(anchor="w", padx=24, pady=(0, 15))

        fields = [
            "rule_id", "source", "destination",
            "port", "protocol", "action", "logging"
        ]

        entries = {}

        form = tk.Frame(win, bg=BG)
        form.pack(fill="both", expand=True, padx=24)

        for field in fields:
            tk.Label(
                form, text=field.replace("_", " ").title(),
                bg=BG, fg=WHITE,
                font=("DejaVu Sans", 9, "bold")
            ).pack(anchor="w", pady=(5, 2))

            entry = tk.Entry(
                form, bg=PANEL, fg=WHITE,
                insertbackground=WHITE,
                relief="flat", font=("DejaVu Sans", 10)
            )
            entry.pack(fill="x", ipady=7)

            if existing:
                entry.insert(0, existing.get(field, ""))

            entries[field] = entry

        def submit():
            rule = {
                field: entries[field].get().strip()
                for field in fields
            }

            if any(not value for value in rule.values()):
                messagebox.showwarning(
                    "Missing Information",
                    "Please complete all seven required fields.",
                    parent=win
                )
                return

            if rule["action"].lower() not in ("allow", "deny"):
                messagebox.showwarning(
                    "Invalid Action",
                    "Action must be allow or deny.",
                    parent=win
                )
                return

            rule["action"] = rule["action"].lower()
            rule["source"] = rule["source"].lower()
            rule["destination"] = rule["destination"].lower()
            rule["protocol"] = rule["protocol"].lower()
            rule["logging"] = rule["logging"].lower()

            if rule["logging"] not in ("enabled", "disabled"):
                messagebox.showwarning(
                    "Invalid Logging",
                    "Logging must be enabled or disabled.",
                    parent=win
                )
                return

            if existing is None:
                if any(
                    r.get("rule_id") == rule["rule_id"]
                    for r in self.rules_data
                ):
                    messagebox.showwarning(
                        "Duplicate ID", "This Rule ID already exists.",
                        parent=win
                    )
                    return
                self.rules_data.append(rule)

            else:
                for index, current in enumerate(self.rules_data):
                    if current is existing:
                        if any(
                            i != index and r.get("rule_id") == rule["rule_id"]
                            for i, r in enumerate(self.rules_data)
                        ):
                            messagebox.showwarning(
                                "Duplicate ID", "This Rule ID already exists.",
                                parent=win
                            )
                            return

                        for key in self.rules_headers:
                            if key not in rule:
                                rule[key] = current.get(key, "")
                        self.rules_data[index] = rule
                        break

            self.refresh_rules_table()
            win.destroy()

        self.btn(win, "Save Rule", submit).pack(
            anchor="e", padx=24, pady=20
        )

    def add_rule(self):
        if not hasattr(self, "rules_data"):
            messagebox.showwarning("Load CSV", "Load a CSV file first.")
            return
        self.rule_editor("Add Firewall Rule")

    def edit_rule(self):
        selected = self.rules_tree.selection()
        if not selected:
            messagebox.showwarning("Select Rule", "Select a rule first.")
            return

        index = int(selected[0])
        self.rule_editor("Edit Firewall Rule", self.rules_data[index])

    def delete_rule(self):
        selected = self.rules_tree.selection()
        if not selected:
            messagebox.showwarning("Select Rule", "Select a rule first.")
            return

        index = int(selected[0])
        rule_id = self.rules_data[index].get("rule_id", "")

        if not messagebox.askyesno(
            "Delete Rule",
            f"Delete rule {rule_id} from the local dataset?"
        ):
            return

        del self.rules_data[index]
        self.refresh_rules_table()

    def save_rules(self):
        if not getattr(self, "rules_data", None):
            if not hasattr(self, "rules_data"):
                messagebox.showwarning("No Data", "Load a CSV file first.")
                return

        filename = getattr(self, "rules_file", None)

        if not filename:
            filename = filedialog.asksaveasfilename(
                title="Save Firewall Rules",
                defaultextension=".csv",
                filetypes=[("CSV Files", "*.csv")]
            )
            if not filename:
                return

        required = {
            "rule_id", "source", "destination",
            "port", "protocol", "action", "logging"
        }

        if not required.issubset(self.rules_headers):
            messagebox.showerror(
                "CSV Error", "Required CSV columns are missing."
            )
            return

        backup = None
        if os.path.exists(filename):
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup = filename + f".{timestamp}.bak"
            import shutil
            shutil.copy2(filename, backup)

        try:
            with open(filename, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(
                    f, fieldnames=self.rules_headers,
                    extrasaction="ignore"
                )
                writer.writeheader()
                writer.writerows(self.rules_data)

            self.rules_file = filename
            self.selected_file = filename

            message = "Rules saved successfully."
            if backup:
                message += f"\nBackup created:\n{backup}"

            messagebox.showinfo("Saved", message)

        except OSError as e:
            messagebox.showerror("Save Error", str(e))

    def audit_managed_rules(self):
        if not getattr(self, "rules_data", None):
            messagebox.showwarning("No Rules", "Load a CSV containing rules first.")
            return

        if not messagebox.askyesno(
            "Run Audit",
            "Save the local CSV changes and run the security audit?"
        ):
            return

        self.save_rules()

        filename = getattr(self, "rules_file", None)
        if not filename or not os.path.exists(filename):
            return

        try:
            rules = parse_rules(filename)
            findings = audit_rules(rules)

            self.total_rules = len(rules)
            self.last_findings = findings
            self.audit_completed = True
            self.last_audit_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.last_platform = "CSV Import"
            self.last_firewall = "Firewall CSV"
            self.audit_scope = "Local CSV Dataset"

            save_audit(
                "CSV Import", "Firewall CSV",
                len(rules), findings
            )
            self.refresh_data()
            messagebox.showinfo(
                "Audit Complete",
                f"Audit completed.\nRules: {len(rules)}\nFindings: {len(findings)}"
            )
            self.show_findings()

        except (OSError, ValueError, KeyError) as e:
            messagebox.showerror("Audit Error", str(e))


if __name__=="__main__":
    root=tk.Tk()
    app=FWAuditApp(root)
    root.mainloop()


