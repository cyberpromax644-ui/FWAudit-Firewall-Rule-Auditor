import csv
from pathlib import Path
from datetime import datetime


EXPORT_DIR = Path(__file__).resolve().parent / "exports"


def prepare_export_folder():
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)


def export_txt(findings, total_rules, filename="audit_report.txt"):
    prepare_export_folder()

    path = EXPORT_DIR / filename

    lines = [
        "====================================",
        "          FWAudit Report",
        "====================================",
        f"Date: {datetime.now()}",
        f"Total Rules: {total_rules}",
        f"Total Findings: {len(findings)}",
        "------------------------------------"
    ]

    if not findings:
        lines.append("No security findings detected.")

    for item in findings:
        lines.extend([
            f"Rule: {item.get('rule', 'N/A')}",
            f"Severity: {item.get('severity', 'N/A')}",
            f"Issue: {item.get('issue', 'N/A')}",
            f"Evidence: {item.get('evidence', 'N/A')}",
            "------------------------------------"
        ])

    path.write_text("\n".join(lines), encoding="utf-8")
    return str(path)


def export_csv(findings, filename="audit_report.csv"):
    prepare_export_folder()

    path = EXPORT_DIR / filename

    fields = ["rule", "severity", "issue", "evidence"]

    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for item in findings:
            writer.writerow({
                field: item.get(field, "")
                for field in fields
            })

    return str(path)


def export_pdf(findings, total_rules, filename="audit_report.pdf"):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        )
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError:
        raise ImportError(
            "PDF export requires reportlab. "
            "Install it using: pip install reportlab"
        )

    prepare_export_folder()

    path = EXPORT_DIR / filename

    document = SimpleDocTemplate(
        str(path),
        pagesize=A4
    )

    styles = getSampleStyleSheet()
    content = [
        Paragraph("FWAudit - Firewall Audit Report", styles["Title"]),
        Spacer(1, 15),
        Paragraph(f"Date: {datetime.now()}", styles["Normal"]),
        Paragraph(f"Total Rules: {total_rules}", styles["Normal"]),
        Paragraph(f"Total Findings: {len(findings)}", styles["Normal"]),
        Spacer(1, 20)
    ]

    table_data = [
        ["Rule", "Severity", "Issue", "Evidence"]
    ]

    for item in findings:
        table_data.append([
            str(item.get("rule", "")),
            str(item.get("severity", "")),
            str(item.get("issue", "")),
            str(item.get("evidence", ""))
        ])

    if not findings:
        table_data.append(["-", "-", "No findings detected", "-"])

    table = Table(
        table_data,
        repeatRows=1,
        colWidths=[55, 65, 155, 210]
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312E81")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6)
    ]))

    content.append(table)
    document.build(content)

    return str(path)

