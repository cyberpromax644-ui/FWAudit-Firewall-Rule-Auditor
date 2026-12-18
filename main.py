import argparse
import sys
from pathlib import Path

from parser import parse_rules
from checks import audit_rules
from report import generate_report

from report_exporter import export_csv, export_pdf


from database.history import (
    initialize_database,
    save_audit,
    get_audit_history,
    get_audit_by_id
)

from comparison.audit_compare import compare_audits


def show_history():

    initialize_database()
    records = get_audit_history()

    print("\n========== FWAUDIT AUDIT HISTORY ==========\n")

    if not records:
        print("No audit history available.")
        return

    for audit in records:

        print(f"Audit ID: {audit['id']}")
        print(f"Platform: {audit['platform']}")
        print(f"Firewall: {audit['firewall_type']}")
        print(f"Rules: {audit['total_rules']}")
        print(f"Findings: {audit['total_findings']}")
        print(f"HIGH: {audit['high_count']}")
        print(f"MEDIUM: {audit['medium_count']}")
        print(f"LOW: {audit['low_count']}")
        print(f"Date: {audit['audit_date']}")
        print("-------------------------------------------")


def compare_saved_audits(old_id, new_id):

    initialize_database()

    old = get_audit_by_id(old_id)
    new = get_audit_by_id(new_id)

    if old is None or new is None:
        raise ValueError("One or both Audit IDs were not found.")

    result = compare_audits(
        old["findings"],
        new["findings"]
    )

    print("\n========== AUDIT COMPARISON ==========")
    print("Old Audit:", old_id)
    print("New Audit:", new_id)
    print("Old Findings:", result["old_total"])
    print("New Findings:", result["new_total"])

    for category in ("resolved", "new_issues", "unchanged"):

        print(f"\n{category.upper()}: {len(result[category])}")

        for item in result[category]:
            print(
                f"Rule {item['rule']} | "
                f"{item['severity']} | {item['issue']}"
            )


def run_rules_audit(
    rules,
    platform_name,
    firewall_type,
    output_file,
    output_format,
    save_history=True,
    additional_findings=None
):

    findings = audit_rules(rules)
    if additional_findings:
        findings.extend(additional_findings)

    high = sum(f["severity"] == "HIGH" for f in findings)
    medium = sum(f["severity"] == "MEDIUM" for f in findings)
    low = sum(f["severity"] == "LOW" for f in findings)

    print("\n========== FWAUDIT AUDIT SUMMARY ==========")
    print("Platform:", platform_name)
    print("Firewall:", firewall_type)
    print("Total Rules:", len(rules))
    print("Total Findings:", len(findings))
    print("HIGH:", high)
    print("MEDIUM:", medium)
    print("LOW:", low)

    if output_format == "txt":

        path = Path(output_file)
        path.parent.mkdir(parents=True, exist_ok=True)

        generate_report(
            findings,
            len(rules),
            str(path)
        )

    elif output_format == "csv":

        filename = Path(output_file).with_suffix(".csv").name

        saved = export_csv(findings, filename)
        print("CSV Report:", saved)

    elif output_format == "pdf":

        filename = Path(output_file).with_suffix(".pdf").name

        saved = export_pdf(
            findings,
            len(rules),
            filename
        )

        print("PDF Report:", saved)

    if save_history:

        initialize_database()

        audit_id = save_audit(
            platform_name,
            firewall_type,
            len(rules),
            findings
        )

        print("Audit saved. ID:", audit_id)

    return findings


def run_csv_audit(args):

    rules = parse_rules(args.input)

    run_rules_audit(
        rules,
        "CSV Import",
        "Firewall CSV",
        args.output,
        args.format,
        not args.no_save_history
    )


def main():

    cli = argparse.ArgumentParser(
        description="FWAudit Cross-Platform Firewall Rule Auditor"
    )

    modes = cli.add_mutually_exclusive_group(required=True)

    modes.add_argument(
        "-i", "--input",
        help="Import firewall CSV file"
    )

    modes.add_argument(
        "--history",
        action="store_true",
        help="Display saved audit history"
    )

    modes.add_argument(
        "--compare",
        nargs=2,
        type=int,
        metavar=("OLD_ID", "NEW_ID"),
        help="Compare two saved audits"
    )

    cli.add_argument(
        "-o", "--output",
        default="audit_report.txt",
        help="Output report filename"
    )

    cli.add_argument(
        "--format",
        choices=["txt", "csv", "pdf"],
        default="txt",
        help="Report format"
    )

    cli.add_argument(
        "--no-save-history",
        action="store_true",
        help="Do not save audit in SQLite"
    )

    args = cli.parse_args()

    try:

        if args.history:
            show_history()

        elif args.compare:
            compare_saved_audits(*args.compare)

        else:
            run_csv_audit(args)

    except (OSError, ValueError, ImportError, RuntimeError) as error:

        print("\nError:", error, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
