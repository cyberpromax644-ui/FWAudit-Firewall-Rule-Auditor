def compare_audits(old_findings, new_findings):
    """Compare findings from two firewall audits."""

    old_set = {
        (item["rule"], item["severity"], item["issue"])
        for item in old_findings
    }

    new_set = {
        (item["rule"], item["severity"], item["issue"])
        for item in new_findings
    }

    resolved = old_set - new_set
    new_issues = new_set - old_set
    unchanged = old_set & new_set

    return {
        "old_total": len(old_set),
        "new_total": len(new_set),
        "resolved": [
            {
                "rule": item[0],
                "severity": item[1],
                "issue": item[2]
            }
            for item in sorted(resolved)
        ],
        "new_issues": [
            {
                "rule": item[0],
                "severity": item[1],
                "issue": item[2]
            }
            for item in sorted(new_issues)
        ],
        "unchanged": [
            {
                "rule": item[0],
                "severity": item[1],
                "issue": item[2]
            }
            for item in sorted(unchanged)
        ]
    }
