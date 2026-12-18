import ipaddress


MANAGEMENT_PORTS = {"22", "3389"}

UNRESTRICTED_VALUES = {
    "any", "*", "0.0.0.0/0", "::/0"
}

BROAD_PROTOCOLS = {
    "any", "all", "*", "ip"
}

RISKY_PROTOCOLS = {
    "telnet", "ftp", "tftp", "rlogin",
    "rsh", "snmpv1", "smb1"
}

BROAD_PREFIX_LIMITS = {
    4: 16,
    6: 48
}


def normalize(value):
    if value is None:
        return ""
    return str(value).strip().lower()


def unrestricted(value):
    return normalize(value) in UNRESTRICTED_VALUES


def network_covers(earlier, later):

    earlier = normalize(earlier)
    later = normalize(later)

    if unrestricted(earlier):
        return True

    if unrestricted(later):
        return False

    try:
        first = ipaddress.ip_network(
            earlier, strict=False
        )

        second = ipaddress.ip_network(
            later, strict=False
        )

        return (
            first.version == second.version
            and second.subnet_of(first)
        )

    except ValueError:
        return earlier == later


def field_covers(earlier, later):

    earlier = normalize(earlier)
    later = normalize(later)

    return unrestricted(earlier) or earlier == later


def rule_covers(first, second):

    return (
        network_covers(
            first.get("source"),
            second.get("source")
        )
        and network_covers(
            first.get("destination"),
            second.get("destination")
        )
        and field_covers(
            first.get("port"),
            second.get("port")
        )
        and field_covers(
            first.get("protocol"),
            second.get("protocol")
        )
    )


def is_broad_network(value):

    value = normalize(value)

    if unrestricted(value):
        return True

    try:
        network = ipaddress.ip_network(
            value, strict=False
        )

        limit = BROAD_PREFIX_LIMITS[
            network.version
        ]

        return network.prefixlen <= limit

    except ValueError:
        return False


def add_finding(
    findings,
    rule,
    severity,
    issue,
    evidence
):

    findings.append({
        "rule": rule.get("rule_id", "Unknown"),
        "severity": severity,
        "issue": issue,
        "evidence": evidence
    })


def audit_rules(rules):

    findings = []

    seen_rules = {}

    for index, rule in enumerate(rules):

        source = normalize(rule.get("source"))
        destination = normalize(
            rule.get("destination")
        )

        port = normalize(rule.get("port"))
        protocol = normalize(rule.get("protocol"))
        action = normalize(rule.get("action"))

        rule_id = rule.get(
            "rule_id", f"Row-{index + 1}"
        )

        # -------------------------------------------------
        # CHECK 1: ANY-TO-ANY ALLOW
        # -------------------------------------------------

        if (
            action == "allow"
            and unrestricted(source)
            and unrestricted(destination)
        ):

            add_finding(
                findings,
                rule,
                "HIGH",
                "Any-to-Any Allow Rule",
                "Source and destination are unrestricted."
            )

        # -------------------------------------------------
        # CHECK 2: MANAGEMENT PORT EXPOSURE
        # -------------------------------------------------

        if (
            action == "allow"
            and port in MANAGEMENT_PORTS
            and unrestricted(source)
        ):

            add_finding(
                findings,
                rule,
                "HIGH",
                "Management Port Exposure",
                f"Port {port} has unrestricted source access."
            )

        # -------------------------------------------------
        # CHECK 3: SHADOWED RULE / ACTION CONFLICT
        # -------------------------------------------------

        if action in ("allow", "deny"):

            for earlier_index, earlier in enumerate(
                rules[:index]
            ):

                earlier_action = normalize(
                    earlier.get("action")
                )

                if earlier_action not in ("allow", "deny"):
                    continue

                if rule_covers(earlier, rule):

                    earlier_id = earlier.get(
                        "rule_id",
                        f"Row-{earlier_index + 1}"
                    )

                    if earlier_action == action:

                        add_finding(
                            findings,
                            rule,
                            "MEDIUM",
                            "Potential Shadowed Rule",
                            (
                                f"Earlier rule {earlier_id} "
                                f"with action {earlier_action} "
                                "covers this rule."
                                " Assumes first-match rule order."
                            )
                        )

                    else:

                        add_finding(
                            findings,
                            rule,
                            "HIGH",
                            "Rule Order Conflict",
                            (
                                f"Earlier rule {earlier_id} "
                                f"uses action {earlier_action}, "
                                f"while this rule uses {action}. "
                                "Earlier rule covers this traffic. "
                                "Assumes first-match rule order."
                            )
                        )

                    break

        # -------------------------------------------------
        # CHECK 4: DENY RULE LOGGING
        # -------------------------------------------------

        if (
            action == "deny"
            and normalize(rule.get("logging")) == "disabled"
        ):

            add_finding(
                findings,
                rule,
                "LOW",
                "Logging Disabled",
                "Deny rule has logging disabled."
            )

        # -------------------------------------------------
        # CHECK 5: DUPLICATE RULES
        # -------------------------------------------------

        fingerprint = (
            source,
            destination,
            port,
            protocol,
            action,
            normalize(rule.get("logging"))
        )

        if fingerprint in seen_rules:

            previous_id = seen_rules[fingerprint]

            add_finding(
                findings,
                rule,
                "MEDIUM",
                "Duplicate Firewall Rule",
                (
                    f"This rule duplicates earlier rule "
                    f"{previous_id}."
                )
            )

        else:

            seen_rules[fingerprint] = rule_id

        # -------------------------------------------------
        # CHECK 6: BROAD SOURCE ACCESS
        # -------------------------------------------------

        if (
            action == "allow"
            and is_broad_network(source)
        ):

            add_finding(
                findings,
                rule,
                "MEDIUM",
                "Broad Source Access",
                (
                    f"Source scope '{source}' permits "
                    "a broad range of addresses."
                )
            )

        # -------------------------------------------------
        # CHECK 7: BROAD DESTINATION ACCESS
        # -------------------------------------------------

        if (
            action == "allow"
            and is_broad_network(destination)
        ):

            add_finding(
                findings,
                rule,
                "MEDIUM",
                "Broad Destination Access",
                (
                    f"Destination scope '{destination}' "
                    "covers a broad range of addresses."
                )
            )

        # -------------------------------------------------
        # CHECK 8: RISKY PROTOCOLS
        # -------------------------------------------------

        if (
            action == "allow"
            and protocol in RISKY_PROTOCOLS
        ):

            add_finding(
                findings,
                rule,
                "HIGH",
                "Risky Protocol",
                (
                    f"Potentially insecure protocol "
                    f"'{protocol}' is allowed."
                )
            )

        elif (
            action == "allow"
            and protocol in BROAD_PROTOCOLS
        ):

            add_finding(
                findings,
                rule,
                "MEDIUM",
                "Unrestricted Protocol",
                (
                    f"Rule permits unrestricted protocol "
                    f"access: '{protocol}'."
                )
            )

        # -------------------------------------------------
        # CHECK 9: MISSING RULE DESCRIPTION
        # -------------------------------------------------

        description = normalize(
            rule.get("description")
        )

        missing_values = {
            "", "none", "null", "n/a",
            "na", "-", "unknown"
        }

        if "description" in rule and description in missing_values:

            add_finding(
                findings,
                rule,
                "LOW",
                "Missing Rule Description",
                "Firewall rule does not have a description."
            )

        # -------------------------------------------------
        # CHECK 10: UNUSED RULE EVIDENCE
        # -------------------------------------------------

        hit_count = rule.get("hit_count")

        try:
            zero_hits = (
                hit_count is not None
                and str(hit_count).strip() != ""
                and int(hit_count) == 0
            )

        except (ValueError, TypeError):
            zero_hits = False

        if zero_hits:

            add_finding(
                findings,
                rule,
                "LOW",
                "Potential Unused Rule",
                (
                    "Imported hit counter reports zero matches. "
                    "Verify the counter period and reset history."
                )
            )

    return findings
