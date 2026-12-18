import unittest
from checks import audit_rules


def make_rule(**overrides):

    rule = {
        "rule_id": "1",
        "source": "192.168.1.0/24",
        "destination": "192.168.2.10",
        "port": "443",
        "protocol": "tcp",
        "action": "allow",
        "logging": "enabled",
        "description": "Test firewall rule",
        "hit_count": None,
    }

    rule.update(overrides)
    return rule


class TestFirewallSecurityChecks(unittest.TestCase):

    def check_issue(self, rules, issue, severity):

        findings = audit_rules(rules)

        matching = [
            f for f in findings
            if f["issue"] == issue
        ]

        self.assertTrue(
            matching,
            f"{issue} was not detected"
        )

        self.assertEqual(
            matching[0]["severity"],
            severity
        )

    def test_any_to_any_allow(self):

        rule = make_rule(
            source="any",
            destination="any"
        )

        self.check_issue(
            [rule],
            "Any-to-Any Allow Rule",
            "HIGH"
        )

    def test_management_port_exposure(self):

        rule = make_rule(
            source="any",
            port="22"
        )

        self.check_issue(
            [rule],
            "Management Port Exposure",
            "HIGH"
        )

    def test_shadowed_rule(self):

        first = make_rule()

        second = make_rule(
            rule_id="2",
            source="192.168.1.5"
        )

        self.check_issue(
            [first, second],
            "Potential Shadowed Rule",
            "MEDIUM"
        )

    def test_rule_order_conflict(self):

        first = make_rule(action="deny")

        second = make_rule(
            rule_id="2",
            action="allow"
        )

        self.check_issue(
            [first, second],
            "Rule Order Conflict",
            "HIGH"
        )

    def test_deny_logging_disabled(self):

        rule = make_rule(
            action="deny",
            logging="disabled"
        )

        self.check_issue(
            [rule],
            "Logging Disabled",
            "LOW"
        )

    def test_duplicate_rule(self):

        first = make_rule()

        second = make_rule(
            rule_id="2",
            description="Duplicate rule"
        )

        self.check_issue(
            [first, second],
            "Duplicate Firewall Rule",
            "MEDIUM"
        )

    def test_broad_source_access(self):

        rule = make_rule(
            source="10.0.0.0/8"
        )

        self.check_issue(
            [rule],
            "Broad Source Access",
            "MEDIUM"
        )

    def test_broad_destination_access(self):

        rule = make_rule(
            destination="10.0.0.0/8"
        )

        self.check_issue(
            [rule],
            "Broad Destination Access",
            "MEDIUM"
        )

    def test_risky_protocol(self):

        rule = make_rule(
            protocol="telnet"
        )

        self.check_issue(
            [rule],
            "Risky Protocol",
            "HIGH"
        )

    def test_unrestricted_protocol(self):

        rule = make_rule(
            protocol="any"
        )

        self.check_issue(
            [rule],
            "Unrestricted Protocol",
            "MEDIUM"
        )

    def test_missing_description(self):

        rule = make_rule(
            description=""
        )

        self.check_issue(
            [rule],
            "Missing Rule Description",
            "LOW"
        )

    def test_potential_unused_rule(self):

        rule = make_rule(
            hit_count=0
        )

        self.check_issue(
            [rule],
            "Potential Unused Rule",
            "LOW"
        )

    def test_clean_configuration(self):

        rule = make_rule()

        findings = audit_rules([rule])

        self.assertEqual(
            len(findings),
            0
        )

    def test_legacy_rule_without_optional_fields(self):

        rule = make_rule()

        del rule["description"]
        del rule["hit_count"]

        findings = audit_rules([rule])

        self.assertEqual(
            len(findings),
            0
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
