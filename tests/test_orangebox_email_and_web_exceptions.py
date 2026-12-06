#!/usr/bin/env python3
"""Regresión para excepciones del integrador y bloqueo de URLs unix extensas."""

import ast
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EMAIL_SCRIPT = ROOT / "configuration" / "manager" / "integrations" / "custom-orangebox-email.py"
WEB_RULES = ROOT / "configuration" / "manager" / "etc" / "rules" / "orangebox-web.xml"
MANAGER_CONF = ROOT / "configuration" / "manager" / "etc" / "ossec.conf"


def load_email_reorder_helper():
    """Carga solo el helper objetivo sin ejecutar el integrador de correo."""
    tree = ast.parse(EMAIL_SCRIPT.read_text(encoding="utf-8"), filename=str(EMAIL_SCRIPT))
    helper = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_is_expected_google_hosts_metadata_reorder"
    )
    namespace = {"re": re}
    module = ast.Module(body=[helper], type_ignores=[])
    exec(compile(module, str(EMAIL_SCRIPT), "exec"), namespace)
    return namespace[helper.name]


def load_rule_fragment(path):
    return ET.fromstring("<rules-root>" + path.read_text(encoding="utf-8") + "</rules-root>")


def load_no_email_rules():
    """Lee NO_EMAIL_RULES del integrador sin ejecutar su envío de correo."""
    tree = ast.parse(EMAIL_SCRIPT.read_text(encoding="utf-8"), filename=str(EMAIL_SCRIPT))
    assignment = next(
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "NO_EMAIL_RULES"
            for target in node.targets
        )
    )
    return ast.literal_eval(assignment.value)


def make_hosts_reorder_alert():
    diff = (
        "3,4c3,4\n"
        "< 192.0.2.21 web01.example.test web01 # Added by Google - Hostname\n"
        "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
        "---\n"
        "> 169.254.169.254\t\tmetadata.google.internal # Added by Google - MDS\n"
        "> 192.0.2.21\t\tweb01.example.test web01 # Added by Google - Hostname\n"
    )
    return {
        "rule": {"id": "10036", "level": 13},
        "agent": {"id": "007", "name": "web01.example.test", "ip": "192.0.2.21", "groups": ["DNS"]},
        "syscheck": {
            "path": "/etc/hosts",
            "mode": "whodata",
            "event": "modified",
            "diff": diff,
            "audit": {
                "user": {"name": "root", "id": "0"},
                "effective_user": {"name": "root", "id": "0"},
                "process": {
                    "name": "/opt/ossec/bin/wazuh-syscheckd",
                    "id": "2010913",
                    "ppid": "1",
                    "parent_name": "/usr/lib/systemd/systemd",
                    "cwd": "/opt/ossec",
                },
            },
        },
    }


class GoogleCloudHostsMailExceptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.is_expected_reorder = staticmethod(load_email_reorder_helper())

    def test_exact_whodata_syscheckd_reorder_is_suppressed(self):
        self.assertTrue(self.is_expected_reorder(make_hosts_reorder_alert()))

    def test_scheduled_reorder_without_audit_remains_supported(self):
        alert = make_hosts_reorder_alert()
        alert["syscheck"]["mode"] = "scheduled"
        alert["syscheck"].pop("audit")
        self.assertTrue(self.is_expected_reorder(alert))

    def test_mapping_or_content_changes_remain_fail_open(self):
        mutations = []
        wrong_ip = make_hosts_reorder_alert()
        wrong_ip["syscheck"]["diff"] = wrong_ip["syscheck"]["diff"].replace("192.0.2.21", "192.0.2.22")
        mutations.append(wrong_ip)

        wrong_hostname = make_hosts_reorder_alert()
        # Mutate only the added side: changing both sides would still describe
        # an unchanged mapping, so it is not a negative fixture.
        diff_lines = wrong_hostname["syscheck"]["diff"].splitlines()
        for index, line in enumerate(diff_lines):
            if line.startswith("> 192.0.2.21"):
                diff_lines[index] = line.replace(
                    "web01.example.test", "attacker.example.test", 1
                )
        wrong_hostname["syscheck"]["diff"] = "\n".join(diff_lines)
        mutations.append(wrong_hostname)

        wrong_mds = make_hosts_reorder_alert()
        wrong_mds["syscheck"]["diff"] = wrong_mds["syscheck"]["diff"].replace(
            "metadata.google.internal", "attacker.google.internal"
        )
        mutations.append(wrong_mds)

        extra_line = make_hosts_reorder_alert()
        extra_line["syscheck"]["diff"] = extra_line["syscheck"]["diff"].replace(
            "---\n", "< 192.0.2.44 attacker.example.test attacker # Added by Google - Hostname\n---\n"
        )
        mutations.append(extra_line)

        for alert in mutations:
            with self.subTest(alert=alert["syscheck"]["diff"][:70]):
                self.assertFalse(self.is_expected_reorder(alert))

    def test_unexpected_audit_actor_or_incomplete_event_remains_fail_open(self):
        mutations = []
        wrong_process = make_hosts_reorder_alert()
        wrong_process["syscheck"]["audit"]["process"]["name"] = "/usr/bin/curl"
        mutations.append(wrong_process)

        wrong_parent = make_hosts_reorder_alert()
        wrong_parent["syscheck"]["audit"]["process"]["ppid"] = "42"
        mutations.append(wrong_parent)

        wrong_user = make_hosts_reorder_alert()
        wrong_user["syscheck"]["audit"]["user"]["id"] = "1000"
        mutations.append(wrong_user)

        missing_audit = make_hosts_reorder_alert()
        missing_audit["syscheck"].pop("audit")
        mutations.append(missing_audit)

        wrong_mode = make_hosts_reorder_alert()
        wrong_mode["syscheck"]["mode"] = "unknown"
        mutations.append(wrong_mode)

        for alert in mutations:
            with self.subTest(alert=alert["syscheck"]["mode"]):
                self.assertFalse(self.is_expected_reorder(alert))


class LongUnixUrlFirewallDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = load_rule_fragment(WEB_RULES)
        cls.rule = next(rule for rule in root.iter("rule") if rule.get("id") == "10055")
        cls.pattern = re.compile(cls.rule.findtext("url") or "")
        cls.manager = ET.parse(MANAGER_CONF).getroot()
        cls.no_email_rules = load_no_email_rules()

    def test_repeated_a_payload_with_example_callback_matches(self):
        request_url = "/?unix:" + ("A" * 512) + "|http://www.example.com/"
        self.assertRegex(request_url, self.pattern)

    def test_escaped_callback_representation_matches(self):
        request_url = "/?unix:" + ("A" * 512) + r"|http\://www\.example.com/"
        self.assertRegex(request_url, self.pattern)

    def test_previous_oast_payload_pattern_remains_supported(self):
        request_url = "/?unix:" + ("B" * 512) + "|https://probe.oast.online/"
        self.assertRegex(request_url, self.pattern)

    def test_short_or_unwrapped_payload_does_not_match(self):
        for request_url in (
            "/?unix:" + ("A" * 128) + "|http://www.example.com/",
            "/?cmd=" + ("A" * 512) + "|http://www.example.com/",
            "/?unix:" + ("A" * 512),
        ):
            with self.subTest(request_url=request_url[:30]):
                self.assertNotRegex(request_url, self.pattern)

    def test_rule_is_high_confidence_and_uses_existing_24h_firewall_group(self):
        self.assertEqual(self.rule.get("level"), "14")
        self.assertEqual(self.rule.findtext("if_sid"), "31115")
        groups = self.rule.findtext("group") or ""
        self.assertIn("orangebox_web_auto_block", groups)
        self.assertIn("orangebox_immediate", groups)

        response = next(
            node for node in self.manager.findall("active-response")
            if node.findtext("rules_group") == "orangebox_web_auto_block,"
        )
        self.assertEqual(response.findtext("command"), "firewall-drop")
        self.assertEqual(response.findtext("timeout"), "86400")

        direct_31115 = [
            node for node in self.manager.findall("active-response")
            if "31115" in (node.findtext("rules_id") or "").split(",")
        ]
        self.assertEqual(direct_31115, [])

    def test_rule_10055_is_suppressed_from_email_without_suppressing_native_31115(self):
        self.assertIn("10055", self.no_email_rules)
        self.assertNotIn("31115", self.no_email_rules)


class WordPressPhpEnumerationMailPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = load_rule_fragment(WEB_RULES)
        cls.rules = {rule.get("id"): rule for rule in root.iter("rule")}
        cls.manager = ET.parse(MANAGER_CONF).getroot()
        cls.no_email_rules = load_no_email_rules()

    def test_only_rule_10059_is_added_to_explicit_no_email_policy(self):
        self.assertIn("10059", self.no_email_rules)
        self.assertNotIn("10057", self.no_email_rules)

    def test_rule_10059_remains_critical_and_immediate(self):
        rule = self.rules["10059"]
        self.assertEqual(rule.get("level"), "14")
        self.assertEqual(rule.findtext("if_matched_sid"), "10058")
        groups = rule.findtext("group") or ""
        self.assertIn("orangebox_web_auto_block", groups)
        self.assertIn("orangebox_immediate", groups)

    def test_rule_10059_keeps_the_shared_24h_firewall_drop_policy(self):
        response = next(
            node for node in self.manager.findall("active-response")
            if node.findtext("rules_group") == "orangebox_web_auto_block,"
        )
        self.assertEqual(response.findtext("disabled"), "no")
        self.assertEqual(response.findtext("command"), "firewall-drop")
        self.assertEqual(response.findtext("location"), "local")
        self.assertEqual(response.findtext("timeout"), "86400")


if __name__ == "__main__":
    unittest.main()
