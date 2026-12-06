#!/usr/bin/env python3
"""Regresión de detecciones WordPress con firewall-drop por comportamiento."""

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "configuration" / "manager" / "etc" / "rules"
WEB_RULES = RULES_DIR / "orangebox-web.xml"
MANAGER_CONF = ROOT / "configuration" / "manager" / "etc" / "ossec.conf"
DEFAULT_PROFILE = ROOT / "configuration" / "manager" / "etc" / "shared" / "default" / "agent.conf"
WEBSERVER_PROFILE = ROOT / "configuration" / "manager" / "etc" / "shared" / "webserver" / "agent.conf"
CPANEL_PROFILE = ROOT / "configuration" / "manager" / "etc" / "shared" / "cpanel" / "agent.conf"
PROXY_CDB = ROOT / "configuration" / "manager" / "etc" / "lists" / "orangebox-web-discovery-proxies"


def load_rules(path):
    source = path.read_text(encoding="utf-8")
    return ET.fromstring("<rules_validation_root>" + source + "</rules_validation_root>")


class WordPressWebAttackRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = load_rules(WEB_RULES)
        cls.rules = {rule.get("id"): rule for rule in cls.root.iter("rule")}

    def test_batch_base_matches_only_post_400_to_rest_batch_paths(self):
        rule = self.rules["10056"]
        self.assertEqual(rule.get("level"), "1")
        self.assertEqual(rule.findtext("if_sid"), "31101")
        self.assertEqual(rule.findtext("id"), "^400$")
        self.assertEqual(rule.findtext("options"), "no_log")
        url = re.compile(rule.findtext("url") or "")
        method = re.compile(rule.findtext("match") or "")

        for request_url in (
            "/?rest_route=/batch/v1",
            "/wp-json/batch/v1",
            "/wp-json/batch/v1/",
            "/?rest_route=/batch/v1&context=edit",
        ):
            with self.subTest(request_url=request_url):
                self.assertRegex(request_url, url)

        for request_url in (
            "/wp-admin/admin-ajax.php",
            "/wp-json/wp/v2/users",
            "/wp-json/batch/v2",
            "/wp-json/batch/v1/other",
            "/",
        ):
            with self.subTest(request_url=request_url):
                self.assertNotRegex(request_url, url)

        self.assertRegex('"POST /wp-json/batch/v1 HTTP/1.1" 400', method)
        self.assertNotRegex('"GET /wp-json/batch/v1 HTTP/1.1" 400', method)

    def test_batch_correlation_uses_same_source_three_times_and_excludes_proxies(self):
        rule = self.rules["10057"]
        self.assertEqual(rule.get("level"), "14")
        self.assertEqual(rule.get("frequency"), "3")
        self.assertEqual(rule.get("timeframe"), "180")
        self.assertEqual(rule.get("ignore"), "300")
        self.assertEqual(rule.findtext("if_matched_sid"), "10056")
        self.assertIsNotNone(rule.find("same_srcip"))
        proxy = rule.find("list")
        self.assertEqual(proxy.get("field"), "srcip")
        self.assertEqual(proxy.get("lookup"), "not_address_match_key")
        self.assertEqual(proxy.text, "etc/lists/orangebox-web-discovery-proxies")
        groups = rule.findtext("group") or ""
        self.assertIn("orangebox_web_auto_block,", groups)
        self.assertIn("orangebox_immediate,", groups)

    def test_uploads_php_base_requires_get_404_and_exact_wordpress_upload_tree(self):
        rule = self.rules["10058"]
        self.assertEqual(rule.get("level"), "1")
        self.assertEqual(rule.findtext("if_sid"), "31101")
        self.assertEqual(rule.findtext("id"), "^404$")
        self.assertEqual(rule.findtext("options"), "no_log")
        url = re.compile(rule.findtext("url") or "")
        method = re.compile(rule.findtext("match") or "")

        for request_url in (
            "/wp-content/uploads/x.php",
            "/wp-content/uploads/ninja-forms/tmp/9ffzj4z4.php",
            "/wp-content/uploads/2026/11/inmymine-shell.php",
            "/wp-content/uploads/typehub/custom/mem/.inmymine7.php",
        ):
            with self.subTest(request_url=request_url):
                self.assertRegex(request_url, url)

        for request_url in (
            "/wp-content/plugins/plugin-inmymine7/install.php",
            "/wp-content/themes/about.php",
            "/wp-content/uploads/image.jpg",
            "/random.php",
            "/wp-content/uploads/",
        ):
            with self.subTest(request_url=request_url):
                self.assertNotRegex(request_url, url)

        self.assertRegex('"GET /wp-content/uploads/x.php HTTP/1.1" 404', method)
        self.assertNotRegex('"POST /wp-content/uploads/x.php HTTP/1.1" 404', method)

    def test_uploads_php_correlation_requires_three_distinct_urls_from_same_ip(self):
        rule = self.rules["10059"]
        self.assertEqual(rule.get("level"), "14")
        self.assertEqual(rule.get("frequency"), "3")
        self.assertEqual(rule.get("timeframe"), "60")
        self.assertEqual(rule.get("ignore"), "300")
        self.assertEqual(rule.findtext("if_matched_sid"), "10058")
        self.assertIsNotNone(rule.find("same_srcip"))
        self.assertIsNotNone(rule.find("different_url"))
        proxy = rule.find("list")
        self.assertEqual(proxy.get("field"), "srcip")
        self.assertEqual(proxy.get("lookup"), "not_address_match_key")
        self.assertEqual(proxy.text, "etc/lists/orangebox-web-discovery-proxies")
        groups = rule.findtext("group") or ""
        self.assertIn("orangebox_web_auto_block,", groups)
        self.assertIn("orangebox_immediate,", groups)

    def test_firewall_drop_is_already_bound_to_the_exact_auto_block_group(self):
        manager = ET.parse(MANAGER_CONF).getroot()
        blocks = [
            node for node in manager.findall("active-response")
            if node.findtext("rules_group") == "orangebox_web_auto_block,"
        ]
        self.assertEqual(len(blocks), 1)
        block = blocks[0]
        self.assertEqual(block.findtext("disabled"), "no")
        self.assertEqual(block.findtext("command"), "firewall-drop")
        self.assertEqual(block.findtext("location"), "local")
        self.assertEqual(block.findtext("timeout"), "86400")

    def test_default_profile_collects_apache_access_logs_with_apache_decoder(self):
        profile = ET.parse(DEFAULT_PROFILE).getroot()
        matching = [
            node for node in profile.findall("localfile")
            if node.findtext("location") == "/var/log/httpd/*access_log"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].findtext("log_format"), "apache")

        # La fuente transversal no debe quedar duplicada en un perfil opcional.
        webserver_profile = ET.parse(WEBSERVER_PROFILE).getroot()
        webserver_duplicates = [
            node for node in webserver_profile.findall("localfile")
            if node.findtext("location") == "/var/log/httpd/*access_log"
        ]
        self.assertEqual(webserver_duplicates, [])

    def test_cpanel_keeps_its_native_apache_domlog_sources(self):
        profile = ET.parse(CPANEL_PROFILE).getroot()
        sources = {
            (node.findtext("location"), node.findtext("log_format"))
            for node in profile.findall("localfile")
        }
        self.assertIn(("/etc/apache2/logs/access_log", "apache"), sources)
        self.assertIn(("/var/log/apache2/domlogs/*", "apache"), sources)
        self.assertIn(("/var/log/apache2/domlogs/*/*", "apache"), sources)

    def test_proxy_list_contains_no_incident_source_ip_or_target_hostname(self):
        proxy_list = PROXY_CDB.read_text(encoding="utf-8")
        self.assertNotIn("198.51.100.245", proxy_list)
        self.assertNotIn("203.0.113.13", proxy_list)

    def test_rule_ids_are_unique_and_do_not_hardcode_incident_iocs(self):
        for rule_id in ("10056", "10057", "10058", "10059"):
            occurrences = []
            for path in RULES_DIR.glob("*.xml"):
                root = load_rules(path)
                occurrences.extend(
                    (path.name, rule)
                    for rule in root.iter("rule")
                    if rule.get("id") == rule_id
                )
            with self.subTest(rule_id=rule_id):
                self.assertEqual(len(occurrences), 1)
                self.assertNotIn("198.51.100.245", ET.tostring(occurrences[0][1], encoding="unicode"))
                self.assertNotIn("203.0.113.13", ET.tostring(occurrences[0][1], encoding="unicode"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
