#!/usr/bin/env python3
"""Regression tests for Postfix SASL sibling decoder and password spraying."""

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DECODER_FILE = ROOT / "configuration/manager/etc/decoders/orangebox-mail.xml"
RULE_FILE = ROOT / "configuration/manager/etc/rules/orangebox-mail.xml"
RULE_DOC = ROOT / "configuration/manager/etc/rules/orangebox-mail.md"
DECODER_DOC = ROOT / "configuration/manager/etc/decoders/orangebox-mail.md"
OSSEC_FILE = ROOT / "configuration/manager/etc/ossec.conf"

SASL_USERNAME = re.compile(r"sasl_username=([^\s,]+)")


class MailPasswordSprayingTests(unittest.TestCase):
    def test_postfix_sasl_sibling_decoder_extracts_user_independently(self):
        xml = DECODER_FILE.read_text(encoding="utf-8")
        root = ET.fromstring("<decoders>" + xml + "</decoders>")
        decoders = root.findall("decoder")
        self.assertEqual(len(decoders), 1)

        decoder = decoders[0]
        self.assertEqual(decoder.attrib.get("name"), "postfix-sasl")
        self.assertEqual(decoder.findtext("parent"), "postfix")
        # The native sibling already has the event prematch and srcip regex.
        # This sibling must independently parse the complete log event.
        self.assertIsNone(decoder.find("prematch"))
        self.assertEqual(
            decoder.findtext("regex"),
            r"sasl_username=([^\s,]+)",
        )
        self.assertEqual(decoder.find("regex").attrib.get("type"), "pcre2")
        self.assertIsNone(decoder.find("regex").attrib.get("offset"))
        self.assertEqual(decoder.findtext("order"), "user")
        self.assertIsNone(decoder.find("use_own_name"))

    def test_sasl_username_extraction_handles_observed_mailboxes(self):
        samples = {
            "sasl_username=user01@example.test": "user01@example.test",
            "sasl_username=user02@example.test": "user02@example.test",
            "sasl_username=user03@example.test": "user03@example.test",
            "sasl_username=user+tag@example.test, sasl_method=PLAIN": "user+tag@example.test",
        }
        for line, expected in samples.items():
            with self.subTest(line=line):
                match = SASL_USERNAME.search(line)
                self.assertIsNotNone(match)
                self.assertEqual(match.group(1), expected)

    def test_password_spraying_rule_correlates_four_distinct_users(self):
        xml = RULE_FILE.read_text(encoding="utf-8")
        root = ET.fromstring("<ruleset>" + xml + "</ruleset>")
        matches = root.findall(".//rule[@id='10711']")
        self.assertEqual(len(matches), 1)

        rule = matches[0]
        self.assertEqual(rule.attrib.get("level"), "13")
        self.assertEqual(rule.attrib.get("frequency"), "4")
        self.assertEqual(rule.attrib.get("timeframe"), "600")
        self.assertEqual(rule.findtext("if_matched_sid"), "3332")
        self.assertEqual(rule.findtext("user"), r"^\S+$")
        self.assertIsNotNone(rule.find("same_srcip"))
        self.assertIsNotNone(rule.find("different_user"))
        self.assertIsNotNone(rule.find("global_frequency"))

        groups = rule.findtext("group") or ""
        for expected in (
            "authentication_failed",
            "password_spraying",
            "orangebox_mail",
            "orangebox_review",
        ):
            self.assertIn(expected, groups)

        mitre = [node.text for node in rule.findall("mitre/id")]
        self.assertIn("T1110.003", mitre)

    def test_rule_is_alert_only_and_not_attached_to_firewall_drop(self):
        xml = OSSEC_FILE.read_text(encoding="utf-8")
        root = ET.fromstring(xml)
        for response in root.findall(".//active-response"):
            rules_id = response.findtext("rules_id") or ""
            self.assertNotIn("10711", [item.strip() for item in rules_id.split(",")])

    def test_decoder_and_rule_documentation_exist(self):
        self.assertTrue(DECODER_DOC.is_file())
        self.assertTrue(RULE_DOC.is_file())
        self.assertIn("10711", RULE_DOC.read_text(encoding="utf-8"))
        doc = DECODER_DOC.read_text(encoding="utf-8")
        self.assertIn("independiente", doc)
        self.assertIn("sin offset", doc)


if __name__ == "__main__":
    unittest.main()
