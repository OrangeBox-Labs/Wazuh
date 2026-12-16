import ast
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INTEGRATION = ROOT / "configuration" / "manager" / "integrations" / "custom-orangebox-email.py"


def load_integrated_filter(function_name, **extra_globals):
    """Load a real filter function without executing the mailer entry point."""
    source = INTEGRATION.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(INTEGRATION))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == function_name
    )
    module = ast.Module(body=[function], type_ignores=[])
    namespace = {"re": re}
    namespace.update(extra_globals)
    exec(compile(module, str(INTEGRATION), "exec"), namespace)
    return namespace[function.name]


is_expected_google_hosts_rewrite = load_integrated_filter(
    "_is_expected_google_hosts_rewrite"
)
is_google_hosts_semantic_noop = load_integrated_filter(
    "_is_google_hosts_semantic_noop"
)
is_expected_google_sudoers_recreation = load_integrated_filter(
    "_is_expected_google_sudoers_recreation"
)

is_expected_google_hosts_whitespace_normalization = load_integrated_filter(
    "_is_expected_google_hosts_whitespace_normalization"
)
is_expected_cpanel_comet_runtime_churn = load_integrated_filter(
    "_is_expected_cpanel_comet_runtime_churn"
)
is_expected_systemd_service_unit_deletion = load_integrated_filter(
    "_is_expected_systemd_service_unit_deletion"
)


def _groups_from_test_alert(alert_json):
    agent = alert_json.get("agent", {})
    raw_groups = agent.get("groups", []) if isinstance(agent, dict) else []
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    if not isinstance(raw_groups, list):
        raw_groups = []
    if isinstance(agent, dict) and agent.get("group"):
        raw_groups.append(agent["group"])
    return [str(group).strip().upper() for group in raw_groups]


is_managed_cpanel_dns_agent = load_integrated_filter(
    "_is_managed_cpanel_dns_agent",
    extract_agent_groups=_groups_from_test_alert,
)
is_expected_managed_cgroup_oom = load_integrated_filter(
    "_is_expected_managed_cgroup_oom",
    _is_managed_cpanel_dns_agent=is_managed_cpanel_dns_agent,
)
is_expected_google_hosts_metadata_reorder = load_integrated_filter(
    "_is_expected_google_hosts_metadata_reorder"
)
is_expected_google_hosts_atomic_rewrite_without_diff = load_integrated_filter(
    "_is_expected_google_hosts_atomic_rewrite_without_diff"
)
is_expected_google_hosts_hostname_addition = load_integrated_filter(
    "_is_expected_google_hosts_hostname_addition"
)
is_expected_imunify360_cron_update = load_integrated_filter(
    "_is_expected_imunify360_cron_update"
)
is_expected_jetapps_cron_reschedule = load_integrated_filter(
    "_is_expected_jetapps_cron_reschedule"
)
is_expected_imunify_agent_proxy_symlink_cleanup = load_integrated_filter(
    "_is_expected_imunify_agent_proxy_symlink_cleanup"
)
is_expected_imunify_cron_cleanup = load_integrated_filter(
    "_is_expected_imunify_cron_cleanup"
)
is_expected_cpanel_nftables_smtp_restrictions_update = load_integrated_filter(
    "_is_expected_cpanel_nftables_smtp_restrictions_update"
)
is_expected_ns1_cpanel_nftables_smtp_cycle_update = load_integrated_filter(
    "_is_expected_ns1_cpanel_nftables_smtp_cycle_update"
)
is_expected_cloudlinux_xray_cron_reschedule = load_integrated_filter(
    "_is_expected_cloudlinux_xray_cron_reschedule"
)
is_expected_imunify_csf_allow_temp_churn = load_integrated_filter(
    "_is_expected_imunify_csf_allow_temp_churn"
)
is_expected_imunify_csf_pignore_newline = load_integrated_filter(
    "_is_expected_imunify_csf_pignore_newline"
)
is_expected_csf_allow_reorder = load_integrated_filter(
    "_is_expected_csf_allow_reorder"
)
is_expected_inventory_fwupd_refresh_discovery = load_integrated_filter(
    "_is_expected_inventory_fwupd_refresh_discovery"
)
is_expected_cpanel_analytics_cron_churn = load_integrated_filter(
    "_is_expected_cpanel_analytics_cron_churn"
)
is_expected_cpanel_analytics_lock_cleanup = load_integrated_filter(
    "_is_expected_cpanel_analytics_lock_cleanup"
)
is_expected_socialbee_timer_cleanup = load_integrated_filter(
    "_is_expected_socialbee_timer_cleanup"
)
is_expected_bitninja_systemd_update = load_integrated_filter(
    "_is_expected_bitninja_systemd_update"
)
is_expected_bitninja_dpkg_systemd_temp_cleanup = load_integrated_filter(
    "_is_expected_bitninja_dpkg_systemd_temp_cleanup"
)
is_expected_sshd_pam_lock_cleanup = load_integrated_filter(
    "_is_expected_sshd_pam_lock_cleanup"
)
is_expected_cpanel_exim_pam_temp_cleanup = load_integrated_filter(
    "_is_expected_cpanel_exim_pam_temp_cleanup"
)

MDS_DIFF = (
    "3d2\n"
    "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
    "4a4\n"
    "> 169.254.169.254 metadata.google.internal # Added by Google - MDS"
)

HOST_DIFF = (
    "3d2\n"
    "< 192.0.2.21 webserver01.example.invalid neo-webserver # Added by Google - Hostname\n"
    "4a4\n"
    "> 192.0.2.21 webserver01.example.invalid neo-webserver # Added by Google - Hostname"
)


class GoogleHostsEmailIntegrationTests(unittest.TestCase):
    def make_alert(
        self,
        diff=MDS_DIFF,
        mode="whodata",
        process="/usr/bin/sed",
        user="root",
        effective_uid="0",
        path="/etc/hosts",
        rule_id="10036",
    ):
        syscheck = {"path": path, "mode": mode, "diff": diff}
        if process is not None or user is not None or effective_uid is not None:
            process_data = {"name": process} if process is not None else {}
            if process == "/usr/bin/sed":
                process_data.update({
                    "id": "3331371",
                    "ppid": "3331369",
                    "parent_name": "/usr/bin/bash",
                    "cwd": "/",
                })
            syscheck["audit"] = {
                "process": process_data,
                "user": {"name": user, "id": "0"} if user is not None else {},
                "effective_user": {"id": effective_uid, "name": "root"} if effective_uid is not None else {},
            }
        return {"rule": {"id": rule_id}, "syscheck": syscheck}

    def test_support_linuxhost_scheduled_hostname_reorder_with_compact_append_command(self):
        # Payload observed on support.example.invalid: Wazuh emits "4a" rather
        # than the "4a4" spelling used by earlier fixtures.
        diff = (
            "3d2\n"
            "< 192.0.2.5 dns01.us-central1-c.c.example.internal "
            "neolinuxhost # Added by Google - Hostname\n"
            "4a\n"
            "> 192.0.2.5 dns01.us-central1-c.c.example.internal "
            "neolinuxhost # Added by Google - Hostname"
        )
        alert = self.make_alert(
            diff=diff,
            mode="scheduled",
            process=None,
            user=None,
            effective_uid=None,
        )
        alert["agent"] = {
            "id": "084",
            "name": "support.example.invalid",
            "ip": "192.0.2.5",
            "groups": ["default"],
        }
        self.assertTrue(is_expected_google_hosts_rewrite(alert))

    def test_actual_production_events_are_suppressed_from_email(self):
        sed_event = self.make_alert(
            diff=MDS_DIFF, process="/usr/bin/sed", user="root", effective_uid="0"
        )
        syscheckd_event = self.make_alert(
            diff=HOST_DIFF,
            process="/opt/ossec/bin/wazuh-syscheckd",
            user="root",
            effective_uid="0",
        )
        self.assertTrue(is_expected_google_hosts_rewrite(sed_event))
        self.assertTrue(is_expected_google_hosts_rewrite(syscheckd_event))

    def test_google_hostname_single_deletion_and_addition_are_generic(self):
        # No fijar IP, FQDN, alias ni IP del agente. Tampoco exigir la ruta
        # exacta de sed/bash: el marker Google y el contexto root son la señal.
        deleted = (
            "4d3\n"
            "< 192.0.2.77 dynamic-host.us-central1-a.c.example.internal "
            "dynamic-host extra-alias # Added by Google - Hostname"
        )
        alert = self.make_alert(diff=deleted, process="/usr/bin/python3")
        alert["agent"] = {"name": "any-host.example.net", "ip": "192.0.2.44", "groups": ["default"]}
        self.assertTrue(is_expected_google_hosts_rewrite(alert))

        added = (
            "4a4\n"
            "> 192.0.2.88 another-host.europe-west1-b.c.example.internal "
            "another-host alias2 # Added by Google - Hostname"
        )
        alert = self.make_alert(
            diff=added,
            mode="scheduled",
            process=None,
            user=None,
            effective_uid=None,
        )
        self.assertTrue(is_expected_google_hosts_rewrite(alert))

    def test_google_hostname_single_entry_allows_realtime_and_whodata_variants(self):
        diff = (
            "7d6\n"
            "< 192.0.2.125 instance-name.internal instance-name # Added by Google - Hostname"
        )
        for mode in ("whodata", "scheduled", "realtime"):
            with self.subTest(mode=mode):
                alert = self.make_alert(
                    diff=diff,
                    mode=mode,
                    process="/usr/bin/anything",
                    user="root",
                    effective_uid="0",
                )
                if mode != "whodata":
                    alert["syscheck"].pop("audit", None)
                self.assertTrue(is_expected_google_hosts_rewrite(alert))

    def test_google_hostname_single_entry_keeps_non_root_and_non_google_changes_alertable(self):
        diff = (
            "4d3\n"
            "< 192.0.2.21 dynamic-host.example.internal host alias # Added by Google - Hostname"
        )
        non_root = self.make_alert(diff=diff, user="www-data", effective_uid="1000")
        self.assertFalse(is_expected_google_hosts_rewrite(non_root))

        non_google = self.make_alert(
            diff="4d3\n< 192.0.2.21 dynamic-host.example.internal host alias # managed manually"
        )
        self.assertFalse(is_expected_google_hosts_rewrite(non_google))

        extra_change = self.make_alert(
            diff=diff + "\n4a4\n> 192.0.2.50 injected.example.test injected"
        )
        self.assertFalse(is_expected_google_hosts_rewrite(extra_change))

        wrong_event = self.make_alert(diff=diff)
        wrong_event["syscheck"]["event"] = "deleted"
        self.assertFalse(is_expected_google_hosts_rewrite(wrong_event))

    def test_syscheckd_supports_both_deployed_paths(self):
        alert = self.make_alert(diff=HOST_DIFF, process="/opt/ossec/bin/wazuh-syscheckd")
        self.assertTrue(is_expected_google_hosts_rewrite(alert))
        alert["syscheck"]["audit"]["process"]["name"] = "/var/ossec/bin/wazuh-syscheckd"
        self.assertTrue(is_expected_google_hosts_rewrite(alert))

    def test_hostname_rewrite_allows_whitespace_and_google_suffix_normalization(self):
        diff = (
            "3d2\n"
            "< 192.0.2.5\t\tneo-webserver.us-central1-a.c.example.internal hostalias # Added by Google\n"
            "4a4\n"
            "> 192.0.2.5 neo-webserver.us-central1-a.c.example.internal hostalias # Added by Google - Hostname"
        )
        self.assertTrue(is_expected_google_hosts_rewrite(self.make_alert(diff=diff)))

    def test_scheduled_and_realtime_require_the_complete_exact_diff(self):
        for mode in ("scheduled", "realtime"):
            with self.subTest(mode=mode):
                alert = self.make_alert(
                    diff=MDS_DIFF,
                    mode=mode,
                    process=None,
                    user=None,
                    effective_uid=None,
                )
                self.assertTrue(is_expected_google_hosts_rewrite(alert))
                alert["syscheck"]["diff"] = None
                self.assertFalse(is_expected_google_hosts_rewrite(alert))

    def test_real_hosts_changes_are_not_suppressed(self):
        changed_ip = HOST_DIFF.replace("192.0.2.21", "192.0.2.99", 1)
        changed_fqdn = HOST_DIFF.replace("webserver01.example.invalid", "attacker.example", 1)
        changed_alias = HOST_DIFF.replace("neo-webserver #", "otheralias #", 1)
        for diff in (
            changed_ip,
            changed_fqdn,
            changed_alias,
            HOST_DIFF + "\n> 192.0.2.5 evil.example evil",
        ):
            with self.subTest(diff=diff):
                self.assertFalse(is_expected_google_hosts_rewrite(self.make_alert(diff=diff)))

    def test_unknown_actor_or_identity_is_fail_open(self):
        cases = (
            {"process": "/usr/bin/curl"},
            {"user": "nobody"},
            {"effective_uid": "1000"},
            {"process": None},
            {"user": None},
            {"effective_uid": None},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                values = {
                    "process": "/usr/bin/sed",
                    "user": "root",
                    "effective_uid": "0",
                }
                values.update(overrides)
                self.assertFalse(is_expected_google_hosts_rewrite(self.make_alert(**values)))

    def test_only_rule_10036_and_exact_hosts_path_are_eligible(self):
        self.assertFalse(is_expected_google_hosts_rewrite(self.make_alert(rule_id="10030")))
        self.assertFalse(is_expected_google_hosts_rewrite(self.make_alert(path="/etc/resolv.conf")))
        self.assertFalse(is_expected_google_hosts_rewrite(self.make_alert(mode="other")))
        self.assertFalse(is_expected_google_hosts_rewrite(None))

    def test_missing_diff_requires_exact_whodata_identity(self):
        # Who-Data sin diff solo se acepta con root/sed, PID/PPID y cwd exactos.
        self.assertTrue(is_expected_google_hosts_rewrite(self.make_alert(diff=None)))
        self.assertFalse(
            is_expected_google_hosts_rewrite(
                self.make_alert(diff=None, mode="scheduled", process=None, user=None, effective_uid=None)
            )
        )
        self.assertFalse(
            is_expected_google_hosts_rewrite(
                self.make_alert(diff="", process="/usr/bin/curl")
            )
        )

    def test_filter_is_defined_and_called_inside_existing_integration(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        self.assertIn("def _is_google_hosts_semantic_noop(alert_json):", source)
        filter_call = source.index("if _is_google_hosts_semantic_noop(alert_json):")
        normal_flow = source.index("description = alert_json.get(", filter_call)
        self.assertLess(filter_call, normal_flow)
        self.assertNotIn("from orangebox_fim_email_filter", source)

    def test_no_standalone_fim_email_helper_file_exists(self):
        standalone = INTEGRATION.parent / "orangebox_fim_email_filter.py"
        self.assertFalse(standalone.exists())



class SystemdServiceUnitDeletionEmailIntegrationTests(unittest.TestCase):
    def make_alert(
        self,
        path="/etc/systemd/system/dovecot.service;6b0e3823",
        event="deleted",
        rule_id="10044",
        mode="realtime",
        agent_name="dns01.example.invalid",
    ):
        return {
            "rule": {"id": rule_id},
            "agent": {"name": agent_name, "groups": ["default"]},
            "syscheck": {"path": path, "event": event, "mode": mode},
        }

    def test_dovecot_production_event_and_any_service_unit_are_suppressed(self):
        paths = (
            "/etc/systemd/system/dovecot.service;6b0e3823",
            "/etc/systemd/system/dovecot.service",
            "/etc/systemd/system/postfix.service;ABCDEF12",
            "/etc/systemd/system/example@worker.service",
            "/etc/systemd/system/multi-user.target.wants/lvestats.service;6b0e3823",
            "/etc/systemd/user/example-user.service",
            "/etc/systemd/user/default.target.wants/example-user.service;abcdef1234567890",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue(
                    is_expected_systemd_service_unit_deletion(
                        self.make_alert(path=path)
                    )
                )

    def test_global_filter_does_not_depend_on_agent_or_fim_mode(self):
        for mode in ("realtime", "scheduled", "whodata", "", "unknown-mode"):
            with self.subTest(mode=mode):
                alert = self.make_alert(mode=mode, agent_name="any-agent.example")
                self.assertTrue(is_expected_systemd_service_unit_deletion(alert))

    def test_only_rule_10044_deletions_of_service_units_match(self):
        cases = (
            {"event": "modified"},
            {"event": "added"},
            {"rule_id": "10034"},
            {"path": "/usr/lib/systemd/system/dovecot.service"},
            {"path": "/etc/systemd/system/dovecot.socket"},
            {"path": "/etc/systemd/system/dovecot.timer"},
            {"path": "/etc/systemd/system/dovecot.service.d/override.conf"},
            {"path": "/etc/systemd/system/dovecot.service.dpkg-new"},
            {"path": "/etc/systemd/system/dovecot.service;1234"},
            {"path": "/etc/systemd/system/dovecot.service;ZZZZZZZZ"},
            {"path": "/etc/systemd/system"},
            {"path": None},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                values = {
                    "path": "/etc/systemd/system/dovecot.service;6b0e3823",
                    "event": "deleted",
                    "rule_id": "10044",
                }
                values.update(overrides)
                self.assertFalse(
                    is_expected_systemd_service_unit_deletion(
                        self.make_alert(**values)
                    )
                )

    def test_filter_is_global_and_called_before_managed_cpanel_dns_group_scope(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        self.assertIn(
            "def _is_expected_systemd_service_unit_deletion(alert_json):",
            source,
        )
        filter_call = source.index(
            "if _is_expected_systemd_service_unit_deletion(alert_json):"
        )
        group_scope = source.index("_managed_cpanel_dns_fim_scope =")
        normal_flow = source.index("description = alert_json.get(", filter_call)
        self.assertLess(filter_call, group_scope)
        self.assertLess(filter_call, normal_flow)


class BitNinjaSystemdEmailIntegrationTests(unittest.TestCase):
    """Apenas a atualização Who-Data conhecida de BitNinja omite el correo."""

    def make_alert(self):
        return {
            "rule": {"id": "10034"},
            "agent": {"name": "webserver01.example.invalid"},
            "syscheck": {
                "path": "/etc/systemd/system/bitninja.service",
                "mode": "whodata",
                "event": "modified",
                "audit": {
                    "user": {"name": "root", "id": "0"},
                    "group": {"name": "bitninja"},
                    "effective_user": {"name": "root", "id": "0"},
                    "process": {
                        "name": "/usr/bin/python3.9",
                        "parent_name": "/usr/bin/bash",
                        "id": "1275095",
                        "ppid": "1275094",
                        "cwd": "/opt/bitninja",
                    },
                },
            },
        }

    def test_exact_observed_bitninja_update_is_suppressed_from_email(self):
        self.assertTrue(is_expected_bitninja_systemd_update(self.make_alert()))

    def test_any_scope_or_actor_change_is_fail_open(self):
        mutations = (
            (("rule", "id"), "10034x"),
            (("agent", "name"), "other.example"),
            (("syscheck", "path"), "/etc/systemd/system/ssh.service"),
            (("syscheck", "mode"), "scheduled"),
            (("syscheck", "event"), "deleted"),
            (("syscheck", "audit", "user", "name"), "bitninja"),
            (("syscheck", "audit", "user", "id"), "1000"),
            (("syscheck", "audit", "group", "name"), "root"),
            (("syscheck", "audit", "effective_user", "id"), "1000"),
            (("syscheck", "audit", "process", "name"), "/usr/bin/python3"),
            (("syscheck", "audit", "process", "parent_name"), "/usr/bin/systemd"),
            (("syscheck", "audit", "process", "cwd"), "/tmp"),
            (("syscheck", "audit", "process", "id"), ""),
            (("syscheck", "audit", "process", "ppid"), ""),
        )
        for path, changed in mutations:
            with self.subTest(path=path):
                alert = self.make_alert()
                node = alert
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = changed
                self.assertFalse(is_expected_bitninja_systemd_update(alert))

    def test_missing_audit_or_non_dictionary_input_is_fail_open(self):
        alert = self.make_alert()
        del alert["syscheck"]["audit"]
        self.assertFalse(is_expected_bitninja_systemd_update(alert))
        self.assertFalse(is_expected_bitninja_systemd_update(None))

    def test_filter_is_called_before_normal_email_flow(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        self.assertIn("def _is_expected_bitninja_systemd_update(alert_json):", source)
        filter_call = source.index("if _is_expected_bitninja_systemd_update(alert_json):")
        normal_flow = source.index("description = alert_json.get(", filter_call)
        self.assertLess(filter_call, normal_flow)


class BitNinjaDpkgSystemdTempCleanupTests(unittest.TestCase):
    """Solo la limpieza temporal dpkg observada se suprime del correo."""

    def make_alert(self, path="/etc/systemd/system/bitninja.service.dpkg-new"):
        return {
            "rule": {"id": "10044"},
            "agent": {"name": "webserver02.example.invalid", "ip": "192.0.2.3"},
            "syscheck": {
                "path": path,
                "mode": "whodata",
                "event": "deleted",
                "audit": {
                    "user": {"name": "root", "id": "0"},
                    "group": {"name": "root"},
                    "effective_user": {"name": "root", "id": "0"},
                    "process": {
                        "name": "/usr/bin/dpkg",
                        "parent_name": "/usr/bin/apt-get",
                        "id": "1262967",
                        "ppid": "1262938",
                        "cwd": "/",
                    },
                },
            },
        }

    def test_all_four_observed_temporary_files_are_suppressed(self):
        paths = (
            "/etc/systemd/system/bitninja.service.dpkg-new",
            "/etc/systemd/system/bitninja.service.dpkg-tmp",
            "/etc/systemd/system/bitninja-waf3.service.dpkg-new",
            "/etc/systemd/system/bitninja-waf3.service.dpkg-tmp",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue(
                    is_expected_bitninja_dpkg_systemd_temp_cleanup(self.make_alert(path))
                )

    def test_real_unit_deletions_and_unobserved_paths_are_not_suppressed(self):
        paths = (
            "/etc/systemd/system/bitninja.service",
            "/etc/systemd/system/bitninja-waf3.service",
            "/etc/systemd/system/ssh.service.dpkg-new",
            "/etc/systemd/system/bitninja.service.dpkg-old",
            "/etc/systemd/system/other/bitninja.service.dpkg-new",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertFalse(
                    is_expected_bitninja_dpkg_systemd_temp_cleanup(self.make_alert(path))
                )

    def test_any_rule_agent_event_mode_or_actor_change_is_fail_open(self):
        mutations = (
            (("rule", "id"), "10034"),
            (("agent", "name"), "other.example"),
            (("agent", "ip"), "192.0.2.99"),
            (("syscheck", "mode"), "scheduled"),
            (("syscheck", "event"), "modified"),
            (("syscheck", "audit", "user", "name"), "nobody"),
            (("syscheck", "audit", "user", "id"), "1000"),
            (("syscheck", "audit", "group", "name"), "bitninja"),
            (("syscheck", "audit", "effective_user", "id"), "1000"),
            (("syscheck", "audit", "process", "name"), "/usr/bin/rm"),
            (("syscheck", "audit", "process", "parent_name"), "/usr/bin/systemd"),
            (("syscheck", "audit", "process", "cwd"), "/tmp"),
            (("syscheck", "audit", "process", "id"), ""),
            (("syscheck", "audit", "process", "ppid"), ""),
        )
        for path, changed in mutations:
            with self.subTest(path=path):
                alert = self.make_alert()
                node = alert
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = changed
                self.assertFalse(is_expected_bitninja_dpkg_systemd_temp_cleanup(alert))

    def test_missing_audit_or_non_dictionary_input_is_fail_open(self):
        alert = self.make_alert()
        del alert["syscheck"]["audit"]
        self.assertFalse(is_expected_bitninja_dpkg_systemd_temp_cleanup(alert))
        self.assertFalse(is_expected_bitninja_dpkg_systemd_temp_cleanup(None))

    def test_filter_is_called_before_normal_email_flow(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        self.assertIn(
            "def _is_expected_bitninja_dpkg_systemd_temp_cleanup(alert_json):",
            source,
        )
        filter_call = source.index(
            "if _is_expected_bitninja_dpkg_systemd_temp_cleanup(alert_json):"
        )
        normal_flow = source.index("description = alert_json.get(", filter_call)
        self.assertLess(filter_call, normal_flow)





class GoogleHostsNoDiffAtomicRewriteTests(unittest.TestCase):
    """Reescrituras /etc/hosts sin diff útil, sin allowlist por equipo."""

    def make_alert(self):
        return {
            "rule": {"id": "10036", "level": 13},
            "agent": {
                "id": "999",
                "name": "vps.example.invalid",
                "ip": "192.0.2.2",
                "groups": ["orangebox", "hardening", "fim", "network", "dns"],
            },
            "syscheck": {
                "path": "/etc/hosts",
                "mode": "scheduled",
                "event": "modified",
                "diff": "No content changes were found for this file.",
                "changed_attributes": ["inode", "mtime", "md5", "sha1", "sha256"],
                "size_before": "541",
                "size_after": "541",
            },
            "full_log": (
                "Old md5sum was: 512446f78c47aea662ce20c268e96017\n"
                "New md5sum is : 3833ed0bac89d98af85f5d49ec9c97da\n"
                "Old sha1sum was: ea32a99d1e66bddde575dddb40f279489f38f9cb\n"
                "New sha1sum is : 5968aab0890c60c12f45158264af546d11de9115\n"
                "Old sha256sum was: 8149bfdb8d2442e2bb79a1b0220b085b64a8263376e8da698b8d052580a37b3a\n"
                "New sha256sum is : 9b1e127d66cc897b577d048cf29ecbe2eca15c0deb80c75c8e67aee3b122f845\n"
            ),
        }

    def test_actual_541_byte_event_is_suppressed(self):
        self.assertTrue(
            is_expected_google_hosts_atomic_rewrite_without_diff(self.make_alert())
        )

    def test_new_unknown_host_hashes_are_accepted_for_any_agent(self):
        alert = self.make_alert()
        alert["agent"] = {
            "name": "unrelated.example.net",
            "ip": "192.0.2.77",
            "groups": ["default"],
        }
        alert["syscheck"]["size_before"] = "128"
        alert["syscheck"]["size_after"] = "128"
        alert["full_log"] = (
            "Old md5sum was: " + ("a" * 32) + "\n"
            "New md5sum is : " + ("b" * 32) + "\n"
            "Old sha1sum was: " + ("c" * 40) + "\n"
            "New sha1sum is : " + ("d" * 40) + "\n"
            "Old sha256sum was: " + ("e" * 64) + "\n"
            "New sha256sum is : " + ("f" * 64) + "\n"
        )
        self.assertTrue(
            is_expected_google_hosts_atomic_rewrite_without_diff(alert)
        )

    def test_agent_identity_and_groups_are_not_required(self):
        alert = self.make_alert()
        alert.pop("agent")
        self.assertTrue(
            is_expected_google_hosts_atomic_rewrite_without_diff(alert)
        )

    def test_comma_separated_changed_attributes_are_supported(self):
        alert = self.make_alert()
        alert["syscheck"]["changed_attributes"] = (
            "inode, mtime, md5, sha1, sha256"
        )
        self.assertTrue(
            is_expected_google_hosts_atomic_rewrite_without_diff(alert)
        )

    def test_real_diff_wrong_rule_path_mode_or_event_remains_visible(self):
        mutations = []

        real_diff = self.make_alert()
        real_diff["syscheck"]["diff"] = (
            "8c8\n< 192.0.2.8 trusted.example trusted\n"
            "---\n> 192.0.2.8 attacker.example attacker"
        )
        mutations.append(real_diff)

        wrong_rule = self.make_alert()
        wrong_rule["rule"]["id"] = "10035"
        mutations.append(wrong_rule)

        wrong_path = self.make_alert()
        wrong_path["syscheck"]["path"] = "/etc/hosts.evil"
        mutations.append(wrong_path)

        wrong_mode = self.make_alert()
        wrong_mode["syscheck"]["mode"] = "whodata"
        mutations.append(wrong_mode)

        wrong_event = self.make_alert()
        wrong_event["syscheck"]["event"] = "deleted"
        mutations.append(wrong_event)

        for alert in mutations:
            with self.subTest(rule=alert["rule"]["id"], path=alert["syscheck"]["path"]):
                self.assertFalse(
                    is_expected_google_hosts_atomic_rewrite_without_diff(alert)
                )

    def test_size_or_unrelated_fim_attribute_change_remains_visible(self):
        mutations = []

        changed_size = self.make_alert()
        changed_size["syscheck"]["changed_attributes"].append("size")
        mutations.append(changed_size)

        changed_owner = self.make_alert()
        changed_owner["syscheck"]["changed_attributes"].append("uid")
        mutations.append(changed_owner)

        different_sizes = self.make_alert()
        different_sizes["syscheck"]["size_after"] = "542"
        mutations.append(different_sizes)

        for alert in mutations:
            with self.subTest(attributes=alert["syscheck"]["changed_attributes"]):
                self.assertFalse(
                    is_expected_google_hosts_atomic_rewrite_without_diff(alert)
                )

    def test_inode_mtime_and_sha256_must_all_be_changed(self):
        for attribute in ("inode", "mtime", "sha256"):
            with self.subTest(attribute=attribute):
                alert = self.make_alert()
                alert["syscheck"]["changed_attributes"].remove(attribute)
                self.assertFalse(
                    is_expected_google_hosts_atomic_rewrite_without_diff(alert)
                )

    def test_missing_or_invalid_hashes_remain_visible(self):
        mutations = []

        missing_hash = self.make_alert()
        missing_hash["full_log"] = "Old sha256sum was: " + ("a" * 64)
        mutations.append(missing_hash)

        malformed_hash = self.make_alert()
        malformed_hash["syscheck"]["sha256_before"] = "not-a-hash"
        mutations.append(malformed_hash)

        unchanged_hash = self.make_alert()
        unchanged_hash["syscheck"]["sha256_before"] = "a" * 64
        unchanged_hash["syscheck"]["sha256_after"] = "a" * 64
        mutations.append(unchanged_hash)

        for alert in mutations:
            self.assertFalse(
                is_expected_google_hosts_atomic_rewrite_without_diff(alert)
            )




class GoogleCloudSudoersMailExceptionTests(unittest.TestCase):
    """Solo los dos fingerprints FIM conocidos de google_sudoers omiten correo."""

    EMPTY_STATE = {
        "size": "0",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
    CANONICAL_STATE = {
        "size": "43",
        "md5": "ed92b51e38a54f8fb1d5ad30331c6eeb",
        "sha1": "77bffd38f306c1750592f1983579b3ca5081f9b3",
        "sha256": "24a370c5da8aabca71ecee3a1abc691429e618dfc667bef59aeee2a202c04b6c",
    }

    def make_alert(self, size_after="0", agent=None):
        after = self.EMPTY_STATE if size_after == "0" else self.CANONICAL_STATE
        before = self.CANONICAL_STATE if size_after == "0" else self.EMPTY_STATE
        syscheck = {
            "path": "/etc/sudoers.d/google_sudoers",
            "mode": "realtime",
            "event": "modified",
            "size_before": before["size"],
            "size_after": after["size"],
            "changed_attributes": ["inode", "mtime", "md5", "sha1", "sha256"],
        }
        for attribute in ("md5", "sha1", "sha256"):
            syscheck[f"{attribute}_before"] = before[attribute]
            syscheck[f"{attribute}_after"] = after[attribute]

        alert = {
            "rule": {"id": "10032", "level": 13},
            "syscheck": syscheck,
        }
        if agent is not None:
            alert["agent"] = agent
        return alert

    def test_empty_and_canonical_states_are_global_across_agents(self):
        agents = (
            {"id": "001", "name": "dns02.example.invalid", "ip": "192.0.2.93", "groups": ["default"]},
            {"id": "999", "name": "other.example.net", "ip": "192.0.2.90", "groups": ["unrelated"]},
            None,
        )
        for agent in agents:
            for size_after in ("0", "43"):
                with self.subTest(agent=agent, size_after=size_after):
                    self.assertTrue(
                        is_expected_google_sudoers_recreation(
                            self.make_alert(size_after=size_after, agent=agent)
                        )
                    )

    def test_unrecognized_scope_content_or_transition_remains_notifiable(self):
        base = self.make_alert(size_after="0")
        mutations = []

        wrong_rule = self.make_alert()
        wrong_rule["rule"]["id"] = "10031"
        mutations.append(wrong_rule)

        wrong_path = self.make_alert()
        wrong_path["syscheck"]["path"] = "/etc/sudoers.d/custom"
        mutations.append(wrong_path)

        wrong_mode = self.make_alert()
        wrong_mode["syscheck"]["mode"] = "scheduled"
        mutations.append(wrong_mode)

        wrong_event = self.make_alert()
        wrong_event["syscheck"]["event"] = "deleted"
        mutations.append(wrong_event)

        wrong_size = self.make_alert()
        wrong_size["syscheck"]["size_after"] = "44"
        mutations.append(wrong_size)

        wrong_md5 = self.make_alert()
        wrong_md5["syscheck"]["md5_after"] = "0" * 32
        mutations.append(wrong_md5)

        missing_sha1 = self.make_alert()
        missing_sha1["syscheck"].pop("sha1_after")
        mutations.append(missing_sha1)

        wrong_previous_size = self.make_alert()
        wrong_previous_size["syscheck"]["size_before"] = "44"
        mutations.append(wrong_previous_size)

        wrong_previous_hash = self.make_alert()
        wrong_previous_hash["syscheck"]["sha256_before"] = "0" * 64
        mutations.append(wrong_previous_hash)

        unexpected_attribute = self.make_alert()
        unexpected_attribute["syscheck"]["changed_attributes"].append("uid")
        mutations.append(unexpected_attribute)

        unknown_restore = self.make_alert(size_after="43")
        unknown_restore["syscheck"]["sha256_after"] = "0" * 64
        mutations.append(unknown_restore)

        for alert in mutations:
            with self.subTest(syscheck=alert["syscheck"]):
                self.assertFalse(is_expected_google_sudoers_recreation(alert))

    def test_previous_state_fields_may_be_absent_but_must_match_when_present(self):
        alert = self.make_alert(size_after="43")
        for key in (
            "size_before",
            "md5_before",
            "sha1_before",
            "sha256_before",
        ):
            alert["syscheck"].pop(key)
        self.assertTrue(is_expected_google_sudoers_recreation(alert))



class GoogleCloudHostnameAdditionTests(unittest.TestCase):
    def make_alert(self):
        return {
            "rule": {"id": "10036"},
            "agent": {"name": "server27.example.invalid", "ip": "192.0.2.18"},
            "syscheck": {
                "path": "/etc/hosts",
                "mode": "whodata",
                "event": "modified",
                "diff": (
                    "3a4\n"
                    "> 192.0.2.18 server27.example.invalid srv27 # Added by Google - Hostname"
                ),
                "audit": {
                    "user": {"name": "root", "id": "0"},
                    "effective_user": {"name": "root", "id": "0"},
                    "process": {
                        "name": "/usr/bin/sed",
                        "parent_name": "N/A",
                        "id": "3331371",
                        "ppid": "3331369",
                        "cwd": "/",
                    },
                },
            },
        }

    def test_exact_google_hostname_entry_is_suppressed(self):
        self.assertTrue(
            is_expected_google_hosts_hostname_addition(self.make_alert())
        )

    def test_wrong_ip_entry_or_process_is_fail_open(self):
        alert = self.make_alert()
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "192.0.2.18", "192.0.2.199"
        )
        self.assertFalse(is_expected_google_hosts_hostname_addition(alert))
        alert = self.make_alert()
        alert["syscheck"]["audit"]["process"]["name"] = "/usr/bin/curl"
        self.assertFalse(is_expected_google_hosts_hostname_addition(alert))


class Imunify360CronAndCleanupTests(unittest.TestCase):
    def make_cron_alert(self, mode="scheduled"):
        return {
            "rule": {"id": "10035"},
            "syscheck": {
                "path": "/etc/cron.d/imunify360",
                "event": "modified",
                "mode": mode,
                "diff": (
                    "3c3\n"
                    "< 13 *    * * *   root    /usr/sbin/imunify360-watchdog 1200 >/dev/null 2>&1\n"
                    "---\n"
                    "> 3 *     * * *   root    bash -c 'sleep $((RANDOM \\% 1200))'; "
                    "/usr/sbin/imunify360-watchdog 1200 >/dev/null 2>&1"
                ),
            },
        }

    def test_observed_imunify360_cron_update_scheduled_and_whodata(self):
        self.assertTrue(
            is_expected_imunify360_cron_update(self.make_cron_alert())
        )
        alert = self.make_cron_alert("whodata")
        alert["syscheck"]["audit"] = {
            "user": {"name": "root", "id": "0"},
            "effective_user": {"name": "root", "id": "0"},
            "process": {
                "name": "/usr/bin/rm",
                "parent_name": "/usr/bin/bash",
                "id": "2051251",
                "ppid": "2050463",
                "cwd": "/root",
            },
        }
        self.assertTrue(is_expected_imunify360_cron_update(alert))

    def test_modified_command_or_unexpected_actor_is_fail_open(self):
        alert = self.make_cron_alert()
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "imunify360-watchdog 1200", "other-command 1200"
        )
        self.assertFalse(is_expected_imunify360_cron_update(alert))
        alert = self.make_cron_alert("whodata")
        alert["syscheck"]["audit"] = {
            "user": {"name": "root", "id": "0"},
            "effective_user": {"name": "root", "id": "0"},
            "process": {
                "name": "/usr/bin/curl",
                "parent_name": "/usr/bin/bash",
                "id": "10", "ppid": "9", "cwd": "/root",
            },
        }
        self.assertFalse(is_expected_imunify360_cron_update(alert))

    def test_agent_proxy_wants_symlink_cleanup_is_narrow(self):
        alert = {
            "rule": {"id": "10044"},
            "syscheck": {
                "path": "/etc/systemd/system/multi-user.target.wants/imunify-agent-proxy.service",
                "mode": "scheduled",
                "event": "deleted",
            },
        }
        self.assertTrue(is_expected_imunify_agent_proxy_symlink_cleanup(alert))
        alert["syscheck"]["path"] = "/etc/systemd/system/imunify-agent-proxy.service"
        self.assertFalse(is_expected_imunify_agent_proxy_symlink_cleanup(alert))
        alert["syscheck"]["path"] = (
            "/etc/systemd/system/multi-user.target.wants/imunify-agent-proxy.service"
        )
        alert["syscheck"]["event"] = "modified"
        self.assertFalse(is_expected_imunify_agent_proxy_symlink_cleanup(alert))

    def test_imunify360_component_cron_cleanup_is_generic_but_scoped(self):
        allowed_paths = (
            "/etc/cron.d/imunify-notifier;6afe31ac",
            "/etc/cron.d/imunify360-wafd-logrotate;6b0a84a9",
            "/etc/cron.d/imunify360-webshield-check;6b0a84a9",
            "/etc/cron.d/imunify360-wafd-reload;abcdef12",
        )
        for path in allowed_paths:
            alert = {
                "rule": {"id": "10045"},
                "syscheck": {
                    "path": path,
                    "mode": "realtime",
                    "event": "deleted",
                },
            }
            with self.subTest(path=path):
                self.assertTrue(is_expected_imunify_cron_cleanup(alert))

    def test_imunify360_cron_cleanup_rejects_other_crons_or_event_types(self):
        alert = {
            "rule": {"id": "10045"},
            "syscheck": {
                "path": "/etc/cron.d/imunify360-malware-scanner;abcdef12",
                "mode": "realtime",
                "event": "deleted",
            },
        }
        self.assertFalse(is_expected_imunify_cron_cleanup(alert))
        alert["syscheck"]["path"] = "/etc/cron.d/imunify360-webshield-check;bad-hash"
        self.assertFalse(is_expected_imunify_cron_cleanup(alert))
        alert["syscheck"]["path"] = "/etc/cron.d/imunify360-webshield-check;abcdef12"
        alert["syscheck"]["mode"] = "scheduled"
        self.assertFalse(is_expected_imunify_cron_cleanup(alert))
        alert["syscheck"]["mode"] = "realtime"
        alert["syscheck"]["event"] = "modified"
        self.assertFalse(is_expected_imunify_cron_cleanup(alert))
        alert["syscheck"]["event"] = "deleted"
        alert["syscheck"]["audit"] = {"user": {"name": "root", "id": "0"}}
        self.assertFalse(is_expected_imunify_cron_cleanup(alert))


class CpanelNftablesSmtpRestrictionsTests(unittest.TestCase):
    @staticmethod
    def table_lines(uid):
        return [
            "table ip cpanel_smtp_restrict {",
            "\tchain output_nat {",
            "\t\ttype nat hook output priority dstnat; policy accept;",
            "\t\ttcp dport { 25, 465, 587 } meta skuid 0 return",
            f"\ttcp dport {{ 25, 465, 587 }} ip daddr 127.0.0.1 meta skuid {uid} return",
            "\t\ttcp dport { 25, 465, 587 } meta skgid 12 return",
            "\t\ttcp dport { 25, 465, 587 } redirect",
            "\t}",
            "",
            "\tchain output_filter {",
            "\t\ttype filter hook output priority filter; policy accept;",
            "\t\ttcp dport { 25, 465, 587 } meta skuid 0 accept",
            f"\t\ttcp dport {{ 25, 465, 587 }} ip daddr 127.0.0.1 meta skuid {uid} accept",
            "\t\ttcp dport { 25, 465, 587 } meta skgid 12 accept",
            "\t}",
            "}",
            "table ip6 cpanel_smtp_restrict {",
            "\tchain output_nat {",
            "\t\ttype nat hook output priority dstnat; policy accept;",
            "\t\ttcp dport { 25, 465, 587 } meta skuid 0 return",
            "\t\ttcp dport { 25, 465, 587 } meta skgid 12 return",
            "\t\ttcp dport { 25, 465, 587 } redirect",
            "\t}",
            "",
            "\tchain output_filter {",
            "\t\ttype filter hook output priority filter; policy accept;",
            "\t\ttcp dport { 25, 465, 587 } meta skuid 0 accept",
            "\t\ttcp dport { 25, 465, 587 } meta skgid 12 accept",
            "\t}",
            "}",
        ]

    def make_alert(self, uid=995, agent_name="dns03.example.invalid", mode="scheduled"):
        lines = self.table_lines(uid)
        diff = (
            f"73a74,{73 + len(lines)}\n"
            + "\n".join("> " + line for line in lines)
        )
        return {
            "rule": {"id": "10037"},
            "agent": {"name": agent_name, "ip": "192.0.2.83"},
            "syscheck": {
                "path": "/etc/sysconfig/nftables.conf",
                "mode": mode,
                "event": "modified",
                "diff": diff,
            },
        }

    def make_whodata_audit(self, process, group, parent, cwd, ppid="1"):
        return {
            "user": {"name": "root", "id": "0"},
            "group": {"name": group},
            "effective_user": {"name": "root", "id": "0"},
            "process": {
                "name": process,
                "parent_name": parent,
                "id": "2051251",
                "ppid": ppid,
                "cwd": cwd,
            },
        }

    def test_scheduled_cpanel_tables_are_suppressed_across_agents_and_service_uids(self):
        cases = (
            (995, "dns01.example.invalid"),
            (994, "dns03.example.invalid"),
            (1234, "dns02.example.invalid"),
        )
        for uid, agent_name in cases:
            with self.subTest(uid=uid, agent=agent_name):
                self.assertTrue(
                    is_expected_cpanel_nftables_smtp_restrictions_update(
                        self.make_alert(uid=uid, agent_name=agent_name)
                    )
                )

    def test_incomplete_or_modified_firewall_content_remains_notifiable(self):
        alert = self.make_alert()
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "tcp dport { 25, 465, 587 } redirect",
            "tcp dport { 25, 465, 587 } accept",
            1,
        )
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))
        alert = self.make_alert()
        alert["syscheck"]["diff"] = "\n".join(
            alert["syscheck"]["diff"].splitlines()[:-1]
        )
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))

    def test_mismatched_service_uids_and_wrong_scope_fail_open(self):
        alert = self.make_alert()
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "meta skuid 995 accept", "meta skuid 994 accept", 1
        )
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))
        alert = self.make_alert()
        alert["syscheck"]["path"] = "/etc/nftables.conf"
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))
        alert = self.make_alert()
        alert["rule"]["id"] = "10038"
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))
        alert = self.make_alert()
        alert["syscheck"]["mode"] = "realtime"
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))
        alert = self.make_alert()
        alert["syscheck"]["audit"] = {"user": {"name": "root", "id": "0"}}
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))

    def test_whodata_reinsertion_requires_wazuh_syscheckd_but_not_agent_identity(self):
        alert = self.make_alert(mode="whodata")
        alert["syscheck"]["audit"] = self.make_whodata_audit(
            "/var/ossec/bin/wazuh-syscheckd",
            "wazuh",
            "/usr/lib/systemd/systemd",
            "/var/ossec",
            ppid="1",
        )
        self.assertTrue(is_expected_cpanel_nftables_smtp_restrictions_update(alert))
        alert["syscheck"]["audit"]["process"]["name"] = "/usr/bin/curl"
        self.assertFalse(is_expected_cpanel_nftables_smtp_restrictions_update(alert))




class CpanelNftablesLegacyTruncatedFallbackTests(unittest.TestCase):
    def make_alert(self):
        old_md5 = "c4c19182fea60769ef07d20a0e463218"
        new_md5 = "a56a0f61162e5c13ab9ed7cffdb60b28"
        old_sha1 = "57b456102a996f17c3a76bb62ff32e693d2f5f7c"
        new_sha1 = "52142fac34f5bc28a207f28608bebfcbddb40afc"
        old_sha256 = "0086da6d852409501984376cedf892380e8986a334cc54981ad56a62bbf51f8e"
        new_sha256 = "41dcf51f76b5376a586c378e0ae3d8f0716ee0425c6041c884f6441895a0a588"
        full_log = (
            "Size changed from '3935' to '2929' "
            f"'{old_md5}' '{new_md5}' "
            f"'{old_sha1}' '{new_sha1}' "
            f"'{old_sha256}' '{new_sha256}'"
        )
        return {
            "rule": {"id": "10037"},
            "agent": {"name": "dns01.example.invalid", "ip": "192.0.2.3"},
            "full_log": full_log,
            "syscheck": {
                "path": "/etc/sysconfig/nftables.conf",
                "mode": "whodata",
                "event": "modified",
                "size_after": "2929",
                "md5_after": new_md5,
                "sha1_after": new_sha1,
                "sha256_after": new_sha256,
                "diff": "103c103\n< }\n\\ No newline at end of file\n---\n> }",
                "audit": {
                    "user": {"name": "root", "id": "0"},
                    "group": {"name": "root"},
                    "effective_user": {"name": "root", "id": "0"},
                    "process": {
                        "name": "/usr/local/cpanel/3rdparty/perl/542/bin/perl",
                        "parent_name": "/usr/local/cpanel/3rdparty/perl/542/bin/perl",
                        "id": "20201",
                        "ppid": "20199",
                        "cwd": "/",
                    },
                },
            },
        }

    def test_exact_legacy_truncated_transition_remains_suppressed(self):
        self.assertTrue(
            is_expected_ns1_cpanel_nftables_smtp_cycle_update(self.make_alert())
        )

    def test_legacy_fallback_rejects_hash_or_actor_changes(self):
        alert = self.make_alert()
        alert["syscheck"]["sha256_after"] = "0" * 64
        self.assertFalse(is_expected_ns1_cpanel_nftables_smtp_cycle_update(alert))
        alert = self.make_alert()
        alert["syscheck"]["audit"]["process"]["name"] = "/usr/bin/curl"
        self.assertFalse(is_expected_ns1_cpanel_nftables_smtp_cycle_update(alert))




class JetAppsCronRescheduleTests(unittest.TestCase):
    COMMAND = (
        "yum -y update jetapps --disablerepo=* --enablerepo=jetapps "
        "> /dev/null 2>&1 && /usr/bin/jetapps --autoupdate > /dev/null 2>&1"
    )

    def make_alert(
        self,
        mode="realtime",
        old_schedule="35 1 * * *",
        new_schedule="15 23 * * *",
    ):
        old_line = f"{old_schedule} root {self.COMMAND}"
        new_line = f"{new_schedule} root {self.COMMAND}"
        alert = {
            "rule": {"id": "10035"},
            "agent": {"name": "server26.example.invalid", "groups": ["cpanel"]},
            "syscheck": {
                "path": "/etc/cron.d/jetapps",
                "event": "modified",
                "mode": mode,
                "diff": f"2c2\n< {old_line}\n---\n> {new_line}",
            },
        }
        if mode == "whodata":
            alert["syscheck"]["audit"] = {
                "user": {"name": "root", "id": "0"},
                "effective_user": {"name": "root", "id": "0"},
                "process": {
                    "name": "/usr/bin/bash",
                    "parent_name": "/usr/bin/python3.9",
                    "id": "4057073",
                    "ppid": "4057005",
                    "cwd": "/",
                },
            }
        return alert

    def test_observed_realtime_and_whodata_schedule_changes_are_suppressed(self):
        realtime = self.make_alert(
            mode="realtime",
            old_schedule="35 1 * * *",
            new_schedule="15 23 * * *",
        )
        whodata = self.make_alert(
            mode="whodata",
            old_schedule="19 21 * * *",
            new_schedule="14 3 * * *",
        )
        self.assertTrue(is_expected_jetapps_cron_reschedule(realtime))
        self.assertTrue(is_expected_jetapps_cron_reschedule(whodata))

    def test_only_minute_and_hour_change_command_and_calendar_fields_stay_fixed(self):
        same_schedule = self.make_alert(
            old_schedule="35 1 * * *",
            new_schedule="35 1 * * *",
        )
        self.assertFalse(is_expected_jetapps_cron_reschedule(same_schedule))

        changed_calendar = self.make_alert()
        changed_calendar["syscheck"]["diff"] = changed_calendar["syscheck"]["diff"].replace(
            "35 1 * * *", "35 1 25 * *", 1
        )
        self.assertFalse(is_expected_jetapps_cron_reschedule(changed_calendar))

        changed_command = self.make_alert()
        changed_command["syscheck"]["diff"] = changed_command["syscheck"]["diff"].replace(
            "--autoupdate", "--unexpected-option"
        )
        self.assertFalse(is_expected_jetapps_cron_reschedule(changed_command))

        extra_change = self.make_alert()
        extra_change["syscheck"]["diff"] += "\n3a3\n> /usr/bin/unknown"
        self.assertFalse(is_expected_jetapps_cron_reschedule(extra_change))

    def test_wrong_rule_path_event_or_mode_is_fail_open(self):
        mutations = (
            (("rule", "id"), "10036"),
            (("syscheck", "path"), "/etc/cron.d/other"),
            (("syscheck", "event"), "created"),
            (("syscheck", "mode"), "scheduled"),
        )
        for path, value in mutations:
            with self.subTest(path=path):
                alert = self.make_alert()
                node = alert
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                self.assertFalse(is_expected_jetapps_cron_reschedule(alert))

    def test_realtime_requires_no_audit_and_whodata_requires_observed_root_actor(self):
        realtime_with_audit = self.make_alert()
        realtime_with_audit["syscheck"]["audit"] = {"user": {"name": "root", "id": "0"}}
        self.assertFalse(is_expected_jetapps_cron_reschedule(realtime_with_audit))

        missing_audit = self.make_alert(mode="whodata")
        del missing_audit["syscheck"]["audit"]
        self.assertFalse(is_expected_jetapps_cron_reschedule(missing_audit))

        wrong_actor = self.make_alert(mode="whodata")
        wrong_actor["syscheck"]["audit"]["process"]["parent_name"] = "/usr/bin/systemd"
        self.assertFalse(is_expected_jetapps_cron_reschedule(wrong_actor))

        wrong_uid = self.make_alert(mode="whodata")
        wrong_uid["syscheck"]["audit"]["user"]["id"] = "1000"
        self.assertFalse(is_expected_jetapps_cron_reschedule(wrong_uid))


class CloudLinuxXrayCronRescheduleTests(unittest.TestCase):
    def make_alert(self, path):
        if path.endswith("xray_wp_plugin_install"):
            old = (
                "47 13 * * * root ( umask 077; /usr/bin/flock -n "
                "/var/run/xray_sa_plugin.cronlock -c "
                "'umask 0022; exec /usr/sbin/cl-smart-advice wordpress-plugin-install' ) &> /dev/null"
            )
            new = (
                "57 7 * * * root ( umask 077; /usr/bin/flock -n "
                "/var/run/xray_sa_plugin.cronlock -c "
                "'umask 0022; exec /usr/sbin/cl-smart-advice wordpress-plugin-install' ) &> /dev/null"
            )
        else:
            old = (
                "54 12 * * * root ( umask 077; /usr/bin/flock -n "
                "/var/run/xray_upd_metadata.cronlock -c "
                "'umask 0022; exec /usr/sbin/cl-smart-advice update-advices-metadata' ) &> /dev/null"
            )
            new = (
                "34 15 * * * root ( umask 077; /usr/bin/flock -n "
                "/var/run/xray_upd_metadata.cronlock -c "
                "'umask 0022; exec /usr/sbin/cl-smart-advice update-advices-metadata' ) &> /dev/null"
            )
        return {
            "rule": {"id": "10035"},
            "syscheck": {
                "path": path,
                "mode": "whodata",
                "event": "modified",
                "diff": f"1c1\n< {old}\n---\n> {new}",
                "audit": {
                    "user": {"name": "root", "id": "0"},
                    "effective_user": {"name": "root", "id": "0"},
                    "process": {
                        "name": "/usr/bin/bash",
                        "parent_name": "/usr/bin/bash",
                        "id": "518348",
                        "ppid": "518347",
                        "cwd": "/",
                    },
                },
            },
        }

    def test_both_cloudlinux_xray_jobs_allow_only_schedule_change(self):
        for path in (
            "/etc/cron.d/xray_wp_plugin_install",
            "/etc/cron.d/xray_update_advices_metadata",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    is_expected_cloudlinux_xray_cron_reschedule(
                        self.make_alert(path)
                    )
                )

    def test_command_or_process_change_is_fail_open(self):
        alert = self.make_alert("/etc/cron.d/xray_wp_plugin_install")
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "wordpress-plugin-install", "other-command"
        )
        self.assertFalse(is_expected_cloudlinux_xray_cron_reschedule(alert))
        alert = self.make_alert("/etc/cron.d/xray_wp_plugin_install")
        alert["syscheck"]["audit"]["process"]["name"] = "/usr/bin/python3"
        self.assertFalse(is_expected_cloudlinux_xray_cron_reschedule(alert))


class CsfImunifyOperationalChurnTests(unittest.TestCase):
    def make_audit(self, process, parent="/usr/bin/bash", cwd="/"):
        return {
            "user": {"name": "root", "id": "0"},
            "effective_user": {"name": "root", "id": "0"},
            "process": {
                "name": process,
                "parent_name": parent,
                "id": "2014419",
                "ppid": "2014411",
                "cwd": cwd,
            },
        }

    def test_imunify_staging_copy_only_and_known_rule_removals(self):
        alert = {
            "rule": {"id": "10037"},
            "syscheck": {
                "path": "/etc/csf/csf.allow.psRNBZ",
                "mode": "whodata",
                "event": "modified",
                "audit": self.make_audit("/usr/bin/chmod"),
                "diff": (
                    "166,167d165\n"
                    "< tcp|out|d=443|d=198.51.100.151 # csf_tool: imunify360 server\n"
                    "< tcp|out|d=443|d=198.51.100.13 # csf_tool: imunify360 server"
                ),
            },
        }
        self.assertTrue(is_expected_imunify_csf_allow_temp_churn(alert))
        alert["syscheck"]["diff"] = None
        self.assertTrue(is_expected_imunify_csf_allow_temp_churn(alert))

    def test_staging_file_requires_path_and_actor_scope(self):
        alert = {
            "rule": {"id": "10037"},
            "syscheck": {
                "path": "/etc/csf/csf.allow.psRNBZ",
                "mode": "whodata",
                "event": "modified",
                "audit": self.make_audit("/usr/bin/sed"),
            },
        }
        self.assertTrue(is_expected_imunify_csf_allow_temp_churn(alert))
        alert["syscheck"]["path"] = "/etc/csf/csf.allow"
        self.assertFalse(is_expected_imunify_csf_allow_temp_churn(alert))
        alert["syscheck"]["path"] = "/etc/csf/csf.allow.psRNBZ"
        alert["syscheck"]["audit"]["process"]["name"] = "/usr/bin/curl"
        self.assertFalse(is_expected_imunify_csf_allow_temp_churn(alert))
        alert["syscheck"]["audit"] = self.make_audit("/usr/bin/sed", cwd="/tmp")
        self.assertFalse(is_expected_imunify_csf_allow_temp_churn(alert))

    def test_imunify_pignore_blank_line_only(self):
        alert = {
            "rule": {"id": "10037"},
            "syscheck": {
                "path": "/etc/csf/csf.pignore",
                "mode": "whodata",
                "event": "modified",
                "diff": "179a180\n>",
                "audit": self.make_audit("/usr/bin/bash", parent="/usr/bin/python3.9"),
            },
        }
        self.assertTrue(is_expected_imunify_csf_pignore_newline(alert))
        alert["syscheck"]["diff"] = "179a180\n> cmd: malicious"
        self.assertFalse(is_expected_imunify_csf_pignore_newline(alert))

    def test_exact_same_allow_line_reordered_by_mv_is_suppressed(self):
        entry = (
            "203.0.113.194 # Manually allowed: 203.0.113.194 "
            "(CL/Chile/-) - Thu Nov 12 12:16:02 2026"
        )
        alert = {
            "rule": {"id": "10037"},
            "agent": {"name": "server26.example.invalid", "ip": "203.0.113.12"},
            "syscheck": {
                "path": "/etc/csf/csf.allow",
                "mode": "whodata",
                "event": "modified",
                "diff": f"164a165\n> {entry}\n188d188\n< {entry}",
                "audit": self.make_audit("/usr/bin/mv"),
            },
        }
        self.assertTrue(is_expected_csf_allow_reorder(alert))
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "203.0.113.194", "203.0.113.8"
        )
        self.assertTrue(
            is_expected_csf_allow_reorder(alert)
        )  # The move remains identical; the rule's origin and process are fixed.


class CpanelRealtimeOperationalExceptionsTests(unittest.TestCase):
    def test_cpanel_analytics_realtime_remove_and_restore(self):
        command = (
            "5 2 * * * root /usr/local/cpanel/scripts/gather_update_log_stats "
            "--logfile /var/cpanel/updatelogs/last --upload > /dev/null 2>&1"
        )
        remove = {
            "rule": {"id": "10035"},
            "syscheck": {
                "path": "/etc/cron.d/cpanel-analytics",
                "mode": "realtime",
                "event": "modified",
                "diff": f"1c1\n< {command}\n---\n>",
            },
        }
        restore = {
            "rule": {"id": "10035"},
            "syscheck": {
                "path": "/etc/cron.d/cpanel-analytics",
                "mode": "realtime",
                "event": "modified",
                "diff": (
                    "1c1\n< \n---\n> 22 2 * * * root "
                    "/usr/local/cpanel/scripts/gather_update_log_stats "
                    "--logfile /var/cpanel/updatelogs/last --upload > /dev/null 2>&1"
                ),
            },
        }
        self.assertTrue(is_expected_cpanel_analytics_cron_churn(remove))
        self.assertTrue(is_expected_cpanel_analytics_cron_churn(restore))

    def test_analytics_churn_rejects_other_command_or_auditless_mode(self):
        alert = {
            "rule": {"id": "10035"},
            "syscheck": {
                "path": "/etc/cron.d/cpanel-analytics",
                "mode": "realtime",
                "event": "modified",
                "diff": "1c1\n< 4 4 * * * root /usr/local/cpanel/scripts/gather_update_log_stats --logfile /var/cpanel/updatelogs/last --upload > /dev/null 2>&1\n---\n>",
            },
        }
        self.assertTrue(is_expected_cpanel_analytics_cron_churn(alert))
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "gather_update_log_stats", "other-script"
        )
        self.assertFalse(is_expected_cpanel_analytics_cron_churn(alert))
        alert["syscheck"]["mode"] = "scheduled"
        self.assertFalse(is_expected_cpanel_analytics_cron_churn(alert))

    def test_cpanel_analytics_lock_cleanup_accepts_exact_realtime_names(self):
        for path in (
            "/etc/cron.d/cpanel-analytics.lock",
            "/etc/cron.d/cpanel-analytics.lock-2a7371c436f6b-1cf4580d3-f9135",
            "/etc/cron.d/cpanel-analytics.lock-31883a411a343-21cb2ab93-6f633f",
        ):
            alert = {
                "rule": {"id": "10045"},
                "syscheck": {
                    "path": path,
                    "mode": "realtime",
                    "event": "deleted",
                },
            }
            with self.subTest(path=path):
                self.assertTrue(is_expected_cpanel_analytics_lock_cleanup(alert))

    def test_lock_cleanup_rejects_unexpected_path_or_event(self):
        alert = {
            "rule": {"id": "10045"},
            "syscheck": {
                "path": "/etc/cron.d/other.lock",
                "mode": "realtime",
                "event": "deleted",
            },
        }
        self.assertFalse(is_expected_cpanel_analytics_lock_cleanup(alert))
        alert["syscheck"]["path"] = "/etc/cron.d/cpanel-analytics.lock"
        alert["syscheck"]["event"] = "modified"
        self.assertFalse(is_expected_cpanel_analytics_lock_cleanup(alert))

    def test_socialbee_and_xovi_realtime_timer_deletions(self):
        for name in ("socialbee", "xovi"):
            alert = {
                "rule": {"id": "10044"},
                "syscheck": {
                    "path": (
                        "/etc/systemd/system/timers.target.wants/"
                        f"initialize_{name}_plugin.timer"
                    ),
                    "mode": "realtime",
                    "event": "deleted",
                },
            }
            with self.subTest(timer=name):
                self.assertTrue(is_expected_socialbee_timer_cleanup(alert))

    def test_socialbee_exception_does_not_cover_service_or_unlisted_timer(self):
        alert = {
            "rule": {"id": "10044"},
            "syscheck": {
                "path": "/etc/systemd/system/timers.target.wants/initialize_xovi_plugin.service",
                "mode": "realtime",
                "event": "deleted",
            },
        }
        self.assertFalse(is_expected_socialbee_timer_cleanup(alert))
        alert["syscheck"]["path"] = (
            "/etc/systemd/system/timers.target.wants/initialize_xovi_plugin.timer"
        )
        alert["syscheck"]["mode"] = "scheduled"
        self.assertFalse(is_expected_socialbee_timer_cleanup(alert))


class FwupdServiceAccountDiscoveryTests(unittest.TestCase):
    def make_alert(self):
        return {
            "rule": {"id": "100315"},
            "agent": {"name": "dns01.example.invalid", "ip": "192.0.2.3"},
            "data": {
                "type": "dbsync_users",
                "operation": "INSERTED",
                "user_name": "fwupd-refresh",
                "user_uid": 62803,
                "user_group_id": 62803,
                "user_groups": "fwupd-refresh",
                "user_shell": "/usr/sbin/nologin",
                "user_home": "/",
                "user_password_status": "locked",
                "user_created": 0,
            },
        }

    def test_existing_locked_fwupd_service_account_first_seen_is_suppressed(self):
        self.assertTrue(
            is_expected_inventory_fwupd_refresh_discovery(self.make_alert())
        )

    def test_interactive_or_actually_created_user_is_not_suppressed(self):
        alert = self.make_alert()
        alert["data"]["user_created"] = 1
        self.assertFalse(is_expected_inventory_fwupd_refresh_discovery(alert))
        alert = self.make_alert()
        alert["data"]["user_shell"] = "/bin/bash"
        self.assertFalse(is_expected_inventory_fwupd_refresh_discovery(alert))
        alert = self.make_alert()
        alert["rule"]["id"] = "100316"
        self.assertFalse(is_expected_inventory_fwupd_refresh_discovery(alert))


class OperationalExceptionDispatchTests(unittest.TestCase):
    def test_google_hosts_rewrite_dispatch_runs_before_managed_cpanel_dns_profile_gate(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        dispatch = source.index("if _is_expected_google_hosts_rewrite(alert_json):")
        profile_gate = source.index("_managed_cpanel_dns_fim_scope = (")
        self.assertLess(dispatch, profile_gate)

    def test_new_filters_are_dispatched_before_email_rendering(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        filter_names = (
            "_is_expected_google_hosts_rewrite",
            "_is_google_hosts_semantic_noop",
            "_is_expected_google_hosts_atomic_rewrite_without_diff",
            "_is_expected_google_sudoers_recreation",
            "_is_expected_google_hosts_atomic_rewrite_without_diff",
            "_is_expected_google_hosts_hostname_addition",
            "_is_expected_imunify360_cron_update",
            "_is_expected_jetapps_cron_reschedule",
            "_is_expected_imunify_agent_proxy_symlink_cleanup",
            "_is_expected_imunify_cron_cleanup",
            "_is_expected_cloudlinux_xray_cron_reschedule",
            "_is_expected_imunify_csf_allow_temp_churn",
            "_is_expected_imunify_csf_pignore_newline",
            "_is_expected_csf_allow_reorder",
            "_is_expected_inventory_fwupd_refresh_discovery",
            "_is_expected_sshd_pam_lock_cleanup",
            "_is_expected_cpanel_comet_runtime_churn",
            "_is_expected_cpanel_nftables_smtp_restrictions_update",
            "_is_expected_ns1_cpanel_nftables_smtp_cycle_update",
        )
        render_at = source.index("description = alert_json.get(")
        for name in filter_names:
            with self.subTest(function=name):
                self.assertIn(f"def {name}(alert_json):", source)
                self.assertIn(f"if {name}(alert_json):", source)
                self.assertLess(source.index(f"if {name}(alert_json):"), render_at)


    def test_jetapps_filter_remains_inside_managed_cpanel_dns_group_gate(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        group_gate = source.index("if _managed_cpanel_dns_fim_scope:")
        call = source.index("if _is_expected_jetapps_cron_reschedule(alert_json):")
        render_at = source.index("description = alert_json.get(")
        self.assertGreater(call, group_gate)
        self.assertLess(call, render_at)

    def test_generic_google_hosts_validators_run_outside_managed_cpanel_dns_group_gate(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        group_gate = source.index("if _managed_cpanel_dns_fim_scope:")
        for name in (
            "_is_google_hosts_semantic_noop",
            "_is_expected_google_sudoers_recreation",
        ):
            with self.subTest(function=name):
                call = source.index(f"if {name}(alert_json):")
                self.assertLess(call, group_gate)



class GoogleCloudMetadataHostsReorderTests(unittest.TestCase):
    def test_exact_two_line_google_metadata_reorder_is_suppressed(self):
        alert = {
            "rule": {"id": "10036"},
            "agent": {
                "name": "vps.example.invalid",
                "ip": "192.0.2.2",
            },
            "syscheck": {
                "path": "/etc/hosts",
                "mode": "scheduled",
                "event": "modified",
                "diff": (
                    "8,9c8,9\n"
                    "< 192.0.2.2 vps01.us-central1-a.c.example.internal vpscamina # Added by Google - Hostname\n"
                    "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
                    "---\n"
                    "> 169.254.169.254\t\tmetadata.google.internal # Added by Google - MDS\n"
                    "> 192.0.2.2\t\tvps01.us-central1-a.c.example.internal vpscamina # Added by Google - Hostname"
                ),
            },
        }
        self.assertTrue(is_expected_google_hosts_metadata_reorder(alert))

    def test_extra_change_different_agent_or_mode_is_fail_open(self):
        alert = {
            "rule": {"id": "10036"},
            "agent": {"name": "vps.example.invalid", "ip": "192.0.2.2"},
            "syscheck": {
                "path": "/etc/hosts",
                "mode": "scheduled",
                "event": "modified",
                "diff": (
                    "8,9c8,9\n"
                    "< 192.0.2.2 vps01.us-central1-a.c.example.internal vpscamina # Added by Google - Hostname\n"
                    "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
                    "---\n"
                    "> 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
                    "> 192.0.2.2 vps01.us-central1-a.c.example.internal vpscamina # Added by Google - Hostname\n"
                    "> 192.0.2.3 injected.example injected"
                ),
            },
        }
        self.assertFalse(is_expected_google_hosts_metadata_reorder(alert))
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "192.0.2.2", "192.0.2.99"
        )
        self.assertFalse(is_expected_google_hosts_metadata_reorder(alert))
        alert["syscheck"]["mode"] = "realtime"
        self.assertFalse(is_expected_google_hosts_metadata_reorder(alert))





class ManagedCpanelDnsExceptionScopeTests(unittest.TestCase):
    def test_only_effective_cpanel_and_dns_groups_are_eligible(self):
        for group in ("cpanel", "CPANEL", "DNS", "dns"):
            alert = {"agent": {"name": "server27.example.invalid", "groups": [group]}}
            with self.subTest(group=group):
                self.assertTrue(is_managed_cpanel_dns_agent(alert))

    def test_other_or_unknown_groups_are_not_eligible_even_for_managed_cpanel_dns_names(self):
        for groups in (["default"], ["webserver"], ["zimbra"], [], None):
            alert = {"agent": {"name": "server27.example.invalid", "groups": groups}}
            with self.subTest(groups=groups):
                self.assertFalse(is_managed_cpanel_dns_agent(alert))

    def test_group_scope_does_not_use_hostname_as_a_shortcut(self):
        alert = {"agent": {"name": "server27.example.invalid", "groups": ["webserver"]}}
        self.assertFalse(is_managed_cpanel_dns_agent(alert))
        alert["agent"]["groups"] = ["DNS"]
        alert["agent"]["name"] = "unrelated.example.net"
        self.assertTrue(is_managed_cpanel_dns_agent(alert))


class ManagedCpanelDnsCometRuntimeChurnTests(unittest.TestCase):
    def test_allowed_comet_cron_and_systemd_changes_are_not_hash_or_diff_bound(self):
        cases = (
            ("10035", "/etc/cron.d/backup_jobs_helper", "modified", "scheduled"),
            ("10035", "/etc/cron.d/comet_account_capture", "modified", "realtime"),
            ("10035", "/etc/cron.d/comet_license_sync", "modified", "whodata"),
            ("10035", "/etc/cron.d/comet_runtime_compat;6affb79b", "modified", "realtime"),
            ("10045", "/etc/cron.d/comet_runtime_compat", "deleted", "whodata"),
            ("10045", "/etc/cron.d/backup_jobs_helper;6affb798", "deleted", "realtime"),
            ("10034", "/etc/systemd/system/backup-tool.service.d/50-cpanel-nice.conf", "modified", "scheduled"),
            ("10034", "/etc/systemd/system/backup-tool.service.d/50-tmpdir.conf", "modified", "realtime"),
            ("10044", "/etc/systemd/system/paths.target.wants/comet-license-sync.path", "deleted", "scheduled"),
            ("10044", "/etc/systemd/system/comet-license-sync.path;6affb79b", "deleted", "realtime"),
            ("10044", "/etc/systemd/system/comet-license-sync.service", "deleted", "whodata"),
        )
        for rule_id, path, event, mode in cases:
            alert = {
                "rule": {"id": rule_id},
                "syscheck": {
                    "path": path,
                    "event": event,
                    "mode": mode,
                    "diff": "Comet package comment / generated configuration may vary by release",
                    "sha256_after": "f" * 64,
                },
            }
            with self.subTest(rule=rule_id, path=path, event=event):
                self.assertTrue(is_expected_cpanel_comet_runtime_churn(alert))

    def test_unrelated_paths_wrong_rule_or_incongruent_event_remain_visible(self):
        cases = (
            ("10035", "/etc/cron.d/root", "modified"),
            ("10045", "/etc/cron.d/comet_license_sync", "modified"),
            ("10034", "/etc/systemd/system/ssh.service", "modified"),
            ("10044", "/etc/systemd/system/comet-license-sync.path", "modified"),
            ("10035", "/etc/systemd/system/comet-license-sync.path", "modified"),
            ("10044", "/etc/cron.d/comet_runtime_compat", "deleted"),
            ("10035", "/etc/cron.d/comet_runtime_compat;not-a-hash", "modified"),
            ("10034", "/etc/systemd/system/backup-tool.service.d/50-cpanel-nice.conf.dpkg-new", "modified"),
        )
        for rule_id, path, event in cases:
            alert = {
                "rule": {"id": rule_id},
                "syscheck": {"path": path, "event": event, "mode": "scheduled"},
            }
            with self.subTest(rule=rule_id, path=path, event=event):
                self.assertFalse(is_expected_cpanel_comet_runtime_churn(alert))

    def test_only_supported_fim_modes_are_accepted(self):
        alert = {
            "rule": {"id": "10045"},
            "syscheck": {
                "path": "/etc/cron.d/comet_runtime_compat",
                "event": "deleted",
                "mode": "auditd",
            },
        }
        self.assertFalse(is_expected_cpanel_comet_runtime_churn(alert))


class GoogleCloudSemanticWhitespaceTests(unittest.TestCase):
    def make_alert(self):
        return {
            "rule": {"id": "10036"},
            "agent": {
                "name": "server27.example.invalid",
                "ip": "192.0.2.18",
                "groups": ["DNS"],
            },
            "syscheck": {
                "path": "/etc/hosts",
                "mode": "whodata",
                "event": "modified",
                "diff": (
                    "3,4c3,4\n"
                    "< 169.254.169.254\t\tmetadata.google.internal # Added by Google - MDS\n"
                    "< 192.0.2.18\t\tserver27.example.invalid srv27 # Added by Google - Hostname\n"
                    "---\n"
                    "> 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
                    "> 192.0.2.18 server27.example.invalid srv27 # Added by Google - Hostname"
                ),
                "audit": {
                    "user": {"name": "root", "id": "0"},
                    "effective_user": {"name": "root", "id": "0"},
                    "process": {
                        "name": "/usr/bin/sed",
                        "id": "3886693",
                        "ppid": "3886679",
                        "parent_name": "N/A",
                        "cwd": "/",
                    },
                },
            },
        }

    def test_semantically_identical_google_entries_allow_whitespace_changes(self):
        alert = self.make_alert()
        self.assertTrue(is_expected_google_hosts_whitespace_normalization(alert))

    def test_scheduled_realtime_variants_are_supported_without_audit(self):
        for mode in ("scheduled", "realtime"):
            alert = self.make_alert()
            alert["syscheck"]["mode"] = mode
            alert["syscheck"].pop("audit")
            with self.subTest(mode=mode):
                self.assertTrue(is_expected_google_hosts_whitespace_normalization(alert))

    def test_other_content_wrong_ip_or_actor_is_not_suppressed(self):
        alert = self.make_alert()
        alert["syscheck"]["diff"] += "\n> 192.0.2.5 injected.example injected"
        self.assertFalse(is_expected_google_hosts_whitespace_normalization(alert))

        alert = self.make_alert()
        alert["syscheck"]["diff"] = alert["syscheck"]["diff"].replace(
            "192.0.2.18", "192.0.2.119"
        )
        self.assertFalse(is_expected_google_hosts_whitespace_normalization(alert))

        alert = self.make_alert()
        alert["syscheck"]["audit"]["process"]["name"] = "/usr/bin/python3"
        self.assertFalse(is_expected_google_hosts_whitespace_normalization(alert))

    def test_wrong_rule_or_path_is_not_suppressed(self):
        alert = self.make_alert()
        alert["rule"]["id"] = "10035"
        self.assertFalse(is_expected_google_hosts_whitespace_normalization(alert))
        alert = self.make_alert()
        alert["syscheck"]["path"] = "/etc/resolv.conf"
        self.assertFalse(is_expected_google_hosts_whitespace_normalization(alert))


class GoogleHostsSemanticNoopTests(unittest.TestCase):
    def make_alert(self, diff, mode="realtime", event="modified", rule_id="10036"):
        return {
            "rule": {"id": rule_id, "level": 13},
            "agent": {
                "id": "084",
                "name": "support.example.invalid",
                "ip": "192.0.2.5",
                "groups": ["default"],
            },
            "syscheck": {
                "path": "/etc/hosts",
                "mode": mode,
                "event": event,
                "diff": diff,
                "changed_attributes": ["inode", "mtime", "md5", "sha1", "sha256"],
                "md5_before": "d49ece7e191f452118c87c97bf4fcafd",
                "md5_after": "7acf55d09a5514688d6cef900fe48bdd",
                "sha256_before": "f08b82744eff1d1cf7c73b7379625727584a55869d936add3b0b6773ec5a9617",
                "sha256_after": "77e42959c4bd746b98aca6d34f3b6ac2ac807a376d799104426b361bbcaff1d5",
            },
        }

    def test_latest_support_linuxhost_realtime_mds_rewrite_is_semantically_unchanged(self):
        diff = (
            "3d2\n"
            "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
            "4a4\n"
            "> 169.254.169.254 metadata.google.internal # Added by Google - MDS"
        )
        self.assertTrue(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_normal_diff_accepts_different_ranges_order_spaces_and_comment_suffixes(self):
        diff = (
            "8,9d7\n"
            "< 192.0.2.5 host.example.internal host # Added by Google - Hostname\n"
            "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
            "20,21a18,19\n"
            "> 169.254.169.254   metadata.google.internal   # Added by Google\n"
            "> 192.0.2.5   HOST.EXAMPLE.INTERNAL. host # Added by Google"
        )
        self.assertTrue(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_change_hunk_and_alias_order_are_compared_semantically(self):
        diff = (
            "12,13c12,13\n"
            "< 169.254.169.254 metadata.google.internal # Added by Google\n"
            "< 192.0.2.5 host.example.internal host alias2 alias1 # Added by Google - Hostname\n"
            "---\n"
            "> 192.0.2.5 HOST.EXAMPLE.INTERNAL alias1 host alias2 # Added by Google - Hostname\n"
            "> 169.254.169.254 metadata.google.internal # Added by Google - MDS"
        )
        self.assertTrue(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_zero_based_insert_command_and_free_form_google_comment_are_supported(self):
        diff = (
            "0a1\n"
            "> 169.254.169.254 metadata.google.internal # Added by Google Cloud guest agent\n"
            "1d0\n"
            "< 169.254.169.254 metadata.google.internal # Added by Google - MDS"
        )
        self.assertTrue(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_unified_diff_is_supported(self):
        diff = (
            "--- /etc/hosts.before\n"
            "+++ /etc/hosts.after\n"
            "@@ -3,2 +3,2 @@\n"
            "-169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
            "-192.0.2.5 host.example.internal host # Added by Google - Hostname\n"
            "+192.0.2.5   host.example.internal host   # Added by Google\n"
            "+169.254.169.254   metadata.google.internal # Added by Google"
        )
        self.assertTrue(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_whodata_actor_does_not_need_to_match_literal_process_name_when_mapping_is_unchanged(self):
        diff = (
            "3d2\n"
            "< 169.254.169.254 metadata.google.internal # Added by Google - MDS\n"
            "4a4\n"
            "> 169.254.169.254 metadata.google.internal # Added by Google - MDS"
        )
        alert = self.make_alert(diff, mode="whodata")
        alert["syscheck"]["audit"] = {
            "user": {"name": "service-account"},
            "process": {"name": "/usr/bin/google_guest_agent"},
        }
        self.assertTrue(is_google_hosts_semantic_noop(alert))

    def test_real_mapping_or_non_google_changes_are_not_suppressed(self):
        base_old = "3d2\n< 192.0.2.5 host.example.internal host # Added by Google - Hostname\n"
        base_new = "4a4\n> 192.0.2.5 host.example.internal host # Added by Google - Hostname"
        changes = (
            base_old + base_new.replace("192.0.2.5", "192.0.2.6"),
            base_old + base_new.replace("host.example.internal", "attacker.example.internal"),
            base_old + base_new.replace("host #", "other-alias #"),
            "3d2\n< 192.0.2.10 unrelated.example unrelated\n"
            "4a4\n> 192.0.2.10 unrelated.example unrelated",
            "3d2\n< 192.0.2.5 host.example.internal host # Added by Google - Hostname\n"
            "4a4\n> 192.0.2.5 host.example.internal host # Added by Google - Hostname\n"
            "> 192.0.2.20 injected.example injected",
        )
        for diff in changes:
            with self.subTest(diff=diff):
                self.assertFalse(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_addition_deletion_only_and_malformed_or_truncated_diffs_fail_open(self):
        cases = (
            "4a4\n> 192.0.2.5 host.example.internal host # Added by Google - Hostname",
            "3d2\n< 192.0.2.5 host.example.internal host # Added by Google - Hostname",
            "3d2\n< 192.0.2.5 host.example.internal host # Added by Google - Hostname\n4a4",
            "not-a-diff\n< 169.254.169.254 metadata.google.internal # Added by Google - MDS",
        )
        for diff in cases:
            with self.subTest(diff=diff):
                self.assertFalse(is_google_hosts_semantic_noop(self.make_alert(diff)))

    def test_rule_path_event_mode_and_hostname_agent_ip_are_still_scoped(self):
        diff = (
            "3d2\n"
            "< 192.0.2.5 host.example.internal host # Added by Google - Hostname\n"
            "4a4\n"
            "> 192.0.2.5 host.example.internal host # Added by Google - Hostname"
        )
        alert = self.make_alert(diff, rule_id="10035")
        self.assertFalse(is_google_hosts_semantic_noop(alert))
        alert = self.make_alert(diff)
        alert["syscheck"]["path"] = "/etc/resolv.conf"
        self.assertFalse(is_google_hosts_semantic_noop(alert))
        alert = self.make_alert(diff, event="deleted")
        self.assertFalse(is_google_hosts_semantic_noop(alert))
        alert = self.make_alert(diff, mode="auditd")
        self.assertFalse(is_google_hosts_semantic_noop(alert))
        alert = self.make_alert(diff)
        alert["agent"]["ip"] = "192.0.2.99"
        self.assertFalse(is_google_hosts_semantic_noop(alert))




class PamTemporaryCleanupTests(unittest.TestCase):
    def make_exim_alert(
        self,
        path="/etc/pam.d/exim;6b09bbe5",
        mode="realtime",
        event="deleted",
        rule_id="10043",
        audit=None,
    ):
        syscheck = {"path": path, "mode": mode}
        if event is not None:
            syscheck["event"] = event
        if audit is not None:
            syscheck["audit"] = audit
        return {"rule": {"id": rule_id, "level": 15}, "syscheck": syscheck}

    def test_observed_exim_pam_temporary_deletions_are_suppressed(self):
        for path in (
            "/etc/pam.d/exim;6b09bbe5",
            "/etc/pam.d/exim;6b09bbe0",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    is_expected_cpanel_exim_pam_temp_cleanup(
                        self.make_exim_alert(path=path)
                    )
                )

    def test_missing_event_field_is_supported_under_delete_rule_10043(self):
        alert = self.make_exim_alert(event=None)
        self.assertTrue(is_expected_cpanel_exim_pam_temp_cleanup(alert))

    def test_real_pam_file_and_unrelated_paths_remain_alertable(self):
        for path in (
            "/etc/pam.d/exim",
            "/etc/pam.d/sshd",
            "/etc/pam.d/other;6b09bbe5",
            "/etc/pam.d/exim;6b09bbe",
            "/etc/pam.d/exim;6b09bbe5.bak",
            "/etc/pam.d/exim;6b09bbeg",
        ):
            with self.subTest(path=path):
                self.assertFalse(
                    is_expected_cpanel_exim_pam_temp_cleanup(
                        self.make_exim_alert(path=path)
                    )
                )

    def test_wrong_rule_mode_event_or_audit_remains_alertable(self):
        mutations = (
            self.make_exim_alert(rule_id="10044"),
            self.make_exim_alert(mode="whodata"),
            self.make_exim_alert(event="modified"),
            self.make_exim_alert(audit={"process": {"name": "/usr/bin/rm"}}),
            self.make_exim_alert(audit={}),
        )
        for alert in mutations:
            with self.subTest(alert=alert):
                self.assertFalse(is_expected_cpanel_exim_pam_temp_cleanup(alert))

    def test_pam_rule_10043_is_in_the_operational_exception_dispatch_scope(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        marker = "_managed_cpanel_dns_fim_scope = ("
        start = source.index(marker)
        end = source.index("\n)", start)
        self.assertIn('"10043"', source[start:end])

    def make_sshd_alert(
        self,
        path="/etc/pam.d/sshd.lock",
        mode="realtime",
        event="deleted",
        rule_id="10043",
        audit=None,
        agent=None,
    ):
        syscheck = {"path": path, "mode": mode}
        if event is not None:
            syscheck["event"] = event
        if audit is not None:
            syscheck["audit"] = audit
        alert = {"rule": {"id": rule_id, "level": 15}, "syscheck": syscheck}
        if agent is not None:
            alert["agent"] = agent
        return alert

    def test_sshd_lock_base_and_generated_variants_are_suppressed_globally(self):
        # Incluye el lock base y sufijos temporales variables, sin fijar
        # longitudes, hostname, grupos ni IP de un cliente concreto.
        cases = (
            ("/etc/pam.d/sshd.lock", "realtime"),
            ("/etc/pam.d/sshd.lock-a6eef703a3db-12afe01cb-eab2f", "realtime"),
            ("/etc/pam.d/sshd.lock-1-a-b-c-d-e", "scheduled"),
            ("/etc/pam.d/sshd.lock-random_suffix.v2;abcdef012345", "whodata"),
        )
        for path, mode in cases:
            alert = self.make_sshd_alert(
                path=path,
                mode=mode,
                agent={"name": "dns03.example.invalid", "groups": ["default"]},
            )
            with self.subTest(path=path, mode=mode):
                self.assertTrue(is_expected_sshd_pam_lock_cleanup(alert))

    def test_sshd_lock_cleanup_accepts_audit_metadata_without_actor_fingerprinting(self):
        audit = {
            "user": {"name": "root", "id": "0"},
            "group": {"name": "root"},
            "effective_user": {"name": "root", "id": "0"},
            "process": {
                "name": "/usr/bin/rm",
                "parent_name": "/usr/bin/bash",
                "id": "4123",
                "ppid": "4000",
                "cwd": "/",
            },
        }
        self.assertTrue(
            is_expected_sshd_pam_lock_cleanup(
                self.make_sshd_alert(mode="whodata", audit=audit)
            )
        )

    def test_missing_event_field_is_supported_by_parent_delete_rule(self):
        for mode in ("realtime", "scheduled", "whodata", ""):
            with self.subTest(mode=mode):
                self.assertTrue(
                    is_expected_sshd_pam_lock_cleanup(
                        self.make_sshd_alert(mode=mode, event=None)
                    )
                )

    def test_real_sshd_pam_configuration_and_unrelated_paths_remain_alertable(self):
        for path in (
            "/etc/pam.d/sshd",
            "/etc/pam.d/sshd;abcdef012345",
            "/etc/pam.d/sshd.lock.bak",
            "/etc/pam.d/sshd.lock/subfile",
            "/etc/pam.d/login.lock",
            "/etc/pam.d/exim;6b09bbe5",
            "/etc/pam.d/other",
        ):
            with self.subTest(path=path):
                self.assertFalse(
                    is_expected_sshd_pam_lock_cleanup(
                        self.make_sshd_alert(path=path)
                    )
                )

    def test_wrong_rule_or_non_deletion_remains_alertable(self):
        mutations = (
            self.make_sshd_alert(rule_id="10044"),
            self.make_sshd_alert(rule_id="10043x"),
            self.make_sshd_alert(event="modified"),
            self.make_sshd_alert(event="added"),
        )
        for alert in mutations:
            with self.subTest(alert=alert):
                self.assertFalse(is_expected_sshd_pam_lock_cleanup(alert))

    def test_sshd_lock_exception_is_global_and_dispatched_before_managed_cpanel_dns_gate(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        self.assertIn("def _is_expected_sshd_pam_lock_cleanup(alert_json):", source)
        dispatch = source.index("if _is_expected_sshd_pam_lock_cleanup(alert_json):")
        group_gate = source.index("_managed_cpanel_dns_fim_scope = (")
        self.assertLess(dispatch, group_gate)




class ManagedCpanelDnsCgroupOomEmailExceptionTests(unittest.TestCase):
    @staticmethod
    def make_alert(
        groups=("cpanel",),
        full_log=(
            "Jan 01 00:00:00 host01 kernel: Memory cgroup out of memory: "
            "Killed process 1234 (php-fpm) total-vm:615624kB, "
            "anon-rss:233044kB, UID:1001"
        ),
        rule_id="5108",
    ):
        return {
            "rule": {"id": rule_id, "level": 12},
            "agent": {
                "id": "001",
                "name": "host01.example.invalid",
                "groups": list(groups),
            },
            "full_log": full_log,
            "id": "0000000000.12345",
        }

    def test_suppresses_cgroup_oom_for_cpanel_and_dns_agents(self):
        for groups in (("cpanel",), ("orangebox", "DNS")):
            with self.subTest(groups=groups):
                self.assertTrue(
                    is_expected_managed_cgroup_oom(self.make_alert(groups=groups))
                )

    def test_global_kernel_oom_signatures_remain_alertable(self):
        global_oom_logs = (
            "Jan 01 00:00:00 host01 kernel: Out of Memory: "
            "Killed process 1234 (service) total-vm:615624kB",
            "Jan 01 00:00:00 host01 kernel: oom-kill:constraint=CONSTRAINT_NONE, "
            "oom_memcg=/, task_memcg=/, task=service,pid=1234,uid=1001",
            "Jan 01 00:00:00 host01 kernel: Out of memory: "
            "Killed process 1234 (service)",
        )
        for full_log in global_oom_logs:
            with self.subTest(full_log=full_log):
                alert = self.make_alert(full_log=full_log)
                self.assertFalse(is_expected_managed_cgroup_oom(alert))

    def test_requires_rule_5108_and_managed_group(self):
        mutations = (
            self.make_alert(rule_id="5109"),
            self.make_alert(groups=("default",)),
            self.make_alert(groups=()),
            self.make_alert(full_log="kernel: Memory cgroup out of memory"),
            self.make_alert(full_log=None),
        )
        for alert in mutations:
            with self.subTest(alert=alert):
                self.assertFalse(is_expected_managed_cgroup_oom(alert))

    def test_dispatch_runs_before_generic_email_suppression(self):
        source = INTEGRATION.read_text(encoding="utf-8")
        oom_dispatch = source.index(
            "if _is_expected_managed_cgroup_oom(alert_json):"
        )
        generic_suppression = source.index("rule_id in NO_EMAIL_RULES")
        self.assertLess(oom_dispatch, generic_suppression)


if __name__ == "__main__":
    unittest.main(verbosity=2)
