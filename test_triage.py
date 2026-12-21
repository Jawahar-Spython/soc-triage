"""Unit tests for log ingestion, triage rules, allowlisting, and GDPR masking."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ingest import (
    DEFAULT_LOG_DIR,
    load_all_logs,
    parse_auth_log_text,
    parse_firewall_csv_text,
    parse_windows_csv_text,
)
from triage import (
    add_allowlist_ip,
    add_allowlist_rule,
    apply_privacy_mask,
    load_allowlist,
    mask_ip,
    mask_user,
    reset_allowlist,
    run_triage,
)


class SocTriageTests(unittest.TestCase):
    def test_sample_logs_produce_critical_incident(self) -> None:
        events = load_all_logs(DEFAULT_LOG_DIR)
        self.assertGreater(len(events), 100)

        result = run_triage(events, allowlist={"suppressed_ips": [], "suppressed_rules": []})
        self.assertGreaterEqual(result["metrics"]["critical_incidents"], 1)
        top = result["incidents"][0]
        self.assertEqual(top["source_ip"], "203.0.113.45")
        self.assertIn("T1046", top["mitre_ids"])
        self.assertIn("T1110", top["mitre_ids"])
        self.assertIn("T1078", top["mitre_ids"])
        self.assertIn("T1059", top["mitre_ids"])

    def test_priv_esc_and_exfil_rules(self) -> None:
        auth_text = (
            "Dec 21 09:20:00 app-srv-02 sudo[3001]:   j.miller : "
            "TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash\n"
        )
        fw_text = (
            "timestamp,src_ip,dst_ip,dst_port,protocol,action,user,message\n"
            "2026-12-21T09:25:00Z,10.10.2.18,198.51.100.99,443,TCP,ALERT,j.miller,"
            "Possible rclone exfil upload detected\n"
        )
        events = parse_auth_log_text(auth_text) + parse_firewall_csv_text(fw_text)
        result = run_triage(events, allowlist={"suppressed_ips": [], "suppressed_rules": []})
        rule_ids = {a["rule_id"] for a in result["alerts"]}
        self.assertIn("PRIV_ESC", rule_ids)
        self.assertIn("EXFIL_SUSPECT", rule_ids)

    def test_allowlist_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.json"
            add_allowlist_ip("203.0.113.45", path=path)
            add_allowlist_rule("BRUTE_FORCE", path=path)
            loaded = load_allowlist(path=path)
            self.assertEqual(loaded["suppressed_ips"], ["203.0.113.45"])
            self.assertEqual(loaded["suppressed_rules"], ["BRUTE_FORCE"])

            cleared = reset_allowlist(path=path)
            self.assertEqual(cleared, {"suppressed_ips": [], "suppressed_rules": []})

    def test_gdpr_privacy_masking(self) -> None:
        self.assertEqual(mask_ip("203.0.113.45"), "203.0.113.xxx")
        self.assertTrue(mask_user("j.miller").startswith("user_"))

        win_text = (
            "timestamp,host,source_ip,user,category,process_name,message\n"
            "2026-12-21T09:17:00Z,APP-WIN-01,203.0.113.45,j.miller,"
            "process_powershell,powershell.exe,Simulated script by j.miller from 203.0.113.45\n"
        )
        events = parse_windows_csv_text(win_text)
        result = run_triage(events, allowlist={"suppressed_ips": [], "suppressed_rules": []})
        masked_result, masked_events = apply_privacy_mask(result, events)

        self.assertNotIn("j.miller", masked_result["incidents"][0]["users"])
        self.assertEqual(masked_result["incidents"][0]["source_ip"], "203.0.113.xxx")
        self.assertNotIn("203.0.113.45", masked_events[0]["raw_message"])
        self.assertNotIn("j.miller", masked_events[0]["raw_message"])


if __name__ == "__main__":
    unittest.main()
