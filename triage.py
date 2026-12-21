"""Module 2: Risk scoring, MITRE ATT&CK mapping, correlation, and allowlisting."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ALLOWLIST_PATH = Path(__file__).parent / "allowlist.json"
CORRELATION_WINDOW_MINUTES = 15
DEFAULT_ALERT_THRESHOLD = 20

# MITRE ATT&CK detection rule mapping (6 core tactics)
RULE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "NETWORK_SCAN": {
        "rule_id": "NETWORK_SCAN",
        "mitre_id": "T1046",
        "tactic": "Discovery",
        "label": "Network Service Discovery",
        "stage_weight": 15,
    },
    "BRUTE_FORCE": {
        "rule_id": "BRUTE_FORCE",
        "mitre_id": "T1110",
        "tactic": "Credential Access",
        "label": "Brute Force",
        "stage_weight": 15,
    },
    "VALID_LOGIN": {
        "rule_id": "VALID_LOGIN",
        "mitre_id": "T1078",
        "tactic": "Initial Access",
        "label": "Valid Accounts",
        "stage_weight": 25,
    },
    "PRIV_ESC": {
        "rule_id": "PRIV_ESC",
        "mitre_id": "T1548",
        "tactic": "Privilege Escalation",
        "label": "Abuse Elevation Control",
        "stage_weight": 25,
    },
    "SCRIPT_EXEC": {
        "rule_id": "SCRIPT_EXEC",
        "mitre_id": "T1059",
        "tactic": "Execution",
        "label": "Command and Scripting Interpreter",
        "stage_weight": 30,
    },
    "EXFIL_SUSPECT": {
        "rule_id": "EXFIL_SUSPECT",
        "mitre_id": "T1041",
        "tactic": "Exfiltration",
        "label": "Exfiltration Over C2 Channel",
        "stage_weight": 30,
    },
}

RECOMMENDED_ACTIONS: dict[str, list[str]] = {
    "NETWORK_SCAN": [
        "Verify blocked management ports (SSH/RDP/WinRM) are not exposed publicly.",
        "Add offending scanner IP to firewall threat-feed or rate-limit policy.",
    ],
    "BRUTE_FORCE": [
        "Block offending source IP at perimeter firewall.",
        "Confirm account lockout and rate-limit rules are active.",
    ],
    "VALID_LOGIN": [
        "Reset password and revoke active sessions for affected user.",
        "Verify MFA status and review recent sign-in locations.",
    ],
    "PRIV_ESC": [
        "Audit sudoers policy and recent root command execution history.",
        "Confirm whether privilege elevation matched an approved change ticket.",
    ],
    "SCRIPT_EXEC": [
        "Isolate affected host for endpoint triage.",
        "Review script execution logs and verify no unauthorized changes.",
    ],
    "EXFIL_SUSPECT": [
        "Review outbound proxy/firewall byte counts for data staging or transfer.",
        "Block suspicious destination endpoints and preserve network captures.",
    ],
}

RISKY_SUDO_KEYWORDS = (
    "/bin/bash",
    "/bin/sh",
    "useradd",
    "usermod",
    "passwd",
    "visudo",
    "/etc/shadow",
    "chmod +s",
    "chown root",
    "nc ",
    "ncat ",
    "curl ",
    "wget ",
)

EXFIL_KEYWORDS = (
    "exfil",
    "certutil",
    "rclone",
    "pastebin",
    "mega.nz",
    "base64 -d",
    "scp ",
    "sftp ",
)


def _parse_ts(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def is_external_ip(ip_str: str) -> bool:
    """Return True when source_ip is external (including RFC 5737 TEST-NET simulation ranges)."""
    if not ip_str or ip_str in {"local", "unknown"}:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if any(addr in net for net in _TEST_NETS):
        return True
    if any(addr in net for net in _INTERNAL_NETS):
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local)


def load_allowlist(path: Path = ALLOWLIST_PATH) -> dict[str, list[str]]:
    """Load persisted false-positive allowlist."""
    if not path.exists():
        return {"suppressed_ips": [], "suppressed_rules": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {
            "suppressed_ips": sorted(set(data.get("suppressed_ips", []))),
            "suppressed_rules": sorted(set(data.get("suppressed_rules", []))),
        }
    except (json.JSONDecodeError, OSError):
        return {"suppressed_ips": [], "suppressed_rules": []}


def save_allowlist(allowlist: dict[str, list[str]], path: Path = ALLOWLIST_PATH) -> None:
    """Persist false-positive allowlist to disk."""
    normalized = {
        "suppressed_ips": sorted(set(allowlist.get("suppressed_ips", []))),
        "suppressed_rules": sorted(set(allowlist.get("suppressed_rules", []))),
    }
    path.write_text(json.dumps(normalized, indent=2), encoding="utf-8")


def add_allowlist_ip(ip: str, path: Path = ALLOWLIST_PATH) -> dict[str, list[str]]:
    allowlist = load_allowlist(path)
    if ip and ip not in allowlist["suppressed_ips"]:
        allowlist["suppressed_ips"].append(ip)
        save_allowlist(allowlist, path)
    return allowlist


def remove_allowlist_ip(ip: str, path: Path = ALLOWLIST_PATH) -> dict[str, list[str]]:
    allowlist = load_allowlist(path)
    allowlist["suppressed_ips"] = [x for x in allowlist["suppressed_ips"] if x != ip]
    save_allowlist(allowlist, path)
    return allowlist


def add_allowlist_rule(rule_id: str, path: Path = ALLOWLIST_PATH) -> dict[str, list[str]]:
    allowlist = load_allowlist(path)
    if rule_id and rule_id not in allowlist["suppressed_rules"]:
        allowlist["suppressed_rules"].append(rule_id)
        save_allowlist(allowlist, path)
    return allowlist


def remove_allowlist_rule(rule_id: str, path: Path = ALLOWLIST_PATH) -> dict[str, list[str]]:
    allowlist = load_allowlist(path)
    allowlist["suppressed_rules"] = [x for x in allowlist["suppressed_rules"] if x != rule_id]
    save_allowlist(allowlist, path)
    return allowlist


def reset_allowlist(path: Path = ALLOWLIST_PATH) -> dict[str, list[str]]:
    """Clear all suppressed IPs and rules."""
    empty = {"suppressed_ips": [], "suppressed_rules": []}
    save_allowlist(empty, path)
    return empty


def mask_ip(ip_str: str) -> str:
    """Partially redact an IPv4 address for GDPR/DSGVO-friendly display."""
    if not ip_str or ip_str in {"local", "unknown"}:
        return ip_str
    parts = ip_str.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.{parts[2]}.xxx"
    return "masked-ip"


def mask_user(user: str) -> str:
    """Pseudonymize usernames with a short deterministic hash."""
    if not user or user in {"unknown", "system"}:
        return user
    digest = hashlib.sha256(user.encode("utf-8")).hexdigest()[:6]
    return f"user_{digest}"


_IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")


def _mask_text(text: str, user_map: dict[str, str]) -> str:
    masked = _IPV4_RE.sub(r"\1.xxx", text)
    for orig, alias in user_map.items():
        if orig and orig not in {"unknown", "system", "root"}:
            masked = re.sub(rf"\b{re.escape(orig)}\b", alias, masked)
    return masked


def apply_privacy_mask(
    triage_result: dict[str, Any],
    events: list[dict[str, str]],
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Return privacy-masked copies of triage_result and normalized events."""
    user_map = {
        ev["user"]: mask_user(ev["user"])
        for ev in events
        if ev.get("user") and ev["user"] not in {"unknown", "system"}
    }

    def _mask_event(ev: dict[str, Any]) -> dict[str, Any]:
        orig_ip = ev.get("source_ip", "")
        masked_ip = mask_ip(orig_ip)
        copy = dict(ev)
        copy["source_ip"] = masked_ip
        copy["user"] = user_map.get(ev.get("user", ""), ev.get("user", ""))
        copy["raw_message"] = _mask_text(ev.get("raw_message", ""), user_map)
        if "score_breakdown" in copy:
            copy["score_breakdown"] = [
                {**b, "reason": _mask_text(str(b.get("reason", "")), user_map)}
                for b in copy["score_breakdown"]
            ]
        if copy.get("suppressed_reason"):
            copy["suppressed_reason"] = _mask_text(copy["suppressed_reason"], user_map)
        return copy

    masked_events = [_mask_event(ev) for ev in events]
    masked_incidents: list[dict[str, Any]] = []
    for inc in triage_result["incidents"]:
        m_inc = dict(inc)
        m_inc["source_ip"] = mask_ip(inc["source_ip"])
        m_inc["users"] = [user_map.get(u, mask_user(u)) for u in inc["users"]]
        m_inc["summary"] = _mask_text(inc["summary"], user_map)
        m_inc["score_breakdown"] = [
            {**b, "reason": _mask_text(str(b.get("reason", "")), user_map)}
            for b in inc["score_breakdown"]
        ]
        m_inc["events"] = [_mask_event(ev) for ev in inc["events"]]
        masked_incidents.append(m_inc)

    masked_result = dict(triage_result)
    masked_result["incidents"] = masked_incidents
    masked_result["alerts"] = [_mask_event(ev) for ev in triage_result["alerts"]]
    masked_result["suppressed"] = [_mask_event(ev) for ev in triage_result["suppressed"]]
    return masked_result, masked_events


def _severity_label(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def score_events(
    events: list[dict[str, str]],
    allowlist: dict[str, list[str]] | None = None,
    alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
    window_minutes: int = CORRELATION_WINDOW_MINUTES,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Score normalized events and split into flagged alerts and suppressed noise."""
    active_allowlist = allowlist if allowlist is not None else load_allowlist()
    suppressed_ips = set(active_allowlist.get("suppressed_ips", []))
    suppressed_rules = set(active_allowlist.get("suppressed_rules", []))
    window = timedelta(minutes=window_minutes)

    sorted_events = sorted(events, key=lambda ev: ev["timestamp"])
    recent_failures: dict[str, list[datetime]] = defaultdict(list)

    alerts: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []

    for ev in sorted_events:
        ts = _parse_ts(ev["timestamp"])
        ip = ev["source_ip"]
        ev_type = ev["event_type"]
        external = is_external_ip(ip)

        # Prune stale failures outside correlation window
        recent_failures[ip] = [t for t in recent_failures[ip] if ts - t <= window]
        prior_fail_count = len(recent_failures[ip])

        breakdown: list[dict[str, Any]] = []
        rule_id: str | None = None

        raw_lower = (ev.get("raw_message") or "").lower()

        if any(kw in raw_lower for kw in EXFIL_KEYWORDS) and ev_type in {
            "fw_alert",
            "fw_allow",
            "win_process_normal",
            "win_process_powershell",
            "auth_sudo",
        }:
            rule_id = "EXFIL_SUSPECT"
            breakdown.append({
                "factor": "Exfiltration indicator",
                "points": 30,
                "reason": "Suspicious data-transfer tool or keyword",
            })
        elif ev_type == "auth_sudo" and any(kw in raw_lower for kw in RISKY_SUDO_KEYWORDS):
            rule_id = "PRIV_ESC"
            breakdown.append({
                "factor": "Risky sudo command",
                "points": 25,
                "reason": "High-risk privilege escalation command",
            })
        elif ev_type == "auth_failed":
            rule_id = "BRUTE_FORCE"
            breakdown.append({"factor": "Failed auth", "points": 10, "reason": "SSH password failure"})
            recent_failures[ip].append(ts)
        elif ev_type == "fw_alert":
            rule_id = "BRUTE_FORCE"
            breakdown.append({"factor": "Firewall alert", "points": 15, "reason": "Inbound connection burst"})
        elif ev_type == "fw_deny" and external:
            rule_id = "NETWORK_SCAN"
            breakdown.append({
                "factor": "Blocked mgmt port",
                "points": 15,
                "reason": "Denied external probe on restricted port",
            })
        elif ev_type == "auth_success" and prior_fail_count >= 2:
            rule_id = "VALID_LOGIN"
            breakdown.append({
                "factor": "Login after failures",
                "points": 25,
                "reason": f"Success after {prior_fail_count} failures",
            })
        elif ev_type == "win_logon_success" and external:
            rule_id = "VALID_LOGIN"
            breakdown.append({"factor": "External logon", "points": 20, "reason": "Remote logon from external IP"})
        elif ev_type == "win_process_powershell":
            rule_id = "SCRIPT_EXEC"
            breakdown.append({"factor": "Script execution", "points": 35, "reason": "Suspicious PowerShell command"})

        if rule_id and external:
            breakdown.append({"factor": "External source", "points": 10, "reason": f"Non-private IP {ip}"})

        event_score = sum(item["points"] for item in breakdown)
        rule_meta = RULE_DEFINITIONS.get(rule_id) if rule_id else None

        enriched: dict[str, Any] = {
            **ev,
            "rule_id": rule_id or "NONE",
            "mitre_id": rule_meta["mitre_id"] if rule_meta else "-",
            "tactic": rule_meta["tactic"] if rule_meta else "Benign",
            "rule_label": rule_meta["label"] if rule_meta else "Noise",
            "event_score": event_score,
            "score_breakdown": breakdown,
            "suppressed_reason": "",
        }

        if ip in suppressed_ips:
            enriched["suppressed_reason"] = f"Allowlisted IP ({ip})"
            suppressed.append(enriched)
        elif rule_id and rule_id in suppressed_rules:
            enriched["suppressed_reason"] = f"Allowlisted rule ({rule_id})"
            suppressed.append(enriched)
        elif rule_id is None or event_score < alert_threshold:
            enriched["suppressed_reason"] = "Below alert threshold"
            suppressed.append(enriched)
        else:
            alerts.append(enriched)

    return alerts, suppressed


def _build_incident(index: int, source_ip: str, group: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a correlated incident object with transparent score breakdown."""
    group = sorted(group, key=lambda x: x["timestamp"])
    distinct_rules = sorted(
        {ev["rule_id"] for ev in group if ev["rule_id"] in RULE_DEFINITIONS},
        key=lambda r: RULE_DEFINITIONS[r]["stage_weight"],
    )
    tactics = [RULE_DEFINITIONS[r]["tactic"] for r in distinct_rules]
    mitre_ids = [RULE_DEFINITIONS[r]["mitre_id"] for r in distinct_rules]
    users = sorted({ev["user"] for ev in group if ev["user"] and ev["user"] != "unknown"})

    breakdown: list[dict[str, Any]] = []
    for r in distinct_rules:
        meta = RULE_DEFINITIONS[r]
        breakdown.append({
            "factor": f"{meta['label']} ({meta['mitre_id']})",
            "points": meta["stage_weight"],
            "reason": meta["tactic"],
        })

    if is_external_ip(source_ip):
        breakdown.append({"factor": "External IP", "points": 10, "reason": source_ip})
    if len(group) >= 3:
        breakdown.append({"factor": "Alert burst", "points": 10, "reason": f"{len(group)} events in window"})
    if len(distinct_rules) == 2:
        breakdown.append({"factor": "Multi-stage chain", "points": 5, "reason": "2 distinct tactics"})
    elif len(distinct_rules) >= 3:
        breakdown.append({"factor": "Multi-stage chain", "points": 10, "reason": f"{len(distinct_rules)} distinct tactics"})

    risk_score = min(100, sum(item["points"] for item in breakdown))
    severity = _severity_label(risk_score)

    actions: list[str] = []
    for r in distinct_rules:
        actions.extend(RECOMMENDED_ACTIONS.get(r, []))

    summary = (
        f"{severity} incident from {source_ip} involving {len(group)} correlated alerts "
        f"across {', '.join(tactics)}."
    )

    return {
        "incident_id": f"INC-{index:03d}",
        "source_ip": source_ip,
        "start_time": group[0]["timestamp"],
        "end_time": group[-1]["timestamp"],
        "severity": severity,
        "risk_score": risk_score,
        "score_breakdown": breakdown,
        "rule_ids": distinct_rules,
        "tactics": tactics,
        "mitre_ids": mitre_ids,
        "users": users,
        "event_count": len(group),
        "events": group,
        "summary": summary,
        "recommended_actions": actions,
    }


def correlate_incidents(
    alerts: list[dict[str, Any]],
    window_minutes: int = CORRELATION_WINDOW_MINUTES,
) -> list[dict[str, Any]]:
    """Group alerts from the same source_ip within a sliding 15-minute window."""
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in alerts:
        by_ip[alert["source_ip"]].append(alert)

    window = timedelta(minutes=window_minutes)
    raw_groups: list[tuple[str, list[dict[str, Any]]]] = []

    for ip, ip_alerts in by_ip.items():
        ip_alerts.sort(key=lambda x: x["timestamp"])
        current_group: list[dict[str, Any]] = []
        window_start: datetime | None = None

        for alert in ip_alerts:
            ts = _parse_ts(alert["timestamp"])
            if window_start is None or ts - window_start <= window:
                if window_start is None:
                    window_start = ts
                current_group.append(alert)
            else:
                raw_groups.append((ip, current_group))
                current_group = [alert]
                window_start = ts

        if current_group:
            raw_groups.append((ip, current_group))

    incidents = [
        _build_incident(idx, ip, group)
        for idx, (ip, group) in enumerate(raw_groups, start=1)
    ]
    incidents.sort(key=lambda inc: (-inc["risk_score"], inc["start_time"]))
    for idx, inc in enumerate(incidents, start=1):
        inc["incident_id"] = f"INC-{idx:03d}"
    return incidents


def run_triage(
    events: list[dict[str, str]],
    allowlist: dict[str, list[str]] | None = None,
    alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
    window_minutes: int = CORRELATION_WINDOW_MINUTES,
) -> dict[str, Any]:
    """Run end-to-end scoring and sliding-window correlation."""
    active_allowlist = allowlist if allowlist is not None else load_allowlist()
    alerts, suppressed = score_events(
        events,
        allowlist=active_allowlist,
        alert_threshold=alert_threshold,
        window_minutes=window_minutes,
    )
    incidents = correlate_incidents(alerts, window_minutes=window_minutes)

    total_logs = len(events)
    suppressed_count = len(suppressed)
    suppression_pct = round((suppressed_count / total_logs) * 100, 1) if total_logs else 0.0
    critical_count = sum(1 for inc in incidents if inc["severity"] == "Critical")

    return {
        "metrics": {
            "total_logs": total_logs,
            "flagged_alerts": len(alerts),
            "suppressed_events": suppressed_count,
            "suppression_pct": suppression_pct,
            "total_incidents": len(incidents),
            "critical_incidents": critical_count,
        },
        "allowlist": active_allowlist,
        "incidents": incidents,
        "alerts": alerts,
        "suppressed": suppressed,
    }


def export_incident_json(incident: dict[str, Any]) -> str:
    """Serialize an incident report to JSON."""
    return json.dumps(incident, indent=2)


def export_incident_markdown(incident: dict[str, Any]) -> str:
    """Format a concise Markdown incident summary report."""
    lines = [
        f"# Incident Report: {incident['incident_id']}",
        "",
        f"- **Severity:** {incident['severity']} ({incident['risk_score']}/100)",
        f"- **Source IP:** `{incident['source_ip']}`",
        f"- **Window:** {incident['start_time']} to {incident['end_time']}",
        f"- **Users:** {', '.join(incident['users']) or 'unknown'}",
        f"- **MITRE Tactics:** {', '.join(incident['tactics'])}",
        f"- **MITRE IDs:** {', '.join(incident['mitre_ids'])}",
        "",
        "## Summary",
        incident["summary"],
        "",
        "## Risk Score Breakdown",
        "| Factor | Points | Reason |",
        "| --- | ---: | --- |",
    ]
    for item in incident["score_breakdown"]:
        lines.append(f"| {item['factor']} | +{item['points']} | {item['reason']} |")

    lines.extend([
        "",
        "## Correlated Timeline",
        "| Timestamp | Event | User | MITRE | Score |",
        "| --- | --- | --- | --- | ---: |",
    ])
    for ev in incident["events"]:
        lines.append(
            f"| {ev['timestamp']} | `{ev['event_type']}` | {ev['user']} | "
            f"{ev['mitre_id']} | {ev['event_score']} |"
        )

    lines.extend(["", "## Recommended Response"])
    for action in incident["recommended_actions"]:
        lines.append(f"- [ ] {action}")

    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    from ingest import load_all_logs

    result = run_triage(load_all_logs())
    print(json.dumps(result["metrics"], indent=2))
    for inc in result["incidents"]:
        print(f"{inc['incident_id']}: {inc['summary']} (Score {inc['risk_score']}/100)")
