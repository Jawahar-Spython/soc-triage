"""Module 1: Normalize multi-source logs into a unified JSON schema."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_LOG_DIR = Path(__file__).parent / "sample_logs"
DEFAULT_OUTPUT_PATH = Path(__file__).parent / "normalized_logs.json"

SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
FAILED_PW_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
SESSION_RE = re.compile(r"session (?:opened|closed) for user (?P<user>\S+)")
SUDO_RE = re.compile(r"^\s*(?P<user>\S+)\s*:")

FW_ACTION_MAP = {
    "ALLOW": "fw_allow",
    "DENY": "fw_deny",
    "ALERT": "fw_alert",
}

WIN_CATEGORY_MAP = {
    "logon_success": "win_logon_success",
    "logon_failed": "win_logon_failed",
    "process_powershell": "win_process_powershell",
    "process_normal": "win_process_normal",
    "service_status": "win_service",
}


def _to_iso_utc(raw_ts: str) -> str:
    """Normalize ISO-8601 timestamp strings to UTC ISO format."""
    cleaned = raw_ts.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _make_record(
    timestamp: str,
    source_ip: str,
    user: str,
    event_type: str,
    raw_message: str,
) -> dict[str, str]:
    """Return a record strictly matching the unified 5-field schema."""
    return {
        "timestamp": timestamp,
        "source_ip": source_ip or "unknown",
        "user": user or "unknown",
        "event_type": event_type,
        "raw_message": raw_message,
    }


def parse_auth_log_text(text: str, year: int = 2026) -> list[dict[str, str]]:
    """Parse Linux syslog auth.log content from text."""
    records: list[dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue

        match = SYSLOG_RE.match(line)
        if not match:
            continue

        ts_str = f"{year} {match.group('month')} {match.group('day')} {match.group('time')}"
        dt = datetime.strptime(ts_str, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        msg = match.group("msg")

        source_ip = "local"
        user = "unknown"
        event_type = "auth_other"

        if failed := FAILED_PW_RE.search(msg):
            event_type = "auth_failed"
            user = failed.group("user")
            source_ip = failed.group("ip")
        elif accepted := ACCEPTED_RE.search(msg):
            event_type = "auth_success"
            user = accepted.group("user")
            source_ip = accepted.group("ip")
        elif session := SESSION_RE.search(msg):
            event_type = "auth_session"
            user = session.group("user")
        elif match.group("proc").strip() == "sudo":
            event_type = "auth_sudo"
            if sudo_match := SUDO_RE.match(msg):
                user = sudo_match.group("user")

        records.append(_make_record(dt.isoformat(), source_ip, user, event_type, line))

    return records


def parse_auth_log(path: Path, year: int = 2026) -> list[dict[str, str]]:
    """Parse Linux syslog auth.log entries from a file path."""
    if not path.exists():
        return []
    return parse_auth_log_text(path.read_text(encoding="utf-8", errors="replace"), year=year)


def parse_firewall_csv_text(text: str) -> list[dict[str, str]]:
    """Parse firewall CSV log content from text."""
    records: list[dict[str, str]] = []
    for row in csv.DictReader(text.splitlines()):
        if not row.get("timestamp"):
            continue
        action = (row.get("action") or "").strip().upper()
        event_type = FW_ACTION_MAP.get(action, "fw_other")
        raw_msg = (
            f"{action} {row.get('protocol', '')} "
            f"{row.get('src_ip', '')} -> {row.get('dst_ip', '')}:{row.get('dst_port', '')} "
            f"| {row.get('message', '')}"
        ).strip()
        records.append(
            _make_record(
                _to_iso_utc(row["timestamp"]),
                (row.get("src_ip") or "unknown").strip(),
                (row.get("user") or "unknown").strip(),
                event_type,
                raw_msg,
            )
        )
    return records


def parse_firewall_csv(path: Path) -> list[dict[str, str]]:
    """Parse firewall CSV logs from a file path."""
    if not path.exists():
        return []
    return parse_firewall_csv_text(path.read_text(encoding="utf-8", errors="replace"))


def parse_windows_csv_text(text: str) -> list[dict[str, str]]:
    """Parse Windows event CSV log content from text."""
    records: list[dict[str, str]] = []
    for row in csv.DictReader(text.splitlines()):
        if not row.get("timestamp"):
            continue
        category = (row.get("category") or "").strip().lower()
        event_type = WIN_CATEGORY_MAP.get(category, "win_other")
        raw_msg = (
            f"[{row.get('host', '')}] {row.get('process_name', '')} | "
            f"{row.get('message', '')}"
        ).strip()
        records.append(
            _make_record(
                _to_iso_utc(row["timestamp"]),
                (row.get("source_ip") or "unknown").strip(),
                (row.get("user") or "unknown").strip(),
                event_type,
                raw_msg,
            )
        )
    return records


def parse_windows_csv(path: Path) -> list[dict[str, str]]:
    """Parse Windows event CSV logs from a file path."""
    if not path.exists():
        return []
    return parse_windows_csv_text(path.read_text(encoding="utf-8", errors="replace"))


def load_all_logs(log_dir: str | Path = DEFAULT_LOG_DIR) -> list[dict[str, str]]:
    """Load, normalize, and chronologically sort all supported logs."""
    directory = Path(log_dir)
    events: list[dict[str, str]] = []
    events.extend(parse_auth_log(directory / "auth.log"))
    events.extend(parse_firewall_csv(directory / "firewall.csv"))
    events.extend(parse_windows_csv(directory / "windows_events.csv"))
    events.sort(key=lambda item: item["timestamp"])
    return events


def save_normalized_logs(
    events: list[dict[str, str]],
    output_path: str | Path = DEFAULT_OUTPUT_PATH,
) -> Path:
    """Persist normalized events to JSON."""
    out = Path(output_path)
    out.write_text(json.dumps(events, indent=2), encoding="utf-8")
    return out


def main() -> None:
    events = load_all_logs()
    out = save_normalized_logs(events)
    counts: dict[str, int] = {}
    for ev in events:
        counts[ev["event_type"]] = counts.get(ev["event_type"], 0) + 1

    print(f"Normalized {len(events)} events -> {out}")
    for event_type, count in sorted(counts.items()):
        print(f"  {event_type}: {count}")


if __name__ == "__main__":
    main()
