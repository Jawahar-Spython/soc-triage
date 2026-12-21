"""Module 3: Streamlit dashboard for SOC Alert Triage & Attack Chain Correlation."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ingest import (
    DEFAULT_LOG_DIR,
    load_all_logs,
    parse_auth_log_text,
    parse_firewall_csv_text,
    parse_windows_csv_text,
)
from triage import (
    CORRELATION_WINDOW_MINUTES,
    DEFAULT_ALERT_THRESHOLD,
    RULE_DEFINITIONS,
    add_allowlist_ip,
    add_allowlist_rule,
    apply_privacy_mask,
    export_incident_json,
    export_incident_markdown,
    load_allowlist,
    remove_allowlist_ip,
    remove_allowlist_rule,
    reset_allowlist,
    run_triage,
)

st.set_page_config(
    page_title="SOC Alert Triage Dashboard",
    page_icon="🛡️",
    layout="wide",
)

SEVERITY_COLORS = {
    "Critical": "🔴 Critical",
    "High": "🟠 High",
    "Medium": "🟡 Medium",
    "Low": "🟢 Low",
}


def _load_uploaded_logs(uploaded_files: list) -> list[dict[str, str]]:
    """Parse uploaded .log/.csv files into normalized event records."""
    events: list[dict[str, str]] = []
    for f in uploaded_files:
        text = f.getvalue().decode("utf-8", errors="replace")
        name = f.name.lower()
        first_line = text.splitlines()[0].lower() if text.splitlines() else ""
        if name.endswith(".log") or name.endswith(".txt"):
            events.extend(parse_auth_log_text(text))
        elif "category" in first_line and "process_name" in first_line:
            events.extend(parse_windows_csv_text(text))
        elif "dst_port" in first_line and "action" in first_line:
            events.extend(parse_firewall_csv_text(text))
        elif "win" in name:
            events.extend(parse_windows_csv_text(text))
        elif "fw" in name or "firewall" in name:
            events.extend(parse_firewall_csv_text(text))
        else:
            st.sidebar.warning(f"Skipped unrecognized file format: `{f.name}`")
    events.sort(key=lambda item: item["timestamp"])
    return events


def _render_sidebar() -> tuple[int, int, list[str], bool, list]:
    st.sidebar.header("Triage Controls")
    alert_threshold = st.sidebar.slider(
        "Min alert score threshold",
        min_value=10,
        max_value=50,
        value=DEFAULT_ALERT_THRESHOLD,
        step=5,
    )
    window_minutes = st.sidebar.slider(
        "Correlation window (minutes)",
        min_value=5,
        max_value=60,
        value=CORRELATION_WINDOW_MINUTES,
        step=5,
    )
    severity_filter = st.sidebar.multiselect(
        "Filter severity",
        options=["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"],
    )
    privacy_mode = st.sidebar.toggle(
        "GDPR / DSGVO Privacy Mode",
        value=False,
        help="Masks IPv4 host octets and pseudonymizes usernames in views and exports.",
    )

    st.sidebar.divider()
    st.sidebar.subheader("Log Source")
    uploaded_files = st.sidebar.file_uploader(
        "Upload logs (optional)",
        type=["log", "csv", "txt"],
        accept_multiple_files=True,
        help="Upload auth.log, firewall.csv, and/or windows_events.csv. Leave empty to use sample_logs.",
    )

    st.sidebar.divider()
    st.sidebar.subheader("Active Allowlist")
    allowlist = load_allowlist()
    has_allowlist = bool(allowlist["suppressed_ips"] or allowlist["suppressed_rules"])

    if allowlist["suppressed_ips"]:
        st.sidebar.caption("Suppressed IPs")
        for ip in allowlist["suppressed_ips"]:
            col_a, col_b = st.sidebar.columns([3, 1])
            col_a.code(ip)
            if col_b.button("✕", key=f"rm_ip_{ip}", help=f"Remove {ip} from allowlist"):
                remove_allowlist_ip(ip)
                st.rerun()
    else:
        st.sidebar.caption("No suppressed IPs.")

    if allowlist["suppressed_rules"]:
        st.sidebar.caption("Suppressed Rules")
        for rule_id in allowlist["suppressed_rules"]:
            col_a, col_b = st.sidebar.columns([3, 1])
            col_a.code(rule_id)
            if col_b.button("✕", key=f"rm_rule_{rule_id}", help=f"Remove {rule_id}"):
                remove_allowlist_rule(rule_id)
                st.rerun()
    else:
        st.sidebar.caption("No suppressed rules.")

    if has_allowlist:
        if st.sidebar.button("Reset Allowlist", type="secondary", width="stretch"):
            reset_allowlist()
            st.rerun()

    return alert_threshold, window_minutes, severity_filter, privacy_mode, uploaded_files


def main() -> None:
    st.title("SOC Alert Triage & Attack Chain Dashboard")

    alert_threshold, window_minutes, severity_filter, privacy_mode, uploaded_files = (
        _render_sidebar()
    )

    if uploaded_files:
        events = _load_uploaded_logs(uploaded_files)
        source_label = f"Uploaded files ({len(uploaded_files)})"
    else:
        events = load_all_logs(DEFAULT_LOG_DIR)
        source_label = f"Sample logs ({DEFAULT_LOG_DIR})"

    privacy_badge = " | GDPR Masking ON" if privacy_mode else ""
    st.caption(
        f"Log source: `{source_label}` | {len(RULE_DEFINITIONS)} MITRE ATT&CK rules | "
        f"Explainable scoring{privacy_badge}"
    )

    allowlist = load_allowlist()
    triage_result = run_triage(
        events,
        allowlist=allowlist,
        alert_threshold=alert_threshold,
        window_minutes=window_minutes,
    )
    # Keep real source IPs so allowlist button works accurately even in GDPR mode.
    raw_ips_by_id = {inc["incident_id"]: inc["source_ip"] for inc in triage_result["incidents"]}

    if privacy_mode:
        triage_result, events = apply_privacy_mask(triage_result, events)

    metrics = triage_result["metrics"]
    incidents = [
        inc for inc in triage_result["incidents"] if inc["severity"] in severity_filter
    ]

    # Top KPI row
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Raw Logs", metrics["total_logs"])
    k2.metric(
        "Noise Suppressed",
        f"{metrics['suppression_pct']}%",
        delta=f"{metrics['suppressed_events']} events filtered",
        delta_color="normal",
    )
    k3.metric("Flagged Alerts", metrics["flagged_alerts"])
    k4.metric("Critical Incidents", metrics["critical_incidents"])

    st.divider()

    tab_incidents, tab_raw, tab_suppressed, tab_rules = st.tabs(
        ["Correlated Incidents", "Normalized Raw Logs", "Suppressed Events", "Detection Rules"]
    )

    with tab_incidents:
        if not incidents:
            st.info(
                "No active incidents match the current filters or allowlist. "
                "If rules are muted, click **Reset Allowlist** in the sidebar."
            )
        else:
            options = {
                f"{inc['incident_id']} | {inc['source_ip']} | "
                f"{SEVERITY_COLORS.get(inc['severity'], inc['severity'])} ({inc['risk_score']}/100)": inc
                for inc in incidents
            }
            selected_label = st.selectbox("Select Incident", list(options.keys()))
            incident = options[selected_label]
            real_source_ip = raw_ips_by_id.get(incident["incident_id"], incident["source_ip"])

            # Header summary
            st.subheader(f"{incident['incident_id']} — {incident['source_ip']}")
            st.write(incident["summary"])

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Risk Score", f"{incident['risk_score']} / 100")
            m2.metric("Severity", incident["severity"])
            m3.metric("Alerts in Window", incident["event_count"])
            m4.metric("Affected Users", ", ".join(incident["users"]) or "unknown")

            # Attack chain tags
            stage_line = "  →  ".join(
                f"**{tactic}** (`{mitre}`)"
                for tactic, mitre in zip(incident["tactics"], incident["mitre_ids"])
            )
            st.markdown(f"**Attack Chain:** {stage_line}")
            st.caption(f"Window: `{incident['start_time']}` to `{incident['end_time']}`")

            # False Positive / Allowlist controls
            a1, a2, a3 = st.columns([2, 2, 1])
            with a1:
                if st.button(
                    f"Mark IP {incident['source_ip']} as False Positive / Allowlist",
                    type="secondary",
                    width="stretch",
                ):
                    add_allowlist_ip(real_source_ip)
                    st.rerun()
            with a2:
                rule_to_suppress = st.selectbox(
                    "Suppress rule",
                    options=incident["rule_ids"],
                    format_func=lambda r: f"{r} ({RULE_DEFINITIONS[r]['mitre_id']})",
                    label_visibility="collapsed",
                )
            with a3:
                if st.button("Suppress Rule", width="stretch"):
                    add_allowlist_rule(rule_to_suppress)
                    st.rerun()

            st.divider()

            # Score breakdown + chart
            col_score, col_chart = st.columns([1.2, 1])
            with col_score:
                st.markdown("### Risk Score Breakdown")
                breakdown_df = pd.DataFrame(incident["score_breakdown"])
                breakdown_df.columns = ["Factor", "Points", "Reason"]
                st.dataframe(breakdown_df, width="stretch", hide_index=True)
                total_pts = sum(item["points"] for item in incident["score_breakdown"])
                st.caption(f"Sum of scoring factors: **{total_pts} pts** (capped at 100).")

            with col_chart:
                st.markdown("### Stage Points")
                chart_df = pd.DataFrame(incident["score_breakdown"]).set_index("factor")[["points"]]
                st.bar_chart(chart_df)

            # Correlated timeline
            st.markdown("### Correlated Attack Chain Timeline")
            timeline_rows = []
            for ev in incident["events"]:
                reasons = " + ".join(
                    f"{b['factor']} (+{b['points']})" for b in ev["score_breakdown"]
                )
                timeline_rows.append({
                    "Timestamp": ev["timestamp"],
                    "Event Type": ev["event_type"],
                    "User": ev["user"],
                    "MITRE": f"{ev['mitre_id']} ({ev['tactic']})",
                    "Score": ev["event_score"],
                    "Point Breakdown": reasons,
                })
            st.dataframe(pd.DataFrame(timeline_rows), width="stretch", hide_index=True)

            with st.expander("View Raw Log Messages in Incident"):
                for ev in incident["events"]:
                    st.text(f"[{ev['timestamp']}] ({ev['event_score']} pts) {ev['raw_message']}")

            st.divider()

            # Response checklist + Export
            col_check, col_export = st.columns([1.4, 1])
            with col_check:
                st.markdown("### Recommended Response Checklist")
                for idx, action in enumerate(incident["recommended_actions"]):
                    st.checkbox(
                        action,
                        key=f"chk_{incident['incident_id']}_{idx}",
                    )

            with col_export:
                st.markdown("### Export Incident Summary")
                json_report = export_incident_json(incident)
                md_report = export_incident_markdown(incident)
                st.download_button(
                    label="Download JSON Report",
                    data=json_report,
                    file_name=f"{incident['incident_id'].lower()}_report.json",
                    mime="application/json",
                    width="stretch",
                )
                st.download_button(
                    label="Download Markdown Report",
                    data=md_report,
                    file_name=f"{incident['incident_id'].lower()}_report.md",
                    mime="text/markdown",
                    width="stretch",
                )

    with tab_raw:
        st.markdown("### All Normalized Events")
        raw_df = pd.DataFrame(events)
        st.dataframe(raw_df, width="stretch", hide_index=True)

    with tab_suppressed:
        st.markdown("### Suppressed / Noise Events")
        if triage_result["suppressed"]:
            sup_df = pd.DataFrame(triage_result["suppressed"])[
                ["timestamp", "source_ip", "user", "event_type", "event_score", "suppressed_reason"]
            ]
            st.dataframe(sup_df, width="stretch", hide_index=True)
        else:
            st.write("No suppressed events.")

    with tab_rules:
        st.markdown("### Active MITRE ATT&CK Detection Rules")
        rule_rows = [
            {
                "Rule ID": meta["rule_id"],
                "MITRE ID": meta["mitre_id"],
                "Tactic": meta["tactic"],
                "Technique": meta["label"],
                "Stage Weight": meta["stage_weight"],
                "Status": "Suppressed" if meta["rule_id"] in allowlist["suppressed_rules"] else "Active",
            }
            for meta in RULE_DEFINITIONS.values()
        ]
        st.dataframe(pd.DataFrame(rule_rows), width="stretch", hide_index=True)


if __name__ == "__main__":
    main()
