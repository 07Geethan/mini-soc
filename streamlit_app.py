"""Interactive triage for the same CSV detector used by the command line."""

from io import BytesIO, TextIOWrapper
from pathlib import Path

import streamlit as st

from mini_soc.analysis import (
    DEFAULT_RULE,
    TECHNIQUE_URL,
    Analysis,
    Rule,
    analyze,
    numbered_alerts,
    utc_text,
)

ROOT = Path(__file__).resolve().parent
DATASETS = {
    "Mixed activity": ROOT / "sample_logs.csv",
    "Normal login": ROOT / "examples" / "normal_login.csv",
}
UPLOAD = "Upload CSV"
SEVERITIES = ("High", "Medium")


def choose_report() -> Analysis | None:
    with st.sidebar:
        st.header("Data and rule")
        dataset = st.radio("Data source", (*DATASETS, UPLOAD), key="dataset")
        upload = st.file_uploader("Authentication log", type="csv", key="upload") if dataset == UPLOAD else None
        with st.expander("Detection settings"):
            threshold = st.number_input(
                "Minimum failures", min_value=1, value=DEFAULT_RULE.threshold, step=1, key="threshold"
            )
            minutes = st.number_input(
                "Window in minutes", min_value=1, value=DEFAULT_RULE.window_minutes, step=1, key="minutes"
            )

    if dataset == UPLOAD and upload is None:
        st.info("Upload a CSV in the sidebar to analyze its authentication events.")
        return None

    try:
        rule = Rule(threshold, minutes)
        if upload is not None:
            with TextIOWrapper(BytesIO(upload.getvalue()), encoding="utf-8-sig", errors="surrogateescape", newline="") as stream:
                return analyze(stream, upload.name, rule)
        path = DATASETS[dataset]
        with path.open(encoding="utf-8-sig", errors="surrogateescape", newline="") as stream:
            return analyze(stream, path.relative_to(ROOT).as_posix(), rule)
    except (OSError, ValueError, OverflowError) as error:
        st.error(f"Unable to analyze the CSV. {error}")
        return None


def show_queue(report: Analysis) -> None:
    st.subheader("Alert queue")
    selected_severities = st.multiselect(
        "Severity filter", SEVERITIES, default=SEVERITIES, key="severity"
    )
    visible = [
        (alert_id, alert)
        for alert_id, alert in numbered_alerts(report.alerts)
        if alert.severity.title() in selected_severities
    ]
    if not visible:
        st.info("No alerts match the selected severities.")
        return

    alerts = dict(sorted(visible, key=lambda item: item[1].severity != "high"))
    st.dataframe(
        [
            {
                "Alert": alert_id,
                "Severity": alert.severity.title(),
                "Account": alert.trigger.username,
                "Source IP": alert.trigger.source_ip,
                "Failures": len(alert.failures),
                "Triggered (UTC)": utc_text(alert.trigger.timestamp),
            }
            for alert_id, alert in alerts.items()
        ],
        hide_index=True,
        width="stretch",
    )

    with st.container(border=True):
        st.subheader("Investigation")
        alert_id = st.selectbox("Alert to investigate", tuple(alerts), key="investigation")
        alert = alerts[alert_id]
        st.markdown(f"Suspected brute force · [MITRE ATT&CK T1110]({TECHNIQUE_URL})")
        st.write(alert.assessment)
        st.dataframe(
            [
                {"Timestamp (UTC)": utc_text(event.timestamp), "Outcome": event.outcome, "CSV line": event.line}
                for event in alert.evidence
            ],
            hide_index=True,
            width="stretch",
        )
        st.markdown("**Recommended checks**")
        for recommendation in alert.recommendations:
            st.write(f"- {recommendation}")


def main() -> None:
    st.set_page_config(page_title="Mini SOC | Authentication triage", layout="wide")
    st.title("Authentication triage")
    report = choose_report()
    if report is None:
        return

    st.text(f"{report.source} · {report.rule.threshold} failures in {report.rule.window_minutes} min")
    events, total, high, medium = st.columns(4)
    high_count = sum(alert.severity == "high" for alert in report.alerts)
    events.metric("Valid events", report.valid_events, border=True)
    total.metric("Alerts", len(report.alerts), border=True)
    high.metric("High severity", high_count, border=True)
    medium.metric("Medium severity", len(report.alerts) - high_count, border=True)

    if report.warnings:
        with st.expander(f"Skipped rows ({len(report.warnings)})", expanded=True):
            for warning in report.warnings:
                st.text(str(warning))

    st.download_button(
        "Download full JSON report",
        report.json_report(),
        file_name="mini-soc-report.json",
        mime="application/json",
        on_click="ignore",
    )
    if report.alerts:
        show_queue(report)
    elif report.valid_events:
        st.success("No alerts matched the rule.")
    else:
        st.info("The CSV contains no valid authentication events.")


if __name__ == "__main__":
    main()
