from reports.executive_summary import (
    build_executive_summary
)
from reports.markdown_report import (
    build_markdown_report
)
from reports.html_report import (
    build_html_report
)


ALERTS = [
    {
        "type": "Brute Force Login",
        "user": "admin",
        "host": "PC1",
        "mitre": "T1110",
        "severity": "HIGH"
    },
    {
        "type": "Security Log Cleared",
        "user": "backup",
        "host": "PC1",
        "mitre": "T1070.001",
        "severity": "CRITICAL"
    }
]

INCIDENTS = [
    {
        "host": "PC1",
        "user": "admin",
        "alerts": [ALERTS[0]]
    },
    {
        "host": "PC1",
        "user": "backup",
        "alerts": [ALERTS[1]]
    }
]


def test_executive_summary_values():

    summary = build_executive_summary(
        INCIDENTS,
        ALERTS
    )

    assert summary["total_incidents"] == 2
    assert summary["total_alerts"] == 2
    assert summary["affected_hosts"] == ["PC1"]
    assert summary["affected_users"] == ["admin", "backup"]
    assert summary["highest_severity"] == "CRITICAL"
    assert summary["highest_severity_alerts"] == [
        "Security Log Cleared"
    ]


def test_executive_summary_with_no_alerts():

    summary = build_executive_summary([], [])

    assert summary["highest_severity"] == "None"
    assert summary["total_alerts"] == 0


def test_summary_in_reports():

    summary = build_executive_summary(
        INCIDENTS,
        ALERTS
    )

    markdown = build_markdown_report(
        INCIDENTS,
        summary
    )

    html = build_html_report(
        INCIDENTS,
        summary
    )

    assert "## Executive Summary" in markdown
    assert "Executive Summary" in html
