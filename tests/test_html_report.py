import os

from reports.html_report import (
    build_html_report,
    export_html_report
)


INCIDENTS = [
    {
        "host": "PC1",
        "user": "admin",
        "alerts": [
            {
                "type": "Security Log Cleared",
                "user": "admin",
                "host": "PC1",
                "mitre": "T1070.001",
                "severity": "CRITICAL"
            }
        ]
    }
]


def test_html_report_content():

    report = build_html_report(
        INCIDENTS
    )

    assert report.startswith("<!DOCTYPE html>")
    assert "class=\"card\"" in report
    assert "severity-CRITICAL" in report
    assert "T1070.001" in report


def test_html_report_escapes_values():

    incidents = [
        {
            "host": "<script>",
            "user": "admin",
            "alerts": []
        }
    ]

    report = build_html_report(incidents)

    assert "<script>" not in report
    assert "&lt;script&gt;" in report


def test_html_report_export(tmp_path):

    output_path = os.path.join(
        tmp_path,
        "incident_report.html"
    )

    export_html_report(
        INCIDENTS,
        output_path
    )

    assert os.path.exists(output_path)
