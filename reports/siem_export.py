import json
import os
from datetime import datetime, timezone

from config import APP_NAME, ALERT_SEVERITIES


SCHEMA_VERSION = "1.0"

DETAIL_FIELDS = [
    "count",
    "service",
    "task"
]


def get_mitre_url(technique):

    return (
        "https://attack.mitre.org/techniques/"
        f"{technique.replace('.', '/')}/"
    )


def build_siem_alert(number, alert, generated_at):

    technique = alert["mitre"]

    return {
        "alert_id": f"II-{number:05d}",
        "source": APP_NAME,
        "detected_at": generated_at,
        "rule_name": alert["type"],
        "severity": alert["severity"],
        "severity_score": ALERT_SEVERITIES.get(
            alert["severity"],
            0
        ),
        "user": alert.get("user", "Unknown"),
        "host": alert.get("host", "Unknown"),
        "mitre": {
            "technique_id": technique,
            "url": get_mitre_url(technique)
        },
        "details": {
            field: alert[field]
            for field in DETAIL_FIELDS
            if field in alert
        }
    }


def build_siem_export(alerts):

    generated_at = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "schema_version": SCHEMA_VERSION,
        "source": APP_NAME,
        "generated_at": generated_at,
        "alert_count": len(alerts),
        "alerts": [
            build_siem_alert(
                number,
                alert,
                generated_at
            )
            for number, alert in enumerate(
                alerts,
                start=1
            )
        ]
    }


def export_siem_alerts(
    alerts,
    output_path="reports/siem_alerts.json"
):

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            build_siem_export(alerts),
            file,
            indent=4
        )

    return output_path
