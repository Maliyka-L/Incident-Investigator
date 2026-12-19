import json
import os

from reports.siem_export import (
    build_siem_export,
    export_siem_alerts
)


ALERTS = [
    {
        "type": "New Service Installed",
        "user": "backup",
        "host": "PC1",
        "service": "BadService",
        "mitre": "T1543.003",
        "severity": "HIGH"
    }
]


def test_siem_schema():

    export = build_siem_export(ALERTS)

    assert export["schema_version"] == "1.0"
    assert export["alert_count"] == 1

    alert = export["alerts"][0]

    assert alert["alert_id"] == "II-00001"
    assert alert["rule_name"] == "New Service Installed"
    assert alert["severity"] == "HIGH"
    assert alert["severity_score"] == 3
    assert alert["mitre"]["technique_id"] == "T1543.003"
    assert alert["mitre"]["url"].endswith("/T1543/003/")
    assert alert["details"] == {"service": "BadService"}


def test_siem_export_file_is_valid_json(tmp_path):

    output_path = os.path.join(
        tmp_path,
        "siem_alerts.json"
    )

    export_siem_alerts(ALERTS, output_path)

    with open(output_path, encoding="utf-8") as file:
        data = json.load(file)

    assert data["alerts"][0]["host"] == "PC1"
