from dashboard.mitre_chart import get_mitre_counts


def test_mitre_counts():

    alerts = [
        {"type": "Brute Force Login", "mitre": "T1110"},
        {"type": "Brute Force Login", "mitre": "T1110"},
        {"type": "Security Log Cleared", "mitre": "T1070.001"}
    ]

    counts = get_mitre_counts(alerts)

    assert counts[0] == {
        "technique": "T1110",
        "name": "Brute Force Login",
        "count": 2
    }
    assert counts[1]["technique"] == "T1070.001"
    assert counts[1]["count"] == 1
