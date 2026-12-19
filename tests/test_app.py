from app import app


def get_home_page():

    client = app.test_client()

    return client.get("/")


def test_home_page_loads():

    response = get_home_page()

    assert response.status_code == 200


def test_home_page_title():

    response = get_home_page()

    assert b"Incident Investigator" in response.data


def test_alert_table_shows_alerts():

    response = get_home_page()

    assert b"Alert Type" in response.data
    assert b"Brute Force Login" in response.data
    assert b"T1110" in response.data


def test_incident_cards_shown():

    response = get_home_page()

    assert b"incident-card" in response.data
    assert b"Alert Count" in response.data


def test_timeline_section_shown():

    response = get_home_page()

    assert b"Investigation Timeline" in response.data
    assert b"2026-11-01 09:15:00" in response.data


def test_mitre_chart_shown():

    response = get_home_page()

    assert b"mitreChart" in response.data
    assert b"T1003.001" in response.data


def test_dashboard_filter_by_user():

    client = app.test_client()

    response = client.get("/?user=Administrator")

    assert response.status_code == 200
    assert b"Brute Force Login" in response.data
    assert b"Security Log Cleared" not in response.data


def test_dashboard_filter_by_severity():

    client = app.test_client()

    response = client.get("/?severity=CRITICAL")

    assert b"Credential Dumping Activity" in response.data
    assert b"Brute Force Login" not in response.data
