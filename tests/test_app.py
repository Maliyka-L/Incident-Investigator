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
