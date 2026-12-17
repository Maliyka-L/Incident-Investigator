from pipeline import run_analysis, analyse_events


def test_run_analysis_on_sample_data():

    results = run_analysis()

    assert len(results["events"]) > 0
    assert len(results["alerts"]) > 0
    assert len(results["incidents"]) > 0

    for key in [
        "timeline",
        "correlated_incidents",
        "summary",
        "iocs"
    ]:
        assert key in results


def test_analyse_events_with_no_events():

    results = analyse_events([])

    assert results["alerts"] == []
    assert results["incidents"] == []
    assert results["summary"]["highest_severity"] == "None"
