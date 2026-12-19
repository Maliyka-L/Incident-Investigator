from flask import Flask, render_template, request

from config import APP_NAME, ANONYMISE_DATA
from pipeline import run_analysis
from timeline.incident_grouping import group_incidents
from reports.executive_summary import build_executive_summary
from dashboard.incident_cards import build_incident_cards
from dashboard.mitre_chart import get_mitre_counts
from dashboard.filters import (
    filter_alerts,
    filter_events,
    get_filter_options
)


app = Flask(__name__)


@app.route("/")
def index():

    results = run_analysis(
        anonymise=ANONYMISE_DATA
    )

    filters = {
        "user": request.args.get("user", ""),
        "host": request.args.get("host", ""),
        "severity": request.args.get("severity", "")
    }

    alerts = filter_alerts(
        results["alerts"],
        filters["user"],
        filters["host"],
        filters["severity"]
    )

    timeline = filter_events(
        results["timeline"],
        filters["user"],
        filters["host"]
    )

    incidents = group_incidents(
        alerts
    )

    return render_template(
        "index.html",
        app_name=APP_NAME,
        anonymised=ANONYMISE_DATA,
        filters=filters,
        filter_options=get_filter_options(
            results["events"]
        ),
        summary=build_executive_summary(
            incidents,
            alerts
        ),
        event_count=len(timeline),
        alerts=alerts,
        incident_cards=build_incident_cards(
            incidents
        ),
        timeline=timeline,
        mitre_counts=get_mitre_counts(
            alerts
        )
    )


if __name__ == "__main__":
    app.run(debug=True)
