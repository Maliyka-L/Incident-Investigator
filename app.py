from flask import Flask, render_template

from config import APP_NAME
from pipeline import run_analysis
from dashboard.incident_cards import build_incident_cards
from dashboard.mitre_chart import get_mitre_counts


app = Flask(__name__)


@app.route("/")
def index():

    results = run_analysis()

    return render_template(
        "index.html",
        app_name=APP_NAME,
        summary=results["summary"],
        event_count=len(results["events"]),
        alerts=results["alerts"],
        incident_cards=build_incident_cards(
            results["incidents"]
        ),
        timeline=results["timeline"],
        mitre_counts=get_mitre_counts(
            results["alerts"]
        )
    )


if __name__ == "__main__":
    app.run(debug=True)
