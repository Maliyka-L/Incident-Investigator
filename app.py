from flask import Flask, render_template

from config import APP_NAME
from pipeline import run_analysis


app = Flask(__name__)


@app.route("/")
def index():

    results = run_analysis()

    return render_template(
        "index.html",
        app_name=APP_NAME,
        summary=results["summary"],
        event_count=len(results["events"]),
        alerts=results["alerts"]
    )


if __name__ == "__main__":
    app.run(debug=True)
