"""Request-based Mini SOC dashboard for the Vercel Python runtime."""

import json
from base64 import b64encode
from io import TextIOWrapper
from pathlib import Path

from flask import Flask, render_template, request

from mini_soc.analysis import DEFAULT_RULE, Rule, analyze

app = Flask(__name__)
# Keep the rendered evidence and downloadable report within function response limits.
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
ROOT = Path(__file__).resolve().parent
DEMOS = {"mixed": "sample_logs.csv", "normal": "examples/normal_login.csv"}


@app.errorhandler(413)
def upload_too_large(_error):
    return render_template(
        "index.html", rule=DEFAULT_RULE, error="The upload request is too large."
    ), 413


@app.route("/", methods=["GET", "POST"])
def index():
    rule = DEFAULT_RULE
    if request.method == "POST":
        upload = request.files.get("csv")
        try:
            rule = Rule(
                int(request.form.get("threshold", DEFAULT_RULE.threshold)),
                int(request.form.get("window_minutes", DEFAULT_RULE.window_minutes)),
            )
            if not upload or not upload.filename:
                raise ValueError("Choose an authentication CSV to upload.")
            with TextIOWrapper(
                upload.stream, encoding="utf-8-sig", errors="surrogateescape", newline=""
            ) as stream:
                result = analyze(stream, upload.filename, rule)
        except (ValueError, OverflowError) as error:
            return render_template("index.html", rule=rule, error=str(error)), 400
    else:
        source = DEMOS.get(request.args.get("demo"), DEMOS["mixed"])
        with (ROOT / source).open(encoding="utf-8-sig", newline="") as stream:
            result = analyze(stream, source, rule)

    report_json = result.json_report()
    return render_template(
        "index.html",
        rule=rule,
        report=json.loads(report_json),
        download=b64encode(report_json.encode("utf-8")).decode("ascii"),
    ), {"Cache-Control": "no-store"}
