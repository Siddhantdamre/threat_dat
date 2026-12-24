from pathlib import Path

from flask import Blueprint, jsonify, request, send_from_directory

from .analyze import ModelMissing, analyse_file

STATIC = Path(__file__).resolve().parents[1] / "static"
SAMPLE = STATIC / "sample_flows.csv"
flows_bp = Blueprint("flows", __name__)


@flows_bp.route("/")
def page():
    return send_from_directory(STATIC, "triage.html")


@flows_bp.route("/api/flows/analyze", methods=["POST"])
def analyze():
    try:
        budget = float(request.form.get("budget", 0.01))
    except ValueError:
        return jsonify({"error": "budget must be a number such as 0.01"}), 400
    if not 0 < budget <= 0.2:
        return jsonify({"error": "budget must be between 0 and 0.2 (0.01 means 1% of normal flows)"}), 400
    if request.form.get("sample"):
        source = str(SAMPLE)
    else:
        f = request.files.get("file")
        if f is None or not f.filename:
            return jsonify({"error": "Choose a CSV file of flows to analyse."}), 400
        source = f.stream
    try:
        return jsonify(analyse_file(source, budget))
    except ModelMissing as e:
        return jsonify({"error": str(e)}), 503
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
