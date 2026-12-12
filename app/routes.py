from flask import Blueprint, current_app, jsonify, request

from .elasticsearch_client import index_log, search_logs
from .synth import FEATURES
from .threat_detection import detect_threats

# The blueprint must exist before the decorators below use it (the original
# file defined it at the bottom, so importing routes raised NameError).
api_bp = Blueprint("api", __name__)


@api_bp.route("/logs", methods=["POST"])
def ingest_log():
    log_data = request.get_json(silent=True)
    if not isinstance(log_data, dict) or "message" not in log_data:
        return jsonify({"error": "POST a JSON object with a 'message' field"}), 400
    index_log("logs", log_data)
    return jsonify({"message": "Log indexed"}), 201


@api_bp.route("/search", methods=["GET"])
def search_log():
    text = request.args.get("q", "")
    return jsonify(search_logs("logs", {"match": {"message": text}}))


@api_bp.route("/detect", methods=["POST"])
def detect():
    body = request.get_json(silent=True) or {}
    rows = body.get("sessions")
    if not isinstance(rows, list) or not rows or any(len(r) != len(FEATURES) for r in rows):
        return jsonify({"error": f"POST {{'sessions': [[...{len(FEATURES)} numbers...], ...]}}",
                        "features": FEATURES}), 400
    detector = current_app.config.get("DETECTOR")
    try:
        threats = detect_threats(rows, detector)
    except RuntimeError as err:
        return jsonify({"error": str(err)}), 503
    return jsonify({"threats": threats, "checked": len(rows)})
