from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_from_directory
from werkzeug.exceptions import HTTPException

from simulation.attack_simulator import CASES, demonstrate
from simulation.network_simulator import Network
from simulation.scenarios import MESSAGES, RECEIVERS

ROOT = Path(__file__).resolve().parent
ARTIFACTS = {
    "results": ("raw_benchmarks.csv", "benchmark_summary.csv", "distribution.csv",
                "security_test_results.json", "privacy_analysis.json", "environment.json",
                "verification_report.md", "evidence_manifest.json"),
    "docs": ("research_methodology.md", "limitations.md", "research_report.md"),
}
PANELS = {"overview": "Overview", "vehicles": "Vehicle management",
          "conventional": "Conventional authentication", "zkp": "ZKP authentication",
          "validation": "Attack simulation", "performance": "Performance", "evidence": "Research evidence"}


def create_app(network=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16_384
    if network is None:
        network = Network()
        for index in range(1, 4):
            network.register(f"VEHICLE_{index:03d}", distribute=False)
        network.refresh()

    @app.before_request
    def protect_local_admin():
        if request.host.split(":")[0] not in ("localhost", "127.0.0.1"):
            return jsonify(error="untrusted dashboard host"), 403
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and origin != request.host_url.rstrip("/"):
                return jsonify(error="unexpected request origin"), 403
            if not request.is_json:
                return jsonify(error="JSON request required"), 415
            if type(request.get_json()) is not dict:
                return jsonify(error="JSON object required"), 400

    @app.errorhandler(ValueError)
    @app.errorhandler(KeyError)
    @app.errorhandler(HTTPException)
    def input_error(error):
        return jsonify(error=str(error)), error.code if isinstance(error, HTTPException) else 400

    @app.get("/")
    @app.get("/<panel>")
    def page(panel="overview"):
        if panel not in PANELS:
            return jsonify(error="unknown panel"), 404
        graphs = sorted(path.name for path in (ROOT / "results/graphs").glob("*.png"))
        return render_template("dashboard.html", panel=panel, panels=PANELS, messages=MESSAGES,
                               receivers=RECEIVERS, cases=CASES, artifacts=ARTIFACTS, graphs=graphs)

    @app.get("/api/overview")
    def overview():
        return jsonify(network.overview())

    @app.post("/api/vehicles")
    def register():
        network.register(request.json["id"], authorized=False)
        return jsonify(network.overview()), 201

    @app.post("/api/vehicles/<identity>/<state>")
    def transition(identity, state):
        network.transition(identity, state)
        return jsonify(network.overview())

    @app.post("/api/refresh")
    def refresh():
        network.refresh(renew=True)
        return jsonify(network.overview())

    @app.post("/api/authenticate")
    def authenticate():
        data = request.json
        if any(type(data.get(key)) is not str for key in ("id", "receiver", "protocol", "scenario")):
            raise ValueError("authentication selections must be strings")
        return jsonify(network.authenticate(data["id"], data["receiver"], data["protocol"],
                                            MESSAGES[data["scenario"]]))

    @app.post("/api/validation/<case>")
    def validation(case):
        return jsonify(demonstrate(case))

    @app.get("/artifact/<area>/<name>")
    def artifact(area, name):
        if area == "graphs" and name.endswith(".png"):
            return send_from_directory(ROOT / "results/graphs", name)
        if name in ARTIFACTS.get(area, ()):
            return send_from_directory(ROOT / area, name, as_attachment=True)
        return jsonify(error="unknown evidence artifact"), 404

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)

