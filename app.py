# dashboard/app.py
import os
import sqlite3
from flask import Flask, render_template, jsonify
from flask_cors import CORS

# ----------------------------------------------
# ABSOLUTE, GUARANTEED CORRECT PATH
# ----------------------------------------------
DB_PATH = r"E:\nids-project\alerts.db"

app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)

# ----------------------------------------------
# API — returns alerts directly from DB
# ----------------------------------------------
@app.route("/api/alerts")
def api_alerts():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT id, ts, src_ip, type, severity, description FROM alerts ORDER BY ts DESC LIMIT 200").fetchall()
    conn.close()

    return jsonify([dict(r) for r in rows])

# ----------------------------------------------
# UI
# ----------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")

# ----------------------------------------------
# RUN SERVER
# ----------------------------------------------
if __name__ == "__main__":
    print("Dashboard running at: http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)
