"""
vuln-flask-lab — a DELIBERATELY VULNERABLE Flask app for security practice.

!!! DO NOT DEPLOY THIS ON THE PUBLIC INTERNET. Localhost / lab use only. !!!

It intentionally contains four classic web vulnerabilities so they can be
discovered, exploited for a proof-of-concept, and documented in a VAPT report
(see REPORT.md). Each vulnerable spot is marked with  # VULN:  and the matching
secure approach is shown in a comment.
"""
import sqlite3

from flask import Flask, g, jsonify, request

app = Flask(__name__)
DB = ":memory:"
_conn = None


def db():
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(DB, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(
            """
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, ssn TEXT);
            INSERT INTO users (username, password, ssn) VALUES
              ('alice','alice123','111-11-1111'),
              ('bob','bobpass','222-22-2222'),
              ('admin','s3cr3t-admin','000-00-0000');
            """
        )
    return _conn


@app.route("/")
def index():
    return jsonify(message="vuln-flask-lab", endpoints=["/login", "/search", "/profile/<id>"])


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # VULN: SQL Injection — user input concatenated straight into the query.
    #   Try username = ' OR '1'='1' --
    # SECURE: use a parameterised query:
    #   db().execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
    query = f"SELECT id, username FROM users WHERE username='{username}' AND password='{password}'"
    row = db().execute(query).fetchone()
    if row:
        return jsonify(status="ok", user=dict(row))
    return jsonify(status="invalid"), 401


@app.route("/search")
def search():
    term = request.args.get("q", "")
    # VULN: Reflected XSS — term echoed into HTML without escaping.
    #   Try ?q=<script>alert(1)</script>
    # SECURE: return JSON, or escape with markupsafe.escape(term).
    return f"<html><body><h3>Results for: {term}</h3></body></html>"


@app.route("/profile/<int:user_id>")
def profile(user_id):
    # VULN: IDOR / BOLA — any id can be requested, no ownership/authorisation
    #   check, and the response leaks the SSN.
    # SECURE: verify the session user owns user_id (or is admin) before returning,
    #   and never expose sensitive fields like ssn.
    row = db().execute("SELECT id, username, ssn FROM users WHERE id=?", (user_id,)).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    return jsonify(dict(row))


@app.errorhandler(500)
def server_error(e):
    # VULN: verbose errors are on because debug=True below leaks stack traces.
    # SECURE: debug=False in production; return a generic error.
    return jsonify(error=str(e)), 500


if __name__ == "__main__":
    # debug=True is itself the misconfiguration finding (API8 / stack traces).
    app.run(host="127.0.0.1", port=5000, debug=True)
