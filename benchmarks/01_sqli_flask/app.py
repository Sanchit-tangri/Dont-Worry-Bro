import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)
DB_PATH = "users.db"


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS users")
    cur.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
    )
    cur.execute(
        "INSERT INTO users (username, password) VALUES ('admin', 'super_secret_123')"
    )
    cur.execute(
        "INSERT INTO users (username, password) VALUES ('alice', 'alice_pass')"
    )
    conn.commit()
    conn.close()


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # VULNERABLE (CWE-89): Direct string interpolation into SQL query
    query = (
        f"SELECT id, username FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )
    cur.execute(query)
    user = cur.fetchone()
    conn.close()

    if user:
        return jsonify({"status": "ok", "user": user[1]}), 200
    return jsonify({"status": "unauthorized"}), 401


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)