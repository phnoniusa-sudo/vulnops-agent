"""Illustrative vulnerable service for scanner samples. Do not deploy."""

import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)
DB = "shop.db"


def db():
    return sqlite3.connect(DB)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = db()
    # INTENTIONAL WEAKNESS: query built by string concatenation (CWE-89)
    rows = conn.execute("SELECT id, name FROM products WHERE name LIKE '%" + q + "%'").fetchall()
    return {"results": rows}


@app.route("/admin/ping")
def ping():
    host = request.args.get("host", "localhost")
    # INTENTIONAL WEAKNESS: user input passed to a shell (CWE-78)
    out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)
    return {"output": out.stdout}


@app.route("/import", methods=["POST"])
def import_config():
    # INTENTIONAL WEAKNESS: unsafe YAML loader on request body (CWE-502)
    cfg = yaml.load(request.data, Loader=yaml.Loader)
    return {"keys": list(cfg)}


if __name__ == "__main__":
    # INTENTIONAL WEAKNESS: debug mode enabled (CWE-489)
    app.run(host="0.0.0.0", debug=True)
