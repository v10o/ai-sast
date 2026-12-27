# Deliberately vulnerable Flask app used to check the scanner. Do not deploy.
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, send_file

app = Flask(__name__)
API_KEY = "sk_live_51Hx9fakefakefakefake"


def db():
    return sqlite3.connect("app.db")


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    cur = db().cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")  # SQL injection
    return str(cur.fetchone())


@app.route("/user/safe")
def get_user_safe():
    cur = db().cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (request.args.get("id"),))
    return str(cur.fetchone())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)  # command injection


@app.route("/version")
def version():
    return subprocess.check_output("git rev-parse HEAD", shell=True)  # constant: false positive


@app.route("/download")
def download():
    name = request.args.get("file")
    return send_file(os.path.join("/srv/files", name))  # path traversal


@app.route("/session", methods=["POST"])
def load_session():
    return str(pickle.loads(request.data))  # insecure deserialization


@app.route("/admin/delete/<int:uid>", methods=["POST"])
def delete_user(uid):
    # Missing authorization check: any caller can delete any user.
    db().execute("DELETE FROM users WHERE id = ?", (uid,))
    return "ok"


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # weak password hash
