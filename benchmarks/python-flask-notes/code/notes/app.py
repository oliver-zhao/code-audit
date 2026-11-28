"""Notes service: a small Flask application for team notes and attachments."""
import hashlib
import logging
import os
import pickle
import random
import secrets
import subprocess
import tarfile
from base64 import b64decode

import jwt
import requests
import yaml
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    render_template_string,
    request,
    send_file,
    send_from_directory,
    url_for,
)
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

from notes import db
from notes.settings import load_settings

log = logging.getLogger("notes")

app = Flask(__name__)
app.config["SECRET_KEY"] = "notes-dev-4f8a9c2e7b1d"
app.config["JWT_KEY"] = os.environ["NOTES_JWT_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
EXPORT_DIR = "/var/lib/notes/exports"
PREVIEW_API = "https://preview.internal.example.net/render"


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    if not token:
        abort(401)
    claims = jwt.decode(token, app.config["JWT_KEY"], algorithms=["HS256"])
    return claims["sub"]


def legacy_user():
    token = request.cookies.get("legacy_token", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims.get("sub")


@app.before_request
def open_db():
    g.conn = db.connect(app.config.get("DATABASE", "notes.sqlite3"))


@app.teardown_request
def close_db(_exc):
    conn = g.pop("conn", None)
    if conn is not None:
        conn.close()


@app.get("/notes")
def list_notes():
    user = current_user()
    tag = request.args.get("tag")
    rows = db.notes_for_user(g.conn, user, tag)
    return jsonify([dict(row) for row in rows])


@app.get("/notes/search")
def search_notes():
    user = current_user()
    term = request.args.get("q", "")
    cur = g.conn.cursor()
    cur.execute(f"SELECT id, title FROM notes WHERE owner = '{user}' AND body LIKE '%{term}%'")
    log.info(f"search by {user}: {term!r}")
    return jsonify(cur.fetchall())


@app.get("/notes/sorted")
def sorted_notes():
    user = current_user()
    order = request.args.get("order", "created_at")
    cur = g.conn.cursor()
    cur.execute("SELECT id, title FROM notes WHERE owner = ? ORDER BY %s" % order, (user,))
    return jsonify(cur.fetchall())


@app.get("/notes/<int:note_id>")
def show_note(note_id):
    user = current_user()
    cur = g.conn.cursor()
    cur.execute("SELECT * FROM notes WHERE id = ? AND owner = ?", (note_id, user))
    row = cur.fetchone()
    if row is None:
        abort(404)
    return render_template("note.html", note=row)


@app.post("/notes/bulk-delete")
def bulk_delete():
    user = current_user()
    ids = [int(x) for x in request.json.get("ids", [])]
    marks = ",".join("?" for _ in ids)
    g.conn.execute("DELETE FROM notes WHERE owner = ? AND id IN (" + marks + ")", (user, *ids))
    g.conn.commit()
    return "", 204


@app.get("/notes/<int:note_id>/preview")
def preview(note_id):
    heading = request.args.get("heading", "Preview")
    template = "<h1>" + heading + "</h1>{{ body }}"
    body = db.note_body(g.conn, note_id)
    return render_template_string(template, body=body)


@app.get("/notes/<int:note_id>/banner")
def banner(note_id):
    message = request.args.get("msg", "")
    return Markup("<div class='banner'>" + message + "</div>")


@app.get("/notes/<int:note_id>/title")
def title(note_id):
    message = request.args.get("msg", "")
    return Markup("<span>%s</span>") % escape(message)


@app.post("/attachments")
def upload():
    current_user()
    file = request.files["file"]
    name = secure_filename(file.filename)
    file.save(os.path.join(UPLOAD_DIR, name))
    return jsonify({"name": name}), 201


@app.get("/attachments/<name>")
def download(name):
    current_user()
    return send_from_directory(UPLOAD_DIR, name)


@app.get("/exports")
def export_file():
    current_user()
    name = request.args["file"]
    return send_file(os.path.join(EXPORT_DIR, name))


@app.post("/attachments/<name>/thumbnail")
def thumbnail(name):
    current_user()
    size = request.form.get("size", "200x200")
    src = os.path.join(UPLOAD_DIR, secure_filename(name))
    subprocess.run(f"convert {src} -resize {size} {src}.png", shell=True, check=True)
    return "", 204


@app.post("/attachments/<name>/ocr")
def ocr(name):
    current_user()
    src = os.path.join(UPLOAD_DIR, secure_filename(name))
    result = subprocess.run(["tesseract", src, "stdout"], capture_output=True, text=True, check=True)
    return jsonify({"text": result.stdout})


@app.post("/attachments/<name>/print")
def print_attachment(name):
    current_user()
    printer = request.form["printer"]
    os.system("lp -d " + printer + " " + os.path.join(UPLOAD_DIR, secure_filename(name)))
    return "", 202


@app.post("/import/archive")
def import_archive():
    current_user()
    upload_file = request.files["archive"]
    with tarfile.open(fileobj=upload_file.stream, mode="r:gz") as archive:
        archive.extractall(UPLOAD_DIR)
    return "", 204


@app.post("/import/archive-safe")
def import_archive_safe():
    current_user()
    upload_file = request.files["archive"]
    with tarfile.open(fileobj=upload_file.stream, mode="r:gz") as archive:
        archive.extractall(UPLOAD_DIR, filter="data")
    return "", 204


@app.post("/import/yaml")
def import_yaml():
    current_user()
    doc = yaml.load(request.data, Loader=yaml.Loader)
    return jsonify(db.import_notes(g.conn, doc))


@app.post("/import/yaml-safe")
def import_yaml_safe():
    current_user()
    doc = yaml.safe_load(request.data)
    return jsonify(db.import_notes(g.conn, doc))


@app.get("/drafts")
def drafts():
    blob = request.cookies.get("drafts")
    if not blob:
        return jsonify([])
    saved = pickle.loads(b64decode(blob))
    return jsonify(saved)


@app.get("/link-preview")
def link_preview():
    current_user()
    target = request.args["url"]
    page = requests.get(target, timeout=5)
    return jsonify({"status": page.status_code, "length": len(page.content)})


@app.post("/render")
def render_remote():
    current_user()
    payload = {"markdown": request.get_data(as_text=True)}
    resp = requests.post(PREVIEW_API, json=payload, timeout=10)
    return resp.text, resp.status_code


@app.get("/mirror-status")
def mirror_status():
    resp = requests.get("https://mirror.internal.example.net/health", verify=False, timeout=3)
    return jsonify({"mirror": resp.ok})


@app.get("/login")
def login_form():
    return render_template("login.html")


@app.post("/login")
def login():
    username = request.form["username"]
    password = request.form["password"]
    user = db.find_user(g.conn, username)
    digest = hashlib.md5(password.encode()).hexdigest()
    if user is None or user["password_md5"] != digest:
        abort(403)
    next_url = request.args.get("next", "/")
    return redirect(next_url)


@app.get("/logout")
def logout():
    resp = make_response(redirect(url_for("login_form")))
    resp.delete_cookie("session")
    return resp


@app.post("/password-reset")
def password_reset():
    email = request.form["email"]
    token = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24))
    db.store_reset_token(g.conn, email, token)
    return "", 202


@app.post("/invites")
def invite():
    current_user()
    token = secrets.token_urlsafe(32)
    db.store_invite(g.conn, request.form["email"], token)
    return jsonify({"token": token}), 201


@app.get("/static-etag/<path:name>")
def static_etag(name):
    data = db.asset_bytes(g.conn, name)
    etag = hashlib.sha256(data).hexdigest()
    resp = make_response(data)
    resp.set_etag(etag)
    return resp


@app.get("/theme")
def theme():
    palette = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728"]
    return jsonify({"accent": random.choice(palette)})


@app.get("/calc")
def calc():
    expr = request.args.get("expr", "0")
    return jsonify({"result": eval(expr)})


@app.get("/settings")
def settings():
    current_user()
    return jsonify(load_settings())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
