import os
import sqlite3
import base64
import pathlib
from flask import Flask, request, render_template, redirect, url_for, send_file, flash, abort, g
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from io import BytesIO

UPLOAD_FOLDER = pathlib.Path("./uploads")
DB_PATH = "metadata.db"
MAX_CONTENT_LENGTH = 200 * 1024 * 1024
ENV_KEY = "FUTURE_AES_KEY"

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = str(UPLOAD_FOLDER)
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH
app.secret_key = os.urandom(16)

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

def get_aes_key_bytes():
    b64 = os.environ.get(ENV_KEY)
    if not b64:
        raise RuntimeError(f"Set FUTURE_AES_KEY before running!")
    key = base64.b64decode(b64)
    if len(key) != 32:
        raise RuntimeError("AES key must be 32 bytes (256-bit)")
    return key

def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    db = get_db()
    db.execute("""
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        stored_name TEXT UNIQUE,
        original_name TEXT,
        nonce BLOB,
        tag BLOB,
        filesize INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    """)
    db.commit()

# Call the function once when app starts
with app.app_context():
    init_db()

@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db:
        db.close()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/files")
def list_files():
    db = get_db()
    cur = db.execute("SELECT id, original_name, filesize, created_at FROM files ORDER BY id DESC")
    return render_template("list.html", files=cur.fetchall())

@app.route("/upload", methods=["POST"])
def upload():
    file = request.files.get("file")
    if not file or file.filename == "":
        flash("No file selected", "error")
        return redirect(url_for("index"))
    key = get_aes_key_bytes()
    data = file.read()
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    stored_name = base64.urlsafe_b64encode(get_random_bytes(9)).decode("utf-8").rstrip("=")
    (UPLOAD_FOLDER / stored_name).write_bytes(ciphertext)
    db = get_db()
    db.execute(
        "INSERT INTO files (stored_name, original_name, nonce, tag, filesize) VALUES (?, ?, ?, ?, ?)",
        (stored_name, file.filename, nonce, tag, len(data))
    )
    db.commit()
    flash("File uploaded & encrypted!", "success")
    return redirect(url_for("list_files"))

@app.route("/download/<int:file_id>")
def download(file_id):
    db = get_db()
    row = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    if not row:
        abort(404)
    ciphertext = (UPLOAD_FOLDER / row["stored_name"]).read_bytes()
    key = get_aes_key_bytes()
    cipher = AES.new(key, AES.MODE_GCM, nonce=row["nonce"])
    plaintext = cipher.decrypt_and_verify(ciphertext, row["tag"])
    return send_file(BytesIO(plaintext), download_name=row["original_name"], as_attachment=True)

if __name__ == "__main__":
    key = os.environ.get(ENV_KEY)
    if not key:
        print("ERROR: Set FUTURE_AES_KEY before running.")
        exit(1)
    app.run(debug=True)

