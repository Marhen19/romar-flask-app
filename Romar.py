import csv
import io
import sqlite3
from datetime import datetime
from pathlib import Path
from flask import Flask, jsonify, make_response, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "users.db"

app = Flask(__name__)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                judul TEXT NOT NULL,
                isi TEXT NOT NULL,
                updated_by TEXT,
                updated_at TEXT
            )
            """
        )
        seed_users = [
            ("admin", generate_password_hash("admin123"), "admin"),
            ("editor", generate_password_hash("editor123"), "editor"),
            ("user1", generate_password_hash("user1234"), "user"),
        ]
        for username, pw_hash, role in seed_users:
            conn.execute(
                "INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, pw_hash, role),
            )
        conn.commit()


@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "login_ui.html")


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.get("/<path:filename>")
def static_assets(filename):
    if filename.endswith(".py") or filename.endswith(".db"):
        return jsonify({"ok": False, "message": "Akses ditolak."}), 403
    target = (BASE_DIR / filename).resolve()
    if BASE_DIR in target.parents and target.is_file():
        return send_from_directory(BASE_DIR, filename)
    return jsonify({"ok": False, "message": "File tidak ditemukan."}), 404


@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    with get_db() as conn:
        row = conn.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"ok": False, "message": "Username atau password salah."}), 401

    return jsonify({"ok": True, "username": row["username"], "role": row["role"]})


@app.post("/api/change-password")
def api_change_password():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    old_password = data.get("old_password") or ""
    new_password = data.get("new_password") or ""

    if not username or not old_password or len(new_password) < 6:
        return jsonify({"ok": False, "message": "Password baru minimal 6 karakter."}), 400

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], old_password):
            return jsonify({"ok": False, "message": "Password lama tidak sesuai."}), 401

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), row["id"]),
        )
        conn.commit()

    return jsonify({"ok": True, "message": "Password berhasil diubah."})


@app.get("/api/users")
def api_list_users():
    with get_db() as conn:
        rows = conn.execute("SELECT id, username, role FROM users ORDER BY id ASC").fetchall()
    return jsonify({"ok": True, "users": [dict(r) for r in rows]})


@app.post("/api/users")
def api_create_user():
    data = request.get_json(silent=True) or {}
    actor_role = (data.get("actor_role") or "").strip().lower()
    if actor_role != "admin":
        return jsonify({"ok": False, "message": "Hanya admin yang boleh membuat profil baru."}), 403

    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    role = (data.get("role") or "user").strip().lower()

    if role not in ("admin", "editor", "user"):
        return jsonify({"ok": False, "message": "Role tidak valid."}), 400
    if not username or len(password) < 6:
        return jsonify({"ok": False, "message": "Username wajib diisi dan password minimal 6 karakter."}), 400

    with get_db() as conn:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            return jsonify({"ok": False, "message": "Username sudah terdaftar."}), 409

        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )
        conn.commit()

    return jsonify({"ok": True, "message": f"Profil '{username}' berhasil dibuat."}), 201


@app.get("/api/records")
def api_get_records():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, judul, isi, updated_by, updated_at FROM records ORDER BY id ASC"
        ).fetchall()
    return jsonify({"ok": True, "records": [dict(r) for r in rows]})


@app.post("/api/records")
def api_add_record():
    data = request.get_json(silent=True) or {}
    judul = (data.get("judul") or "").strip()
    isi = (data.get("isi") or "").strip()
    updated_by = (data.get("updated_by") or "system").strip()
    updated_at = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    if not judul or not isi:
        return jsonify({"ok": False, "message": "Judul dan isi wajib diisi."}), 400

    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO records (judul, isi, updated_by, updated_at) VALUES (?, ?, ?, ?)",
            (judul, isi, updated_by, updated_at),
        )
        conn.commit()
        new_id = cur.lastrowid

    return jsonify({"ok": True, "id": new_id, "message": "Data berhasil ditambahkan."}), 201


@app.put("/api/records/<int:record_id>")
def api_update_record(record_id):
    data = request.get_json(silent=True) or {}
    actor_role = (data.get("actor_role") or "").strip().lower()
    if actor_role not in ("admin", "editor"):
        return jsonify({"ok": False, "message": "Anda tidak berhak mengubah data."}), 403

    judul = (data.get("judul") or "").strip()
    isi = (data.get("isi") or "").strip()
    updated_by = (data.get("updated_by") or actor_role).strip()
    updated_at = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    if not judul or not isi:
        return jsonify({"ok": False, "message": "Judul dan isi wajib diisi."}), 400

    with get_db() as conn:
        cur = conn.execute(
            "UPDATE records SET judul = ?, isi = ?, updated_by = ?, updated_at = ? WHERE id = ?",
            (judul, isi, updated_by, updated_at, record_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({"ok": False, "message": "Data tidak ditemukan."}), 404

    return jsonify({"ok": True, "message": "Data berhasil diubah."})


@app.delete("/api/records/<int:record_id>")
def api_delete_record(record_id):
    actor_role = (request.args.get("actor_role") or "").strip().lower()
    if actor_role != "admin":
        return jsonify({"ok": False, "message": "Hanya admin yang bisa menghapus data."}), 403

    with get_db() as conn:
        cur = conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({"ok": False, "message": "Data tidak ditemukan."}), 404

    return jsonify({"ok": True, "message": "Data berhasil dihapus."})


@app.get("/api/reports")
def api_reports():
    fmt = (request.args.get("format") or "json").lower()
    generated_at = datetime.now().strftime("%d/%m/%Y, %H:%M:%S")

    with get_db() as conn:
        user_rows = conn.execute("SELECT username, role FROM users ORDER BY id ASC").fetchall()
        record_rows = conn.execute(
            "SELECT id, judul, isi, updated_by, updated_at FROM records ORDER BY id ASC"
        ).fetchall()

    users = [dict(r) for r in user_rows]
    records = [dict(r) for r in record_rows]

    if fmt == "csv":
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(["Tipe", "ID / No", "Nama / Judul", "Role / Isi", "Operator / Terakhir Diubah", "Waktu"])
        for idx, u in enumerate(users, start=1):
            writer.writerow(["USER", idx, u["username"], u["role"], "", generated_at])
        for r in records:
            writer.writerow(["RECORD", r["id"], r["judul"], r["isi"], r["updated_by"] or "", r["updated_at"] or ""])

        resp = make_response(buf.getvalue())
        resp.headers["Content-Type"] = "text/csv; charset=utf-8"
        resp.headers["Content-Disposition"] = "attachment; filename=laporan_data.csv"
        return resp

    return jsonify(
        {
            "ok": True,
            "generated_at": generated_at,
            "total_users": len(users),
            "total_records": len(records),
            "users": users,
            "records": records,
        }
    )


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)