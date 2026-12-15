import os
import secrets
import sqlite3
import string
import threading
import time
from functools import wraps

from flask import Flask, g, jsonify, redirect, render_template, request, url_for

from crypto_utils import (
    decrypt_secret,
    derive_encryption_key,
    encrypt_secret,
    generate_kdf_salt,
    hash_master_password,
    verify_master_password,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "vault_secure.db")
SESSION_COOKIE_NAME = "session_id"
SESSION_TIMEOUT_SECONDS = 300  # 5 dəqiqə fəaliyyətsizlik müddəti
MIN_PASSWORD_LENGTH = 8

app = Flask(__name__, root_path=BASE_DIR)

# Şifrələmə açarı və sessiya məlumatları YALNIZ server yaddaşında saxlanılır.
# Cookie-də yalnız təsadüfi sessiya ID-si göndərilir.
SERVER_SESSIONS: dict[str, dict] = {}
SESSION_LOCK = threading.Lock()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            kdf_salt BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS vault_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            url TEXT NOT NULL DEFAULT '',
            username TEXT NOT NULL,
            encrypted_password TEXT NOT NULL,
            encrypted_notes TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );
        """
    )
    conn.commit()
    conn.close()


def generate_random_password(
    length: int = 16,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """secrets modulu ilə kriptoqrafik cəhətdən güclü təsadüfi parol yaradır."""
    length = max(8, min(64, length))
    lower = string.ascii_lowercase
    pools = [lower]
    required = [secrets.choice(lower)]

    if use_upper:
        pools.append(string.ascii_uppercase)
        required.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        pools.append(string.digits)
        required.append(secrets.choice(string.digits))
    if use_symbols:
        symbols = "!@#$%^&*()-_=+[]{};:,.?"
        pools.append(symbols)
        required.append(secrets.choice(symbols))

    all_chars = "".join(pools)
    chars = required + [secrets.choice(all_chars) for _ in range(length - len(required))]

    # Fisher-Yates qarışdırması (secrets.randbelow ilə)
    for idx in range(len(chars) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        chars[idx], chars[swap_idx] = chars[swap_idx], chars[idx]

    return "".join(chars)


def _cleanup_expired_sessions(now: float) -> None:
    expired = [
        sid
        for sid, data in SERVER_SESSIONS.items()
        if now - data["last_active"] > SESSION_TIMEOUT_SECONDS
    ]
    for sid in expired:
        SERVER_SESSIONS.pop(sid, None)


def get_active_session() -> tuple[str | None, dict | None, bool]:
    """Aktiv sessiyanı qaytarır: (session_id, session_data, expired_flag)."""
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    if not sid:
        return None, None, False

    now = time.time()
    with SESSION_LOCK:
        _cleanup_expired_sessions(now)
        session_data = SERVER_SESSIONS.get(sid)
        if session_data is None:
            return sid, None, True
        session_data["last_active"] = now
        return sid, session_data, False


@app.after_request
def add_security_headers(response):
    """Bütün HTTP cavablarına təhlükəsizlik header-lərini əlavə edir."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.before_request
def load_logged_in_user():
    g.session_id = None
    g.session_data = None
    g.current_user = None
    g.session_expired = False

    if request.endpoint == "static":
        return None

    sid, session_data, expired = get_active_session()
    if expired:
        g.session_expired = True
        return None

    if session_data is not None:
        g.session_id = sid
        g.session_data = session_data
        g.current_user = session_data["username"]
    return None


@app.context_processor
def inject_template_globals():
    return {
        "current_user": getattr(g, "current_user", None),
        "session_ttl": SESSION_TIMEOUT_SECONDS,
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.session_data is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Sessiya aktiv deyil və ya müddəti bitib"}), 401
            resp = redirect(
                url_for("login", expired="1" if g.session_expired else None)
            )
            if g.session_expired:
                resp.delete_cookie(SESSION_COOKIE_NAME)
            return resp
        return view(*args, **kwargs)

    return wrapped


def _set_flash(message: str, category: str = "success") -> None:
    if g.session_id:
        with SESSION_LOCK:
            if g.session_id in SERVER_SESSIONS:
                SERVER_SESSIONS[g.session_id]["flash"] = (category, message)


def _pop_flash() -> tuple[str | None, str | None]:
    if not g.session_id:
        return None, None
    with SESSION_LOCK:
        sess = SERVER_SESSIONS.get(g.session_id)
        if not sess or "flash" not in sess:
            return None, None
        return sess.pop("flash")


@app.route("/")
def index():
    if g.session_data is not None:
        return redirect(url_for("vault"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.session_data is not None:
        return redirect(url_for("vault"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        master_password = request.form.get("master_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username:
            return render_template("register.html", error="İstifadəçi adı boş ola bilməz.", username=username)
        if len(master_password) < MIN_PASSWORD_LENGTH:
            return render_template(
                "register.html",
                error="Master parol minimum 8 simvoldan ibarət olmalıdır.",
                username=username,
            )
        if master_password != confirm_password:
            return render_template(
                "register.html",
                error="Parollar uyğun gəlmir.",
                username=username,
            )

        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing is not None:
            return render_template(
                "register.html",
                error="Bu istifadəçi adı artıq mövcuddur.",
                username=username,
            )

        password_hash = hash_master_password(master_password)
        kdf_salt = generate_kdf_salt()
        db.execute(
            "INSERT INTO users (username, password_hash, kdf_salt) VALUES (?, ?, ?)",
            (username, password_hash, kdf_salt),
        )
        db.commit()
        return redirect(url_for("login", registered="1"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.session_data is not None:
        return redirect(url_for("vault"))

    success = None
    warning = None
    if request.args.get("registered") == "1":
        success = "Qeydiyyat uğurla tamamlandı. İndi daxil ola bilərsiniz."
    elif request.args.get("logged_out") == "1":
        success = "Sistemdən təhlükəsiz şəkildə çıxdınız."
    elif request.args.get("expired") == "1":
        warning = "5 dəqiqə fəaliyyətsizlikdən sonra sessiyanız avtomatik bağlandı. Yenidən daxil olun."

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        master_password = request.form.get("master_password", "")

        db = get_db()
        user = db.execute(
            "SELECT id, username, password_hash, kdf_salt FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user is None or not verify_master_password(master_password, user["password_hash"]):
            return render_template(
                "login.html",
                error="İstifadəçi adı və ya master parol yanlışdır.",
                username=username,
            )

        enc_key = derive_encryption_key(master_password, bytes(user["kdf_salt"]))
        sid = secrets.token_urlsafe(32)
        with SESSION_LOCK:
            SERVER_SESSIONS[sid] = {
                "user_id": user["id"],
                "username": user["username"],
                "enc_key": enc_key,
                "last_active": time.time(),
            }

        resp = redirect(url_for("vault"))
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            sid,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
        )
        return resp

    return render_template("login.html", success=success, warning=warning)


@app.route("/logout", methods=["POST"])
def logout():
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    if sid:
        with SESSION_LOCK:
            SERVER_SESSIONS.pop(sid, None)
    resp = redirect(url_for("login", logged_out="1"))
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@app.route("/vault")
@login_required
def vault():
    db = get_db()
    rows = db.execute(
        """
        SELECT id, title, url, username, encrypted_password, encrypted_notes
        FROM vault_entries
        WHERE user_id = ?
        ORDER BY updated_at DESC, id DESC
        """,
        (g.session_data["user_id"],),
    ).fetchall()

    enc_key = g.session_data["enc_key"]
    entries = []
    for row in rows:
        entries.append(
            {
                "id": row["id"],
                "title": row["title"],
                "url": row["url"],
                "username": row["username"],
                "password": decrypt_secret(enc_key, row["encrypted_password"]),
                "notes": decrypt_secret(enc_key, row["encrypted_notes"]) if row["encrypted_notes"] else "",
            }
        )

    flash_type, flash_message = _pop_flash()
    return render_template(
        "vault.html",
        entries=entries,
        flash_type=flash_type,
        flash_message=flash_message,
    )


@app.route("/vault/add", methods=["GET", "POST"])
@login_required
def add_entry():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        url = request.form.get("url", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()

        form_data = {
            "title": title,
            "url": url,
            "username": username,
            "password": password,
            "notes": notes,
        }

        if not title or not username or not password:
            return render_template(
                "add_edit.html",
                mode="add",
                form=form_data,
                error="Xidmət adı, istifadəçi adı və parol mütləq doldurulmalıdır.",
            )

        enc_key = g.session_data["enc_key"]
        enc_password = encrypt_secret(enc_key, password)
        enc_notes = encrypt_secret(enc_key, notes) if notes else ""

        db = get_db()
        db.execute(
            """
            INSERT INTO vault_entries (user_id, title, url, username, encrypted_password, encrypted_notes)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (g.session_data["user_id"], title, url, username, enc_password, enc_notes),
        )
        db.commit()
        _set_flash("Yeni qeyd şifrələnərək vault-a əlavə edildi.")
        return redirect(url_for("vault"))

    return render_template("add_edit.html", mode="add", form=None)


@app.route("/vault/<int:entry_id>/edit", methods=["GET", "POST"])
@login_required
def edit_entry(entry_id: int):
    db = get_db()
    row = db.execute(
        """
        SELECT id, title, url, username, encrypted_password, encrypted_notes
        FROM vault_entries
        WHERE id = ? AND user_id = ?
        """,
        (entry_id, g.session_data["user_id"]),
    ).fetchone()

    if row is None:
        return "Qeyd tapılmadı", 404

    enc_key = g.session_data["enc_key"]

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        url = request.form.get("url", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()

        form_data = {
            "title": title,
            "url": url,
            "username": username,
            "password": password,
            "notes": notes,
        }

        if not title or not username or not password:
            return render_template(
                "add_edit.html",
                mode="edit",
                form=form_data,
                error="Xidmət adı, istifadəçi adı və parol mütləq doldurulmalıdır.",
            )

        enc_password = encrypt_secret(enc_key, password)
        enc_notes = encrypt_secret(enc_key, notes) if notes else ""

        db.execute(
            """
            UPDATE vault_entries
            SET title = ?, url = ?, username = ?, encrypted_password = ?, encrypted_notes = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND user_id = ?
            """,
            (title, url, username, enc_password, enc_notes, entry_id, g.session_data["user_id"]),
        )
        db.commit()
        _set_flash("Qeyd uğurla yeniləndi.")
        return redirect(url_for("vault"))

    form_data = {
        "title": row["title"],
        "url": row["url"],
        "username": row["username"],
        "password": decrypt_secret(enc_key, row["encrypted_password"]),
        "notes": decrypt_secret(enc_key, row["encrypted_notes"]) if row["encrypted_notes"] else "",
    }
    return render_template("add_edit.html", mode="edit", form=form_data)


@app.route("/vault/<int:entry_id>/delete", methods=["POST"])
@login_required
def delete_entry(entry_id: int):
    db = get_db()
    cursor = db.execute(
        "DELETE FROM vault_entries WHERE id = ? AND user_id = ?",
        (entry_id, g.session_data["user_id"]),
    )
    db.commit()
    if cursor.rowcount == 0:
        return "Qeyd tapılmadı", 404

    _set_flash("Qeyd vault-dan silindi.")
    return redirect(url_for("vault"))


@app.route("/api/generate-password", methods=["GET"])
@login_required
def api_generate_password():
    try:
        length = int(request.args.get("length", "16"))
    except ValueError:
        length = 16

    use_upper = request.args.get("upper", "1") == "1"
    use_digits = request.args.get("digits", "1") == "1"
    use_symbols = request.args.get("symbols", "1") == "1"

    password = generate_random_password(
        length=length,
        use_upper=use_upper,
        use_digits=use_digits,
        use_symbols=use_symbols,
    )
    return jsonify({"password": password})


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
