"""
FC AutoBuy - License Server
============================
Server nhỏ (Flask + SQLite) để xác thực key bản quyền cho app FC AutoBuy.

- Khách hàng (app) gọi POST /api/check mỗi lần mở app để xác thực key.
- Bạn (admin) dùng admin/keygen.py để tạo / xem / thu hồi / gia hạn key,
  tool đó sẽ gọi các endpoint /api/admin/* bên dưới.

Chạy thử ở máy local:
    pip install flask
    set ADMIN_TOKEN=mot-chuoi-bi-mat-cua-ban   (Windows, cmd)
    python app.py
Server sẽ chạy ở http://127.0.0.1:8000

Triển khai thật (production) xem HUONG_DAN_DEPLOY.md trong thư mục server/.
"""
import os
import sqlite3
import time
import secrets
import string
from flask import Flask, request, jsonify, g

APP_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.db")
# Đổi token này khi deploy thật (hoặc đặt biến môi trường ADMIN_TOKEN).
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "doi-token-nay-ngay")

app = Flask(__name__)

# ---------------------------------------------------------------- DB helpers
def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(APP_DB)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(APP_DB)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS licenses (
            lkey        TEXT PRIMARY KEY,
            customer    TEXT,
            days        INTEGER NOT NULL,
            created_at  REAL NOT NULL,
            activated_at REAL,
            expires_at  REAL,
            hwid        TEXT,
            revoked     INTEGER NOT NULL DEFAULT 0,
            last_seen_at REAL
        )
        """
    )
    conn.commit()
    conn.close()


# ------------------------------------------------------------- key creation
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # bỏ ký tự dễ nhầm (0/O, 1/I/L)


def gen_key():
    groups = ["".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(3)]
    return "FCAB-" + "-".join(groups)


# ------------------------------------------------------------- admin auth
def require_admin():
    token = request.headers.get("X-Admin-Token", "")
    if not secrets.compare_digest(token, ADMIN_TOKEN):
        return False
    return True


# ------------------------------------------------------------- client API
@app.post("/api/check")
def api_check():
    """App gọi endpoint này mỗi lần mở lên để kích hoạt (lần đầu) hoặc xác thực (các lần sau)."""
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()
    if not key or not hwid:
        return jsonify(status="error", reason="missing_fields"), 400

    db = get_db()
    row = db.execute("SELECT * FROM licenses WHERE lkey = ?", (key,)).fetchone()
    if row is None:
        return jsonify(status="invalid", reason="key_not_found"), 404

    if row["revoked"]:
        return jsonify(status="revoked", reason="key_revoked"), 403

    now = time.time()

    # Lần đầu kích hoạt: gắn hwid + bắt đầu tính hạn dùng từ bây giờ
    if row["activated_at"] is None:
        expires_at = now + row["days"] * 86400
        db.execute(
            "UPDATE licenses SET activated_at=?, expires_at=?, hwid=?, last_seen_at=? WHERE lkey=?",
            (now, expires_at, hwid, now, key),
        )
        db.commit()
        return jsonify(status="ok", activated=True, expires_at=expires_at, days_left=row["days"])

    # Đã kích hoạt trước đó: kiểm tra đúng máy
    if row["hwid"] != hwid:
        return jsonify(status="invalid", reason="hwid_mismatch"), 409

    if row["expires_at"] is not None and now > row["expires_at"]:
        return jsonify(status="expired", reason="expired", expires_at=row["expires_at"]), 403

    db.execute("UPDATE licenses SET last_seen_at=? WHERE lkey=?", (now, key))
    db.commit()
    days_left = max(0, (row["expires_at"] - now) / 86400) if row["expires_at"] else None
    return jsonify(status="ok", activated=True, expires_at=row["expires_at"], days_left=days_left)


# -------------------------------------------------------------- admin API
@app.post("/api/admin/keys")
def admin_create_key():
    if not require_admin():
        return jsonify(error="unauthorized"), 401
    data = request.get_json(silent=True) or {}
    days = int(data.get("days", 30))
    customer = (data.get("customer") or "").strip()
    key = gen_key()
    db = get_db()
    db.execute(
        "INSERT INTO licenses (lkey, customer, days, created_at) VALUES (?, ?, ?, ?)",
        (key, customer, days, time.time()),
    )
    db.commit()
    return jsonify(key=key, days=days, customer=customer)


@app.get("/api/admin/keys")
def admin_list_keys():
    if not require_admin():
        return jsonify(error="unauthorized"), 401
    db = get_db()
    rows = db.execute("SELECT * FROM licenses ORDER BY created_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/admin/keys/<key>/revoke")
def admin_revoke(key):
    if not require_admin():
        return jsonify(error="unauthorized"), 401
    db = get_db()
    cur = db.execute("UPDATE licenses SET revoked=1 WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/unrevoke")
def admin_unrevoke(key):
    if not require_admin():
        return jsonify(error="unauthorized"), 401
    db = get_db()
    cur = db.execute("UPDATE licenses SET revoked=0 WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/extend")
def admin_extend(key):
    """Gia hạn thêm N ngày. Nếu key chưa kích hoạt thì cộng vào 'days' gốc,
    nếu đã kích hoạt thì cộng thêm vào expires_at hiện tại."""
    if not require_admin():
        return jsonify(error="unauthorized"), 401
    data = request.get_json(silent=True) or {}
    add_days = int(data.get("days", 0))
    db = get_db()
    row = db.execute("SELECT * FROM licenses WHERE lkey=?", (key.upper(),)).fetchone()
    if row is None:
        return jsonify(error="not_found"), 404
    if row["activated_at"] is None:
        db.execute("UPDATE licenses SET days = days + ? WHERE lkey=?", (add_days, key.upper()))
    else:
        base = row["expires_at"] if row["expires_at"] else time.time()
        db.execute("UPDATE licenses SET expires_at = ? WHERE lkey=?", (base + add_days * 86400, key.upper()))
    db.commit()
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/reset-hwid")
def admin_reset_hwid(key):
    """Cho phép khách kích hoạt lại trên máy mới (ví dụ đổi máy tính)."""
    if not require_admin():
        return jsonify(error="unauthorized"), 401
    db = get_db()
    cur = db.execute("UPDATE licenses SET hwid=NULL WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


@app.get("/")
def health():
    return jsonify(ok=True, service="fc-autobuy-license-server")


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
