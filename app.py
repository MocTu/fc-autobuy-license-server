"""
FC ÆTool - License + Update Server
=====================================
Server nhỏ (Flask + SQLite) làm 3 việc:

1. Xác thực key bản quyền cho app (POST /api/check).
2. Phát hành bản cập nhật: bạn upload file .exe mới trong trang quản trị,
   app trên máy khách sẽ tự hỏi "có bản mới, cập nhật không?" (POST /api/update/*).
3. Trang quản trị web tại  /admin  (đăng nhập bằng ADMIN_TOKEN) để tạo / khoá /
   xoá / gia hạn key và đăng bản cập nhật. Các lệnh CLI cũ (admin/keygen.py)
   vẫn dùng được như trước.

Chạy thử ở máy local:
    pip install -r requirements.txt
    set ADMIN_TOKEN=mot-chuoi-bi-mat-cua-ban     (Windows cmd)
    python app.py
rồi mở http://127.0.0.1:8000/admin

Biến môi trường:
    ADMIN_TOKEN     (bắt buộc) mật khẩu vào trang quản trị / API admin.
    DATA_DIR        thư mục lưu licenses.db + file cập nhật. Mặc định: cạnh app.py.
                    Khi host trên Render, trỏ nó vào Persistent Disk (vd. /var/data),
                    nếu không dữ liệu sẽ mất mỗi lần server khởi động lại.
    MAX_UPLOAD_MB   dung lượng tối đa của 1 file cập nhật (mặc định 300).

Tự build .exe từ file .py (tuỳ chọn, xem HUONG_DAN_BUILD_TU_DONG.md):
    GH_TOKEN        token GitHub (fine-grained, quyền Actions: Read and write trên repo build).
    GH_REPO         repo chứa workflow build, dạng  tenban/fc-autobuy-build.
    BUILD_SECRET    chuỗi bí mật dùng chung giữa server này và GitHub Actions (đặt cả 2 nơi).
    PUBLIC_URL      địa chỉ công khai của server (vd. https://xxx.onrender.com) để GitHub gọi ngược lại.
    GH_WORKFLOW     tên file workflow (mặc định build.yml).   GH_REF  nhánh (mặc định main).

Tự sao lưu key lên GitHub, tự nạp lại khi server mất dữ liệu (xem HUONG_DAN_TU_SAO_LUU.md):
    BACKUP_REPO     (khuyên dùng) repo GitHub RIÊNG TƯ để tự sao lưu key, dạng  tenban/fc-autobuy-keys.
    BACKUP_TOKEN    token GitHub fine-grained, quyền Contents: Read and write, chỉ cấp cho repo đó.
    BACKUP_BRANCH   (tuỳ chọn) nhánh lưu bản sao lưu; để trống = nhánh mặc định.
"""
import ast
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.request
import uuid
from functools import wraps

from flask import Flask, request, jsonify, g, send_file, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", HERE)
APP_DB = os.path.join(DATA_DIR, "licenses.db")
RELEASES_DIR = os.path.join(DATA_DIR, "releases")
BUILDS_DIR = os.path.join(DATA_DIR, "builds")
os.makedirs(RELEASES_DIR, exist_ok=True)
os.makedirs(BUILDS_DIR, exist_ok=True)

ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
# Token mặc định cũ cũng bị coi là "chưa cấu hình" để tránh để lộ trang admin.
ADMIN_ENABLED = bool(ADMIN_TOKEN) and ADMIN_TOKEN != "doi-token-nay-ngay"

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "300"))

# --- Tự build .exe bằng GitHub Actions (máy Windows miễn phí của GitHub) ---
GH_TOKEN = os.environ.get("GH_TOKEN", "")
GH_REPO = os.environ.get("GH_REPO", "").strip().strip("/")
GH_WORKFLOW = os.environ.get("GH_WORKFLOW", "build.yml")
GH_REF = os.environ.get("GH_REF", "main")
BUILD_SECRET = os.environ.get("BUILD_SECRET", "")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")
BUILD_ENABLED = bool(GH_TOKEN and GH_REPO and BUILD_SECRET)
MAX_PY_MB = 50

# --- Tự sao lưu danh sách key lên 1 repo GitHub RIÊNG TƯ (và tự nạp lại khi server mất dữ liệu) ---
BACKUP_REPO = os.environ.get("BACKUP_REPO", "").strip().strip("/")      # vd. tenban/fc-autobuy-keys
BACKUP_TOKEN = os.environ.get("BACKUP_TOKEN", "")                       # fine-grained, quyền Contents: Read and write
BACKUP_BRANCH = os.environ.get("BACKUP_BRANCH", "").strip()             # để trống = nhánh mặc định của repo
BACKUP_PATH = os.environ.get("BACKUP_PATH", "keys-backup.json").strip().strip("/")
BACKUP_DELAY = float(os.environ.get("BACKUP_DELAY", "8"))               # giây gom các thay đổi liên tiếp
BACKUP_ENABLED = bool(BACKUP_REPO and BACKUP_TOKEN)
BUILD_TIMEOUT = 45 * 60  # giây: build kẹt quá lâu thì coi như lỗi

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024 + 1024 * 1024
# Host sau proxy (Render, Nginx...) -> lấy đúng IP khách để chống dò mật khẩu.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


# ---------------------------------------------------------------- DB helpers
def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(APP_DB, timeout=15)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(APP_DB)
    conn.execute("PRAGMA journal_mode=WAL")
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
    # Nâng cấp DB cũ: thêm cột lưu phiên bản app khách đang dùng.
    cols = [r[1] for r in conn.execute("PRAGMA table_info(licenses)").fetchall()]
    if "app_version" not in cols:
        conn.execute("ALTER TABLE licenses ADD COLUMN app_version TEXT")
    # Thời hạn chính xác tới từng giây (cột days cũ giữ lại cho tương thích).
    if "duration" not in cols:
        conn.execute("ALTER TABLE licenses ADD COLUMN duration INTEGER")
    conn.execute("UPDATE licenses SET duration = days * 86400 WHERE duration IS NULL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS releases (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            version     TEXT NOT NULL UNIQUE,
            filename    TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            size        INTEGER NOT NULL,
            sha256      TEXT NOT NULL,
            notes       TEXT,
            mandatory   INTEGER NOT NULL DEFAULT 0,
            published   INTEGER NOT NULL DEFAULT 1,
            downloads   INTEGER NOT NULL DEFAULT 0,
            created_at  REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS builds (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id      TEXT NOT NULL UNIQUE,
            version     TEXT NOT NULL,
            notes       TEXT,
            mandatory   INTEGER NOT NULL DEFAULT 0,
            filename    TEXT NOT NULL,
            source_name TEXT,
            status      TEXT NOT NULL DEFAULT 'queued',
            message     TEXT,
            log_url     TEXT,
            release_id  INTEGER,
            created_at  REAL NOT NULL,
            updated_at  REAL NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ helpers
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # bỏ ký tự dễ nhầm (0/O, 1/I/L)


def gen_key():
    groups = ["".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(3)]
    return "FCAB-" + "-".join(groups)


def vkey(version):
    """'1.2.0' -> (1, 2). Dùng để so sánh phiên bản. Rỗng/không hợp lệ -> ()."""
    nums = [int(x) for x in re.findall(r"\d+", str(version or ""))]
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


MAX_DURATION = 3650 * 86400


def read_duration(data, default_days=None):
    """Đọc days/hours/minutes/seconds từ JSON -> tổng số giây (có thể âm). None nếu sai định dạng."""
    keys = ("days", "hours", "minutes", "seconds")
    if not any(k in data for k in keys):
        return None if default_days is None else default_days * 86400
    try:
        d, h, m, sec = (int(data.get(k) or 0) for k in keys)
    except (TypeError, ValueError):
        return None
    return d * 86400 + h * 3600 + m * 60 + sec


def row_duration(row):
    return row["duration"] if row["duration"] is not None else row["days"] * 86400


def license_status(row, now=None):
    now = now or time.time()
    if row["revoked"]:
        return "locked"
    if row["activated_at"] is None:
        return "inactive"
    if row["expires_at"] is not None and now > row["expires_at"]:
        return "expired"
    return "active"


def key_to_dict(row, now):
    d = dict(row)
    d["status"] = license_status(row, now)
    d["duration"] = row_duration(row)
    d["seconds_left"] = max(0.0, row["expires_at"] - now) if row["expires_at"] else None
    d["days_left"] = d["seconds_left"] / 86400 if d["seconds_left"] is not None else None
    return d


def release_to_dict(row):
    d = dict(row)
    d.pop("stored_name", None)
    return d


# ------------------------------------------------------------- admin auth
_fails = {}  # ip -> [timestamp thất bại]


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not ADMIN_ENABLED:
            return (
                jsonify(
                    error="admin_disabled",
                    message="Server chưa đặt biến môi trường ADMIN_TOKEN (hoặc còn dùng token mặc định).",
                ),
                503,
            )
        ip = request.remote_addr or "?"
        now = time.time()
        recent = [t for t in _fails.get(ip, []) if now - t < 300]
        _fails[ip] = recent
        if len(recent) >= 10:
            return jsonify(error="too_many_attempts"), 429
        token = request.headers.get("X-Admin-Token", "")
        if not secrets.compare_digest(token.encode("utf-8"), ADMIN_TOKEN.encode("utf-8")):
            recent.append(now)
            return jsonify(error="unauthorized"), 401
        return fn(*args, **kwargs)

    return wrapper


# ------------------------------------------------------ license validation
def validate_license(key, hwid):
    """Dùng chung cho check / update. Trả về (row, None) hoặc (None, (response, code))."""
    if not key or not hwid:
        return None, (jsonify(status="error", reason="missing_fields"), 400)
    row = get_db().execute("SELECT * FROM licenses WHERE lkey = ?", (key,)).fetchone()
    if row is None:
        return None, (jsonify(status="invalid", reason="key_not_found"), 404)
    if row["revoked"]:
        return None, (jsonify(status="revoked", reason="key_revoked"), 403)
    if row["activated_at"] is None:
        return None, (jsonify(status="invalid", reason="not_activated"), 403)
    if row["hwid"] != hwid:
        return None, (jsonify(status="invalid", reason="hwid_mismatch"), 409)
    if row["expires_at"] is not None and time.time() > row["expires_at"]:
        return None, (jsonify(status="expired", reason="expired"), 403)
    return row, None


# ------------------------------------------------------------- client API
@app.post("/api/check")
def api_check():
    """App gọi endpoint này mỗi lần mở lên để kích hoạt (lần đầu) hoặc xác thực (các lần sau)."""
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()
    app_version = (data.get("app_version") or "").strip()[:32] or None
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
        expires_at = now + row_duration(row)
        db.execute(
            "UPDATE licenses SET activated_at=?, expires_at=?, hwid=?, last_seen_at=?, app_version=? WHERE lkey=?",
            (now, expires_at, hwid, now, app_version, key),
        )
        db.commit()
        g.backup_needed = True  # key vừa được gắn máy + bắt đầu tính hạn -> phải sao lưu
        return jsonify(status="ok", activated=True, expires_at=expires_at, days_left=row_duration(row) / 86400, server_time=now)

    # Đã kích hoạt trước đó: kiểm tra đúng máy
    # (hwid=NULL do admin "gỡ khoá máy" -> cho kích hoạt lại trên máy mới)
    if row["hwid"] is None:
        db.execute("UPDATE licenses SET hwid=? WHERE lkey=?", (hwid, key))
        g.backup_needed = True  # gắn máy mới sau khi admin gỡ khoá máy
    elif row["hwid"] != hwid:
        return jsonify(status="invalid", reason="hwid_mismatch"), 409

    if row["expires_at"] is not None and now > row["expires_at"]:
        return jsonify(status="expired", reason="expired", expires_at=row["expires_at"]), 403

    db.execute(
        "UPDATE licenses SET last_seen_at=?, app_version=COALESCE(?, app_version) WHERE lkey=?",
        (now, app_version, key),
    )
    db.commit()
    days_left = max(0, (row["expires_at"] - now) / 86400) if row["expires_at"] else None
    return jsonify(status="ok", activated=True, expires_at=row["expires_at"], days_left=days_left, server_time=now)


@app.get("/api/time")
def api_time():
    """Giờ chuẩn của server (epoch, giây). App dùng để chỉnh lại đồng hồ máy khách khi bị lệch."""
    resp = jsonify(t=time.time())
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/api/update/check")
def api_update_check():
    """App hỏi: có bản mới hơn phiên bản tôi đang dùng không?"""
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()
    version = (data.get("version") or "").strip()[:32]
    row, err = validate_license(key, hwid)
    if err:
        return err

    db = get_db()
    if version and version != row["app_version"]:
        db.execute("UPDATE licenses SET app_version=? WHERE lkey=?", (version, key))
        db.commit()

    cur = vkey(version)
    # Nếu file .exe đang chạy trùng hệt (sha256) một bản đã đăng thì máy này CHẮC CHẮN đang ở bản đó,
    # dù số APP_VERSION bên trong file có ghi khác -> không hỏi cập nhật lại nữa.
    exe_sha = (data.get("exe_sha256") or "").strip().lower()
    if exe_sha:
        same = db.execute("SELECT version FROM releases WHERE sha256=?", (exe_sha,)).fetchone()
        if same:
            cur = max(cur, vkey(same["version"]))
            if same["version"] != row["app_version"]:
                db.execute("UPDATE licenses SET app_version=? WHERE lkey=?", (same["version"], key))
                db.commit()
    published = db.execute("SELECT * FROM releases WHERE published=1").fetchall()
    newer = [r for r in published if vkey(r["version"]) > cur]
    if not newer:
        return jsonify(status="ok", update=False)
    latest = max(newer, key=lambda r: (vkey(r["version"]), r["created_at"]))
    return jsonify(
        status="ok",
        update=True,
        id=latest["id"],
        version=latest["version"],
        notes=latest["notes"] or "",
        size=latest["size"],
        sha256=latest["sha256"],
        filename=latest["filename"],
        # Bắt buộc nếu bất kỳ bản mới hơn nào (kể cả bản bị bỏ qua) được đánh dấu bắt buộc.
        mandatory=any(r["mandatory"] for r in newer),
    )


@app.post("/api/update/download")
def api_update_download():
    """Tải file cập nhật. Phải có key hợp lệ, nên không ai tải trộm được file .exe."""
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()
    row, err = validate_license(key, hwid)
    if err:
        return err
    try:
        rid = int(data.get("id"))
    except (TypeError, ValueError):
        return jsonify(error="bad_id"), 400
    db = get_db()
    rel = db.execute("SELECT * FROM releases WHERE id=? AND published=1", (rid,)).fetchone()
    if rel is None:
        return jsonify(error="not_found"), 404
    path = os.path.join(RELEASES_DIR, rel["stored_name"])
    if not os.path.isfile(path):
        return jsonify(error="file_missing"), 410
    db.execute("UPDATE releases SET downloads = downloads + 1 WHERE id=?", (rid,))
    db.commit()
    return send_file(path, as_attachment=True, download_name=rel["filename"], mimetype="application/octet-stream")


# -------------------------------------------------------------- admin: keys
@app.get("/api/admin/ping")
@admin_required
def admin_ping():
    return jsonify(ok=True, max_upload_mb=MAX_UPLOAD_MB, build_enabled=BUILD_ENABLED)


@app.post("/api/admin/keys")
@admin_required
def admin_create_key():
    data = request.get_json(silent=True) or {}
    total = read_duration(data, default_days=30)
    try:
        count = int(data.get("count", 1))
    except (TypeError, ValueError):
        return jsonify(error="bad_number"), 400
    if total is None:
        return jsonify(error="bad_number", message="Thời hạn phải là số nguyên."), 400
    if not 1 <= total <= MAX_DURATION:
        return jsonify(error="duration_out_of_range", message="Thời hạn phải từ 1 giây đến 3650 ngày."), 400
    if not 1 <= count <= 100:
        return jsonify(error="count_out_of_range"), 400
    customer = (data.get("customer") or "").strip()[:120]
    db = get_db()
    keys = []
    now = time.time()
    while len(keys) < count:
        k = gen_key()
        try:
            db.execute(
                "INSERT INTO licenses (lkey, customer, days, duration, created_at) VALUES (?, ?, ?, ?, ?)",
                (k, customer, max(1, -(-total // 86400)), total, now),
            )
            keys.append(k)
        except sqlite3.IntegrityError:
            continue  # trùng key (cực hiếm) -> sinh key khác
    db.commit()
    return jsonify(key=keys[0], keys=keys, duration=total, days=total / 86400, customer=customer)


@app.get("/api/admin/keys")
@admin_required
def admin_list_keys():
    now = time.time()
    rows = get_db().execute("SELECT * FROM licenses ORDER BY created_at DESC").fetchall()
    return jsonify([key_to_dict(r, now) for r in rows])


@app.delete("/api/admin/keys/<key>")
@admin_required
def admin_delete_key(key):
    db = get_db()
    cur = db.execute("DELETE FROM licenses WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


# ----------------------------------------------- sao lưu / khôi phục danh sách key
BACKUP_COLS = ("lkey", "customer", "days", "duration", "created_at", "activated_at",
               "expires_at", "hwid", "revoked", "last_seen_at", "app_version")
KEY_RE = re.compile(r"[A-Z0-9-]{6,64}")


def _num(v, default=None):
    """Đọc số hữu hạn từ JSON; sai/rỗng -> default."""
    if v is None or v == "" or isinstance(v, bool):
        return default
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    return f if f == f and abs(f) != float("inf") else default


@app.get("/api/admin/keys/export")
@admin_required
def admin_export_keys():
    """Trả toàn bộ key (đủ cột gốc: hạn, máy đã gắn, trạng thái khoá...) để admin tải về làm file sao lưu."""
    rows = get_db().execute("SELECT * FROM licenses ORDER BY created_at").fetchall()
    keys = [{c: r[c] for c in BACKUP_COLS} for r in rows]
    return jsonify(format="fc-keys-backup", version=1, exported_at=time.time(), count=len(keys), keys=keys)


def import_keys(db, items, overwrite=False):
    """Nạp danh sách key (dict) vào bảng licenses. Trả về dict số lượng thêm/ghi đè/bỏ qua/lỗi.
    Không commit - người gọi tự commit."""
    added = updated = skipped = invalid = 0
    now = time.time()
    for it in items:
        if not isinstance(it, dict):
            invalid += 1
            continue
        key = str(it.get("lkey") or "").strip().upper()
        duration = _num(it.get("duration"))
        if duration is None:
            d = _num(it.get("days"))
            duration = d * 86400 if d is not None else None
        if not KEY_RE.fullmatch(key) or duration is None or not 1 <= duration <= MAX_DURATION:
            invalid += 1
            continue
        duration = int(duration)
        hwid = it.get("hwid")
        ver = it.get("app_version")
        vals = (
            key,
            str(it.get("customer") or "").strip()[:120],
            max(1, -(-duration // 86400)),
            duration,
            _num(it.get("created_at"), now),
            _num(it.get("activated_at")),
            _num(it.get("expires_at")),
            str(hwid)[:200] if hwid else None,
            1 if it.get("revoked") else 0,
            _num(it.get("last_seen_at")),
            str(ver)[:40] if ver else None,
        )
        exists = db.execute("SELECT 1 FROM licenses WHERE lkey=?", (key,)).fetchone() is not None
        if exists and not overwrite:
            skipped += 1
            continue
        db.execute(
            "INSERT OR REPLACE INTO licenses (lkey, customer, days, duration, created_at, activated_at,"
            " expires_at, hwid, revoked, last_seen_at, app_version) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            vals,
        )
        if exists:
            updated += 1
        else:
            added += 1
    return dict(added=added, updated=updated, skipped=skipped, invalid=invalid)


@app.post("/api/admin/keys/import")
@admin_required
def admin_import_keys():
    """Nạp lại danh sách key từ file sao lưu.
    mode = "skip" (mặc định): chỉ thêm key chưa có, không đụng key đang có.
    mode = "overwrite": key trùng sẽ bị ghi đè bằng dữ liệu trong file."""
    data = request.get_json(silent=True) or {}
    items = data.get("keys")
    if not isinstance(items, list):
        return jsonify(error="bad_format", message="File sao lưu không đúng định dạng."), 400
    if len(items) > 50000:
        return jsonify(error="too_many", message="File có quá nhiều key (tối đa 50.000)."), 400
    db = get_db()
    res = import_keys(db, items, overwrite=data.get("mode") == "overwrite")
    db.commit()
    return jsonify(ok=True, **res)


@app.post("/api/admin/keys/<key>/revoke")
@admin_required
def admin_revoke(key):
    db = get_db()
    cur = db.execute("UPDATE licenses SET revoked=1 WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/unrevoke")
@admin_required
def admin_unrevoke(key):
    db = get_db()
    cur = db.execute("UPDATE licenses SET revoked=0 WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/extend")
@admin_required
def admin_extend(key):
    """Cộng (hoặc trừ, nếu số âm) thời gian theo ngày/giờ/phút/giây. Key chưa kích hoạt thì đổi
    thời hạn gốc; đã kích hoạt thì dời ngày hết hạn (key đã hết hạn thì cộng tính từ bây giờ)."""
    data = request.get_json(silent=True) or {}
    add = read_duration(data)
    if add is None:
        return jsonify(error="bad_number", message="Thời gian phải là số nguyên."), 400
    if add == 0 or abs(add) > MAX_DURATION:
        return jsonify(error="duration_out_of_range", message="Thời gian phải khác 0 và không quá 3650 ngày."), 400
    db = get_db()
    row = db.execute("SELECT * FROM licenses WHERE lkey=?", (key.upper(),)).fetchone()
    if row is None:
        return jsonify(error="not_found"), 404
    if row["activated_at"] is None:
        new_total = row_duration(row) + add
        if not 1 <= new_total <= MAX_DURATION:
            return jsonify(error="duration_out_of_range", message="Thời hạn sau khi chỉnh phải từ 1 giây đến 3650 ngày."), 400
        db.execute(
            "UPDATE licenses SET duration=?, days=? WHERE lkey=?",
            (new_total, max(1, -(-new_total // 86400)), key.upper()),
        )
    else:
        base = row["expires_at"] if row["expires_at"] else time.time()
        if add > 0:
            base = max(base, time.time())
        db.execute("UPDATE licenses SET expires_at=? WHERE lkey=?", (base + add, key.upper()))
    db.commit()
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/reset-hwid")
@admin_required
def admin_reset_hwid(key):
    """Cho phép khách kích hoạt lại trên máy mới (ví dụ đổi máy tính)."""
    db = get_db()
    cur = db.execute("UPDATE licenses SET hwid=NULL WHERE lkey=?", (key.upper(),))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


@app.post("/api/admin/keys/<key>/customer")
@admin_required
def admin_set_customer(key):
    data = request.get_json(silent=True) or {}
    customer = (data.get("customer") or "").strip()[:120]
    db = get_db()
    cur = db.execute("UPDATE licenses SET customer=? WHERE lkey=?", (customer, key.upper()))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(error="not_found"), 404
    return jsonify(ok=True)


# ----------------------------------------------------------- admin: releases
@app.get("/api/admin/releases")
@admin_required
def admin_list_releases():
    rows = get_db().execute("SELECT * FROM releases").fetchall()
    rows = sorted(rows, key=lambda r: (vkey(r["version"]), r["created_at"]), reverse=True)
    return jsonify([release_to_dict(r) for r in rows])


def create_release(db, save_fn, filename, version, notes, mandatory):
    """Lưu file + ghi 1 bản phát hành. save_fn(path) ghi nội dung file ra path.
    Trả về (dict_kết_quả, None) hoặc (None, (response, code))."""
    if db.execute("SELECT 1 FROM releases WHERE version=?", (version,)).fetchone():
        return None, (jsonify(error="version_exists", message=f"Phiên bản {version} đã có rồi."), 409)
    safe = secure_filename(filename) or "update.bin"
    stored = f"{int(time.time())}_{uuid.uuid4().hex[:8]}_{safe}"
    path = os.path.join(RELEASES_DIR, stored)
    save_fn(path)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    size = os.path.getsize(path)
    if size == 0:
        os.remove(path)
        return None, (jsonify(error="empty_file"), 400)
    cur = db.execute(
        "INSERT INTO releases (version, filename, stored_name, size, sha256, notes, mandatory, published, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
        (version, safe, stored, size, h.hexdigest(), notes, mandatory, time.time()),
    )
    db.commit()
    return dict(id=cur.lastrowid, version=version, size=size, sha256=h.hexdigest()), None


@app.post("/api/admin/releases")
@admin_required
def admin_upload_release():
    f = request.files.get("file")
    version = (request.form.get("version") or "").strip()
    notes = (request.form.get("notes") or "").strip()[:2000]
    mandatory = 1 if request.form.get("mandatory") in ("1", "true", "on") else 0
    if f is None or not f.filename:
        return jsonify(error="no_file"), 400
    if not vkey(version) or len(version) > 32:
        return jsonify(error="bad_version", message="Phiên bản phải có dạng số, ví dụ 1.0.1"), 400
    res, err = create_release(get_db(), f.save, f.filename, version, notes, mandatory)
    if err:
        return err
    return jsonify(ok=True, version=res["version"], size=res["size"], sha256=res["sha256"])


@app.post("/api/admin/releases/<int:rid>")
@admin_required
def admin_edit_release(rid):
    """Sửa ghi chú / bật-tắt 'bắt buộc' / ẩn-hiện một bản phát hành."""
    data = request.get_json(silent=True) or {}
    db = get_db()
    row = db.execute("SELECT * FROM releases WHERE id=?", (rid,)).fetchone()
    if row is None:
        return jsonify(error="not_found"), 404
    published = int(bool(data["published"])) if "published" in data else row["published"]
    mandatory = int(bool(data["mandatory"])) if "mandatory" in data else row["mandatory"]
    notes = (data.get("notes") or "").strip()[:2000] if "notes" in data else row["notes"]
    db.execute(
        "UPDATE releases SET published=?, mandatory=?, notes=? WHERE id=?",
        (published, mandatory, notes, rid),
    )
    db.commit()
    return jsonify(ok=True)


@app.delete("/api/admin/releases/<int:rid>")
@admin_required
def admin_delete_release(rid):
    db = get_db()
    row = db.execute("SELECT * FROM releases WHERE id=?", (rid,)).fetchone()
    if row is None:
        return jsonify(error="not_found"), 404
    db.execute("DELETE FROM releases WHERE id=?", (rid,))
    db.commit()
    try:
        os.remove(os.path.join(RELEASES_DIR, row["stored_name"]))
    except OSError:
        pass
    return jsonify(ok=True)


# ------------------------------------------------- auto build (.py -> .exe)
def build_to_dict(row):
    d = dict(row)
    d.pop("source_name", None)
    d.pop("job_id", None)
    return d


def source_path(row):
    return os.path.join(BUILDS_DIR, row["source_name"]) if row["source_name"] else None


def drop_source(row):
    p = source_path(row)
    if p:
        try:
            os.remove(p)
        except OSError:
            pass


def server_base_url():
    return PUBLIC_URL or request.url_root.rstrip("/")


def dispatch_build(job_id, version, base_url):
    """Nhờ GitHub Actions chạy workflow build. Trả về None nếu OK, hoặc chuỗi lỗi."""
    url = f"https://api.github.com/repos/{GH_REPO}/actions/workflows/{GH_WORKFLOW}/dispatches"
    body = json.dumps(
        {"ref": GH_REF, "inputs": {"job_id": job_id, "version": version, "server_url": base_url}}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {GH_TOKEN}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "fc-license-server",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=25):
            return None
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        hint = ""
        if e.code in (401, 403):
            hint = " (kiểm tra GH_TOKEN còn hạn và có quyền Actions: Read and write)"
        elif e.code == 404:
            hint = " (kiểm tra GH_REPO, GH_WORKFLOW và file workflow đã nằm trên nhánh GH_REF)"
        elif e.code == 422:
            hint = " (nhánh GH_REF không tồn tại hoặc workflow thiếu khai báo workflow_dispatch)"
        return f"GitHub trả lỗi {e.code}{hint}: {detail}"
    except Exception as e:  # mạng lỗi, timeout...
        return f"Không gọi được GitHub: {e}"


def check_source(data):
    """Kiểm tra file .py trước khi tốn phút build. Trả về chuỗi lỗi hoặc None."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "File .py phải lưu dạng UTF-8."
    try:
        ast.parse(text)
    except SyntaxError as e:
        return f"File .py có lỗi cú pháp ở dòng {e.lineno}: {e.msg}"
    # Chặn nhầm file chưa vá license -> build ra .exe không cần key.
    if "import license_client" not in text or "license_client.check_license" not in text:
        return (
            "File .py chưa có đoạn kiểm tra key (import license_client và license_client.check_license()). "
            "Dùng file đã vá sẵn trong patched_app/ làm gốc."
        )
    return None


@app.post("/api/admin/builds")
@admin_required
def admin_create_build():
    if not BUILD_ENABLED:
        return (
            jsonify(
                error="build_disabled",
                message="Chưa bật tự build: server thiếu biến GH_TOKEN / GH_REPO / BUILD_SECRET "
                "(xem HUONG_DAN_BUILD_TU_DONG.md).",
            ),
            503,
        )
    f = request.files.get("file")
    version = (request.form.get("version") or "").strip()
    notes = (request.form.get("notes") or "").strip()[:2000]
    mandatory = 1 if request.form.get("mandatory") in ("1", "true", "on") else 0
    if f is None or not f.filename:
        return jsonify(error="no_file"), 400
    if not f.filename.lower().endswith(".py"):
        return jsonify(error="not_py", message="Chỉ nhận file .py để tự build."), 400
    if not vkey(version) or len(version) > 32:
        return jsonify(error="bad_version", message="Phiên bản phải có dạng số, ví dụ 1.0.1"), 400

    data = f.read(MAX_PY_MB * 1024 * 1024 + 1)
    if not data:
        return jsonify(error="empty_file", message="File rỗng."), 400
    if len(data) > MAX_PY_MB * 1024 * 1024:
        return jsonify(error="too_large", message=f"File .py vượt quá {MAX_PY_MB} MB."), 413
    problem = check_source(data)
    if problem:
        return jsonify(error="bad_source", message=problem), 400

    db = get_db()
    if db.execute("SELECT 1 FROM releases WHERE version=?", (version,)).fetchone():
        return jsonify(error="version_exists", message=f"Phiên bản {version} đã được phát hành rồi."), 409
    if db.execute(
        "SELECT 1 FROM builds WHERE version=? AND status IN ('queued','building')", (version,)
    ).fetchone():
        return jsonify(error="build_running", message=f"Đang build phiên bản {version} rồi, chờ nó xong đã."), 409
    top = max((vkey(r["version"]) for r in db.execute("SELECT version FROM releases").fetchall()), default=())
    if top and vkey(version) <= top:
        return (
            jsonify(
                error="version_too_low",
                message="Số phiên bản phải lớn hơn bản đã phát hành mới nhất, nếu không khách sẽ không thấy cập nhật.",
            ),
            400,
        )

    job_id = secrets.token_urlsafe(24)
    src_name = f"{int(time.time())}_{uuid.uuid4().hex[:8]}.py"
    with open(os.path.join(BUILDS_DIR, src_name), "wb") as fh:
        fh.write(data)
    now = time.time()
    cur = db.execute(
        "INSERT INTO builds (job_id, version, notes, mandatory, filename, source_name, status, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?)",
        (job_id, version, notes, mandatory, secure_filename(f.filename) or "FCAETool.py", src_name, now, now),
    )
    db.commit()
    bid = cur.lastrowid

    err = dispatch_build(job_id, version, server_base_url())
    if err:
        row = db.execute("SELECT * FROM builds WHERE id=?", (bid,)).fetchone()
        drop_source(row)
        db.execute("DELETE FROM builds WHERE id=?", (bid,))
        db.commit()
        return jsonify(error="dispatch_failed", message=err), 502
    return jsonify(ok=True, id=bid, version=version)


@app.get("/api/admin/builds")
@admin_required
def admin_list_builds():
    db = get_db()
    now = time.time()
    # Build kẹt quá lâu (workflow bị huỷ/không chạy) -> đánh dấu lỗi để khỏi chờ mãi.
    stale = db.execute(
        "SELECT * FROM builds WHERE status IN ('queued','building') AND updated_at < ?", (now - BUILD_TIMEOUT,)
    ).fetchall()
    for r in stale:
        db.execute(
            "UPDATE builds SET status='failed', message=?, updated_at=? WHERE id=?",
            ("Quá thời gian chờ, GitHub không báo kết quả về.", now, r["id"]),
        )
    if stale:
        db.commit()
    rows = db.execute("SELECT * FROM builds ORDER BY id DESC LIMIT 30").fetchall()
    return jsonify([build_to_dict(r) for r in rows])


@app.post("/api/admin/builds/<int:bid>/retry")
@admin_required
def admin_retry_build(bid):
    if not BUILD_ENABLED:
        return jsonify(error="build_disabled", message="Chưa bật tự build."), 503
    db = get_db()
    row = db.execute("SELECT * FROM builds WHERE id=?", (bid,)).fetchone()
    if row is None:
        return jsonify(error="not_found"), 404
    if row["status"] != "failed":
        return jsonify(error="not_failed", message="Chỉ build lỗi mới chạy lại được."), 400
    p = source_path(row)
    if not p or not os.path.isfile(p):
        return jsonify(error="source_missing", message="File .py đã bị xoá, hãy tải lên lại."), 410
    if db.execute("SELECT 1 FROM releases WHERE version=?", (row["version"],)).fetchone():
        return jsonify(error="version_exists", message=f"Phiên bản {row['version']} đã được phát hành rồi."), 409
    now = time.time()
    db.execute(
        "UPDATE builds SET status='queued', message=NULL, log_url=NULL, updated_at=? WHERE id=?", (now, bid)
    )
    db.commit()
    err = dispatch_build(row["job_id"], row["version"], server_base_url())
    if err:
        db.execute("UPDATE builds SET status='failed', message=?, updated_at=? WHERE id=?", (err, time.time(), bid))
        db.commit()
        return jsonify(error="dispatch_failed", message=err), 502
    return jsonify(ok=True)


@app.delete("/api/admin/builds/<int:bid>")
@admin_required
def admin_delete_build(bid):
    db = get_db()
    row = db.execute("SELECT * FROM builds WHERE id=?", (bid,)).fetchone()
    if row is None:
        return jsonify(error="not_found"), 404
    drop_source(row)
    db.execute("DELETE FROM builds WHERE id=?", (bid,))
    db.commit()
    return jsonify(ok=True)


def build_worker_required(fn):
    """Chỉ GitHub Actions (biết BUILD_SECRET + job_id) được gọi các endpoint /api/build/*."""

    @wraps(fn)
    def wrapper(job_id, *args, **kwargs):
        if not BUILD_ENABLED:
            return jsonify(error="build_disabled"), 503
        ip = request.remote_addr or "?"
        now = time.time()
        recent = [t for t in _fails.get("w" + ip, []) if now - t < 300]
        _fails["w" + ip] = recent
        if len(recent) >= 20:
            return jsonify(error="too_many_attempts"), 429
        secret = request.headers.get("X-Build-Secret", "")
        if not secrets.compare_digest(secret.encode("utf-8"), BUILD_SECRET.encode("utf-8")):
            recent.append(now)
            return jsonify(error="unauthorized"), 401
        row = get_db().execute("SELECT * FROM builds WHERE job_id=?", (job_id,)).fetchone()
        if row is None:
            return jsonify(error="job_not_found"), 404
        g.build = row
        return fn(job_id, *args, **kwargs)

    return wrapper


@app.get("/api/build/<job_id>/source")
@build_worker_required
def build_source(job_id):
    row = g.build
    p = source_path(row)
    if row["status"] not in ("queued", "building") or not p or not os.path.isfile(p):
        return jsonify(error="gone"), 410
    return send_file(p, as_attachment=True, download_name="FCAETool.py", mimetype="text/x-python")


@app.post("/api/build/<job_id>/status")
@build_worker_required
def build_status(job_id):
    row = g.build
    data = request.form if request.form else (request.get_json(silent=True) or {})
    status = (data.get("status") or "").strip()
    if status not in ("building", "failed"):
        return jsonify(error="bad_status"), 400
    if row["status"] == "done":
        return jsonify(ok=True)
    message = (data.get("message") or "").strip()[:500] or None
    log_url = (data.get("log_url") or "").strip()[:500] or row["log_url"]
    if log_url and not log_url.startswith("https://github.com/"):
        log_url = row["log_url"]
    db = get_db()
    db.execute(
        "UPDATE builds SET status=?, message=?, log_url=?, updated_at=? WHERE id=?",
        (status, message, log_url, time.time(), row["id"]),
    )
    db.commit()
    return jsonify(ok=True)


@app.post("/api/build/<job_id>/result")
@build_worker_required
def build_result(job_id):
    row = g.build
    if row["status"] == "done":  # GitHub gửi lại sau khi mất mạng giữa chừng
        return jsonify(ok=True, already=True)
    f = request.files.get("file")
    if f is None:
        return jsonify(error="no_file"), 400
    db = get_db()
    res, err = create_release(db, f.save, f"FCAETool_{row['version']}.exe", row["version"], row["notes"] or "", row["mandatory"])
    if err:
        resp, code = err
        msg = (resp.get_json() or {}).get("message") or "Không đăng được bản phát hành."
        db.execute(
            "UPDATE builds SET status='failed', message=?, updated_at=? WHERE id=?", (msg, time.time(), row["id"])
        )
        db.commit()
        return err
    db.execute(
        "UPDATE builds SET status='done', message=NULL, release_id=?, updated_at=? WHERE id=?",
        (res["id"], time.time(), row["id"]),
    )
    db.commit()
    drop_source(row)
    return jsonify(ok=True, version=res["version"])


# ------------------------------------------------------------------ pages
@app.get("/admin")
@app.get("/admin/")
def admin_page():
    resp = send_from_directory(HERE, "admin.html")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
def health():
    return jsonify(ok=True, service="fc-autobuy-license-server")


@app.errorhandler(413)
def too_large(_):
    return jsonify(error="too_large", message=f"File vượt quá {MAX_UPLOAD_MB} MB."), 413



# =================================================== tự sao lưu key lên GitHub
import base64
import threading
import urllib.parse

_bk = {
    "ok_at": None, "err": None, "err_at": None, "count": None,
    "last_hash": None, "sha": None,
    "blocked": False,       # True = chưa nạp lại được bản sao lưu lúc khởi động -> KHÔNG được đẩy đè lên GitHub
    "dirty": False,         # có thay đổi chưa đẩy lên
    "restored_at": None, "restored_count": None,
}
_bk_lock = threading.Lock()
_bk_wake = threading.Event()
_bk_started = False


def _bk_log(msg):
    print(f"[backup] {msg}", flush=True)


def _bk_set_error(msg):
    with _bk_lock:
        _bk["err"], _bk["err_at"] = msg, time.time()
    _bk_log("LỖI: " + msg)


def gh_backup_request(method, path, body=None, raw=False):
    """Gọi GitHub API cho repo sao lưu. Trả (mã HTTP, dữ liệu). Mã 0 = lỗi mạng. Không raise."""
    headers = {
        "Authorization": f"Bearer {BACKUP_TOKEN}",
        "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "fc-license-server",
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request("https://api.github.com" + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            payload = r.read()
            return r.status, (payload if raw else json.loads(payload.decode("utf-8") or "null"))
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:300]
    except Exception as e:
        return 0, str(e)


def _bk_file_url():
    url = f"/repos/{BACKUP_REPO}/contents/{urllib.parse.quote(BACKUP_PATH)}"
    return url + (f"?ref={urllib.parse.quote(BACKUP_BRANCH)}" if BACKUP_BRANCH else "")


def _bk_err_text(status, detail):
    hint = ""
    if status in (401, 403):
        hint = " (kiểm tra BACKUP_TOKEN còn hạn và có quyền Contents: Read and write trên repo sao lưu)"
    elif status == 404:
        hint = " (kiểm tra BACKUP_REPO / BACKUP_BRANCH và token đã được cấp quyền cho repo đó)"
    elif status == 0:
        hint = " (không kết nối được GitHub)"
    return f"GitHub trả lỗi {status}{hint}: {detail}"


def backup_snapshot():
    """Chụp toàn bộ bảng licenses -> (nội dung file JSON, số key). Mỗi key một dòng cho dễ xem lịch sử trên GitHub."""
    conn = sqlite3.connect(APP_DB)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM licenses ORDER BY created_at, lkey").fetchall()
    finally:
        conn.close()
    lines = ",\n".join("  " + json.dumps({c: r[c] for c in BACKUP_COLS}, ensure_ascii=False) for r in rows)
    text = '{\n "format": "fc-keys-backup",\n "version": 1,\n "keys": [\n' + lines + "\n ]\n}\n"
    return text, len(rows)


def _bk_push(text):
    """Đẩy file lên GitHub. Trả None nếu OK (hoặc không có gì đổi), ngược lại trả chuỗi lỗi."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if digest == _bk["last_hash"]:
        return None
    content = base64.b64encode(text.encode("utf-8")).decode("ascii")
    for _ in range(3):
        if _bk["sha"] is None:  # chưa biết sha của file hiện có trên GitHub
            st, d = gh_backup_request("GET", _bk_file_url())
            if st == 200 and isinstance(d, dict):
                _bk["sha"] = d.get("sha")
            elif st != 404:
                return _bk_err_text(st, d)
        body = {"message": "backup keys " + time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()) + " UTC",
                "content": content}
        if _bk["sha"]:
            body["sha"] = _bk["sha"]
        if BACKUP_BRANCH:
            body["branch"] = BACKUP_BRANCH
        st, d = gh_backup_request("PUT", f"/repos/{BACKUP_REPO}/contents/{urllib.parse.quote(BACKUP_PATH)}", body)
        if st in (200, 201) and isinstance(d, dict):
            _bk["sha"] = (d.get("content") or {}).get("sha")
            _bk["last_hash"] = digest
            return None
        if st in (409, 422):  # sha lệch (có nơi khác vừa ghi) -> lấy lại sha rồi thử lại
            _bk["sha"] = None
            continue
        return _bk_err_text(st, d)
    return "Đẩy lên GitHub bị xung đột nhiều lần liên tiếp."


def _bk_fetch():
    """Đọc file sao lưu trên GitHub. Trả (danh_sách_key, None) hoặc (None, chuỗi lỗi).
    Chưa có file sao lưu nhưng repo truy cập được -> ([], None)."""
    st, d = gh_backup_request("GET", _bk_file_url(), raw=True)
    if st == 404:
        st2, d2 = gh_backup_request("GET", f"/repos/{BACKUP_REPO}")
        if st2 == 200:
            return [], None  # repo ổn, chỉ là chưa có bản sao lưu nào
        return None, _bk_err_text(st2 if st2 else 404, d2)
    if st != 200:
        return None, _bk_err_text(st, d)
    try:
        j = json.loads(d.decode("utf-8"))
        items = j["keys"] if isinstance(j, dict) else j
        if not isinstance(items, list):
            raise ValueError
    except Exception:
        return None, "File sao lưu trên GitHub bị hỏng hoặc sai định dạng."
    return items, None


def _bk_try_restore():
    """Nạp các key có trong bản sao lưu mà DB đang thiếu. True nếu xong (kể cả chưa có bản sao lưu)."""
    items, err = _bk_fetch()
    if err:
        _bk_set_error("Chưa nạp lại được bản sao lưu: " + err)
        return False
    if items:
        conn = sqlite3.connect(APP_DB)
        try:
            res = import_keys(conn, items, overwrite=False)
            conn.commit()
        finally:
            conn.close()
        with _bk_lock:
            _bk["restored_at"], _bk["restored_count"] = time.time(), res["added"]
        _bk_log(f"đã nạp lại {res['added']} key từ GitHub")
    with _bk_lock:
        _bk["blocked"] = False
        _bk["err"] = None
    return True


def _bk_worker():
    while True:
        _bk_wake.wait(timeout=60)  # tỉnh dậy mỗi 60 giây để thử lại nếu đang lỗi
        if not (_bk_wake.is_set() or _bk["dirty"] or _bk["blocked"]):
            continue
        time.sleep(BACKUP_DELAY)   # gom các thay đổi liên tiếp thành một lần đẩy
        _bk_wake.clear()
        try:
            if _bk["blocked"]:
                if not _bk_try_restore():
                    continue
                _bk["dirty"] = True  # đã trộn xong -> đẩy trạng thái hiện tại lên
            if _bk["dirty"]:
                _bk["dirty"] = False
                text, n = backup_snapshot()
                err = _bk_push(text)
                if err:
                    _bk["dirty"] = True
                    _bk_set_error(err)
                else:
                    with _bk_lock:
                        _bk["ok_at"], _bk["err"], _bk["count"] = time.time(), None, n
                    _bk_log(f"đã sao lưu {n} key")
        except Exception as e:  # không để luồng chết
            _bk["dirty"] = True
            _bk_set_error(f"Lỗi không mong đợi: {e}")


def request_backup():
    if not BACKUP_ENABLED:
        return
    _bk["dirty"] = True
    _bk_wake.set()


@app.after_request
def _backup_hook(resp):
    """Sau mỗi thao tác làm đổi danh sách key (tạo/khoá/mở/xoá/gia hạn/gỡ máy/đổi tên/nhập) hoặc khi
    khách kích hoạt lần đầu thì lên lịch sao lưu. Chỉ đọc (GET) và 'online lần cuối' thì không."""
    try:
        if BACKUP_ENABLED and resp.status_code < 400:
            if getattr(g, "backup_needed", False) or (
                request.method in ("POST", "DELETE", "PUT") and request.path.startswith("/api/admin/keys")
            ):
                request_backup()
    except Exception:
        pass
    return resp


def backup_startup():
    """Chạy một lần lúc khởi động: nếu DB trống (Render vừa xoá ổ đĩa) thì nạp lại key từ GitHub trước khi nhận khách."""
    global _bk_started
    if not BACKUP_ENABLED or _bk_started:
        return
    _bk_started = True
    conn = sqlite3.connect(APP_DB)
    try:
        empty = conn.execute("SELECT COUNT(*) FROM licenses").fetchone()[0] == 0
    finally:
        conn.close()
    if empty:
        _bk["blocked"] = True  # chặn đẩy đè cho tới khi đọc được bản sao lưu
        if _bk_try_restore():
            _bk["dirty"] = True  # nạp xong thì chụp lại trạng thái hiện tại
    threading.Thread(target=_bk_worker, name="key-backup", daemon=True).start()
    if _bk["dirty"]:
        _bk_wake.set()


@app.get("/api/admin/backup/status")
@admin_required
def admin_backup_status():
    with _bk_lock:
        return jsonify(
            enabled=BACKUP_ENABLED, repo=BACKUP_REPO if BACKUP_ENABLED else "",
            ok_at=_bk["ok_at"], error=_bk["err"], error_at=_bk["err_at"], count=_bk["count"],
            pending=bool(_bk["dirty"]), blocked=bool(_bk["blocked"]),
            restored_at=_bk["restored_at"], restored_count=_bk["restored_count"],
        )


@app.post("/api/admin/backup/now")
@admin_required
def admin_backup_now():
    if not BACKUP_ENABLED:
        return jsonify(error="backup_disabled", message="Server chưa đặt BACKUP_REPO / BACKUP_TOKEN."), 400
    request_backup()
    return jsonify(ok=True)


init_db()
backup_startup()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
