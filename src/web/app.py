import hmac
import io
import os
import secrets
import sqlite3
import tempfile
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.datastructures import FileStorage
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.utils import secure_filename

from src.config import (
    DATA_DIR,
    DEMO_MODE,
    DUMMY_DIR,
    MAX_FILE_SIZE,
    SECRET_KEY,
    ensure_directories,
    resolve_safe_path,
)
from src.core.audit import create_system_backup_zip, export_audit_logs_csv, log_action
from src.core.crypto import decrypt_document, encrypt_document, seal_path_for
from src.core.hasher import (
    register_document,
    review_document,
    scan_all_documents_integrity,
    store_document_file,
    validate_pdf_stream,
    verify_document_integrity,
)
from src.core.rbac import (
    authenticate_user,
    change_password,
    create_user,
    has_permission,
    is_account_locked,
    list_users,
)
from src.core.timefmt import to_local_time
from src.database.connection import db_session
from tests.generate_dummy import create_custom_pdf, create_verification_certificate_pdf

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.add_template_filter(to_local_time, "localtime")
app.config.update(
    MAX_CONTENT_LENGTH=MAX_FILE_SIZE,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    CSRF_ENABLED=True,
)

ROLE_LABELS = {"admin": "Admin", "operator": "Operator", "staf": "Staf", "auditor": "Auditor"}
LOG_LIMIT = 30
MAX_FILE_MB = MAX_FILE_SIZE // (1024 * 1024)

# Hasil batch scan bisa memuat ratusan baris (terlalu besar untuk cookie session), jadi disimpan
# sebentar di memori proses ini dan session hanya memegang kuncinya. Cukup untuk aplikasi lokal satu proses.
_SCAN_RESULTS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
_SCAN_RESULTS_MAX = 50


# ---------------------------------------------------------------------------
# Utilitas umum
# ---------------------------------------------------------------------------
def _csrf_token() -> str:
    """Token anti-CSRF per sesi, disisipkan di setiap form POST."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals.update(
    csrf_token=_csrf_token,
    role_label=lambda role: ROLE_LABELS.get(role, role),
    max_file_mb=MAX_FILE_MB,
    max_file_bytes=MAX_FILE_SIZE,
    log_limit=LOG_LIMIT,
)


def _home() -> str:
    return url_for("dashboard") if "user_id" in session else url_for("login")


@app.before_request
def _check_csrf() -> Any:
    """Menolak POST tanpa token CSRF yang cocok (melindungi dari form palsu di situs lain)."""
    if request.method != "POST" or not app.config.get("CSRF_ENABLED", True):
        return None
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not (sent and expected and hmac.compare_digest(sent, expected)):
        flash("Formulir kedaluwarsa atau tidak sah. Silakan ulangi langkah tadi.", "warning")
        return redirect(_home())
    return None


@app.errorhandler(RequestEntityTooLarge)
def _too_large(_: RequestEntityTooLarge) -> Any:
    flash(f"File terlalu besar. Ukuran maksimum {MAX_FILE_MB} MB.", "danger")
    return redirect(_home())


@app.errorhandler(HTTPException)
def _http_error(exc: HTTPException) -> Any:
    if exc.code is not None and exc.code < 400:  # mis. redirect routing (308): bukan error
        return exc
    messages = {
        404: ("Halaman tidak ditemukan", "Alamat yang Anda buka tidak ada. Mungkin tautannya salah ketik."),
        405: ("Aksi tidak bisa dilakukan", "Halaman ini tidak bisa dibuka langsung. Gunakan tombol di dashboard."),
    }
    title, text = messages.get(exc.code or 500, ("Terjadi kesalahan", "Permintaan tidak bisa diproses. Silakan coba lagi."))
    return render_template("error.html", code=exc.code, title=title, text=text, home=_home()), exc.code


@app.errorhandler(Exception)
def _server_error(exc: Exception) -> Any:
    if isinstance(exc, HTTPException):
        return _http_error(exc)
    app.logger.exception("Kesalahan tak terduga: %s", exc)
    return (
        render_template(
            "error.html",
            code=500,
            title="Terjadi kesalahan di server",
            text="Permintaan gagal diproses. Data Anda tidak berubah. Coba lagi, dan hubungi Admin bila terus terjadi.",
            home=_home(),
        ),
        500,
    )


def _flash_redirect(msg: str, category: str = "danger", anchor: str = "") -> Any:
    """Menampilkan pesan flash dan mengarahkan ulang ke dashboard."""
    flash(msg, category)
    return redirect(url_for("dashboard") + (f"#{anchor}" if anchor else ""))


def _attachment_response(data: bytes | str, mimetype: str, filename: str) -> Response:
    """Membuat HTTP Response unduhan lampiran."""
    return Response(
        data,
        mimetype=mimetype,
        headers={"Content-Disposition": f'attachment; filename="{secure_filename(filename) or "unduhan"}"'},
    )


def login_required(f: Callable[..., Any]) -> Callable[..., Any]:
    """Memastikan sesi pengguna sudah terautentikasi."""
    @wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return f(*args, **kwargs) if "user_id" in session else redirect(url_for("login"))
    return wrapper


def require_perm(*perms: str, action: str, denied_msg: str) -> Callable[..., Any]:
    """Membatasi izin RBAC dan mencatat pelanggaran akses (ACCESS_DENIED)."""
    def decorator(f: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(f)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not any(has_permission(session["role"], p) for p in perms):
                log_action(
                    session["user_id"],
                    action,
                    "ACCESS_DENIED",
                    doc_id=kwargs.get("doc_id"),
                    details=f"Role '{session['role']}' mencoba aksi '{action}' tanpa izin",
                )
                return _flash_redirect(f"Akses Ditolak: {denied_msg}")
            return f(*args, **kwargs)
        return wrapper
    return decorator


@contextmanager
def _saved_temp_upload(file_storage: FileStorage, prefix: str) -> Iterator[Path]:
    """Memvalidasi PDF & ukuran file, menyimpan sementara di data/, lalu menghapusnya."""
    ensure_directories()
    validate_pdf_stream(file_storage.stream, max_size=MAX_FILE_SIZE)
    clean_name = secure_filename(Path(file_storage.filename or "dokumen.pdf").name) or "dokumen.pdf"
    temp_path = resolve_safe_path(f"{prefix}_{os.getpid()}_{clean_name}", target_dir=DATA_DIR, root_dir=DATA_DIR)
    file_storage.save(temp_path)
    try:
        yield temp_path
    finally:
        temp_path.unlink(missing_ok=True)


def _verify_result_from_proof(proof: dict[str, Any]) -> dict[str, Any] | None:
    """Menyusun ulang hasil verifikasi dari bukti di session (setelah redirect) dan data dokumen di DB."""
    with db_session() as conn:
        doc = conn.execute(
            "SELECT doc_id, doc_name, version, sha256_hash FROM documents WHERE doc_id = ?", (proof.get("doc_id"),)
        ).fetchone()
    if not doc:
        return None
    is_valid = proof["current_hash"] == doc["sha256_hash"]
    return {
        "doc_id": doc["doc_id"],
        "doc_name": doc["doc_name"],
        "version": doc["version"],
        "is_valid": is_valid,
        "status": "VALID" if is_valid else "MODIFIED",
        "expected_hash": doc["sha256_hash"],
        "current_hash": proof["current_hash"],
    }


def _render_dashboard(verify_result: Any = None, scan_result: Any = None) -> str:
    """Merender halaman dashboard dengan data dokumen, log, dan pengguna sesuai role."""
    role = session["role"]
    with db_session() as conn:
        docs = conn.execute(
            "SELECT d.*, u.username AS uploader, ap.username AS approver FROM documents d "
            "JOIN users u ON d.uploaded_by = u.user_id "
            "LEFT JOIN users ap ON d.approved_by = ap.user_id ORDER BY d.doc_id DESC"
        ).fetchall()
        logs = (
            conn.execute(
                "SELECT a.*, COALESCE(u.username, 'UNKNOWN') AS actor FROM audit_logs a "
                "LEFT JOIN users u ON a.user_id = u.user_id ORDER BY a.log_id DESC LIMIT ?",
                (LOG_LIMIT,),
            ).fetchall()
            if has_permission(role, "VIEW_LOGS")
            else []
        )
    users = list_users() if has_permission(role, "MANAGE_USERS") else []
    pending_count = sum(1 for d in docs if d["approval_status"] == "PENDING")
    return render_template(
        "dashboard.html",
        docs=docs,
        logs=logs,
        users=users,
        verify_result=verify_result,
        scan_result=scan_result,
        pending_count=pending_count,
        can=lambda perm: has_permission(role, perm),
        demo_mode=DEMO_MODE,
    )


def _resolve_encrypted_seal(doc_id: int) -> tuple[Any, Path] | None:
    """Mengambil metadata dokumen terenkripsi beserta lokasi fisik file .seal."""
    with db_session() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
    if not doc or not doc["is_encrypted"]:
        flash("Dokumen ini belum dikunci, jadi tidak ada file .seal untuknya.", "warning")
        return None

    seal_path = seal_path_for(doc)
    if not seal_path.exists():
        flash("File terkunci (.seal) untuk dokumen ini tidak ditemukan di server. Hubungi Admin.", "danger")
        return None
    return doc, seal_path


# ---------------------------------------------------------------------------
# Sesi
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if user := authenticate_user(username, password):
            # Sesi lama dibersihkan agar data akun sebelumnya (mis. bukti verifikasi) tidak terbawa.
            session.clear()
            session.update(user_id=user["user_id"], username=user["username"], role=user["role"])
            flash(f"Selamat datang, {user['username']}. Anda masuk sebagai {ROLE_LABELS.get(user['role'], user['role'])}.", "success")
            return redirect(url_for("dashboard"))

        if is_account_locked(username):
            flash("Akun dikunci sementara karena terlalu banyak percobaan login yang gagal. Coba lagi dalam 15 menit.", "warning")
        else:
            flash("Username atau password salah.", "danger")
    return render_template("login.html", show_demo_accounts=DEMO_MODE)


@app.route("/logout")
def logout() -> Any:
    if uid := session.get("user_id"):
        log_action(uid, "LOGOUT", "SUCCESS", details=f"User '{session.get('username')}' keluar dari sesi Web UI")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard() -> str:
    verify_result = None
    if session.pop("show_verify", False) and (proof := session.get("verify_proof")):
        verify_result = _verify_result_from_proof(proof)
    scan_result = _SCAN_RESULTS.pop(session.pop("scan_key", ""), None)
    return _render_dashboard(verify_result=verify_result, scan_result=scan_result)


# ---------------------------------------------------------------------------
# Dokumen
# ---------------------------------------------------------------------------
@app.route("/generate-dummy", methods=["POST"])
@require_perm("UPLOAD", action="GENERATE_DUMMY", denied_msg="Role Anda tidak memiliki izin membuat dokumen contoh.")
def generate_dummy_route() -> Any:
    if not DEMO_MODE:
        return _flash_redirect("Fitur Buat PDF Contoh hanya tersedia di mode demo (DOCSEAL_DEMO=1).", "warning")
    doc_name = request.form.get("doc_name", "").strip()
    content = request.form.get("content", "").strip()
    mode = request.form.get("mode", "register")
    if not (doc_name and content):
        return _flash_redirect("Isi nama dan isi dokumen terlebih dahulu.", "warning", "card-generate")

    try:
        pdf_path = create_custom_pdf(filename=doc_name, content=content, output_dir=DUMMY_DIR)
    except ValueError as exc:
        return _flash_redirect(f"PDF contoh gagal dibuat: {exc}", anchor="card-generate")

    log_action(session["user_id"], "GENERATE_DUMMY", "SUCCESS", details=f"Membuat berkas PDF dummy kustom: {pdf_path.name}")
    if mode == "download":
        return send_file(pdf_path, as_attachment=True, download_name=pdf_path.name)

    entity = Path(pdf_path.name).stem or "Dokumen_Dummy"
    res = register_document(pdf_path, entity, session["user_id"])
    if res["status"] == "DUPLICATE":
        return _flash_redirect(res["message"], "warning")
    return _flash_redirect(f"PDF contoh '{pdf_path.name}' dibuat. {res['message']}.", "success", "card-docs")


@app.route("/upload", methods=["POST"])
@require_perm("UPLOAD", action="UPLOAD", denied_msg="Role Anda tidak memiliki izin mendaftarkan dokumen.")
def upload() -> Any:
    doc_name = request.form.get("doc_name", "").strip()
    uploaded = request.files.get("file")
    if not (doc_name and uploaded and uploaded.filename):
        return _flash_redirect("Isi nama dokumen dan pilih file PDF-nya.", "warning", "card-upload")

    try:
        with _saved_temp_upload(uploaded, "temp_upload") as temp_upload:
            res = register_document(temp_upload, doc_name, session["user_id"])
            if res["status"] == "DUPLICATE":
                return _flash_redirect(res["message"], "warning", "card-upload")

            # Nama file diawali doc_id: "Surat Tugas" dan "Surat_Tugas" tidak berbagi satu file fisik.
            store_document_file(temp_upload, res["doc_id"], doc_name, res["version"], target_dir=DUMMY_DIR, move=True)
    except (ValueError, OSError, sqlite3.Error) as exc:
        return _flash_redirect(f"Dokumen tidak didaftarkan. {exc}", anchor="card-upload")

    if res["approval_status"] == "PENDING":
        msg = f"Dokumen '{doc_name}' (v{res['version']}) terkirim dan menunggu persetujuan Admin/Operator (status PENDING)."
    else:
        msg = f"Dokumen '{doc_name}' (v{res['version']}) berhasil didaftarkan dan siap dipakai."
    return _flash_redirect(msg, "success", "card-docs")


@app.route("/documents/<int:doc_id>/review", methods=["POST"])
@require_perm("APPROVE", action="APPROVE", denied_msg="Hanya Admin dan Operator yang dapat menyetujui atau menolak dokumen.")
def review_document_route(doc_id: int) -> Any:
    approve = request.form.get("decision") == "approve"
    try:
        res = review_document(doc_id, approve=approve, reviewer_id=session["user_id"])
        return _flash_redirect(res["message"], "success" if approve else "warning", "card-docs")
    except (ValueError, sqlite3.Error) as exc:
        return _flash_redirect(f"Persetujuan gagal diproses: {exc}", anchor="card-docs")


@app.route("/verify", methods=["POST"])
@require_perm("VERIFY", action="VERIFY", denied_msg="Role Anda tidak diizinkan mengecek dokumen.")
def verify() -> Any:
    doc_id = request.form.get("doc_id", type=int)
    test_file = request.files.get("file")
    if not (doc_id and test_file and test_file.filename):
        return _flash_redirect("Pilih dokumen asli dan file yang ingin dicek.", "warning", "card-verify")

    try:
        with _saved_temp_upload(test_file, "temp_verify") as temp_path:
            result = verify_document_integrity(doc_id, temp_path, session["user_id"])
    except (ValueError, OSError, sqlite3.Error) as exc:
        return _flash_redirect(f"Pengecekan gagal. {exc}", anchor="card-verify")

    # Bukti verifikasi disimpan di session (cookie bertanda tangan) agar Berita Acara hanya bisa dicetak
    # untuk file yang benar-benar diperiksa server. Hasil ditampilkan lewat redirect (pola POST-Redirect-GET),
    # sehingga menekan F5 tidak mengirim ulang file.
    session["verify_proof"] = {"doc_id": result["doc_id"], "current_hash": result["current_hash"]}
    session["show_verify"] = True
    return redirect(url_for("dashboard") + "#hasil")


@app.route("/verify/certificate", methods=["POST"])
@require_perm("VERIFY", action="EXPORT_CERTIFICATE", denied_msg="Role Anda tidak diizinkan mencetak Berita Acara Verifikasi.")
def download_verify_certificate_route() -> Any:
    doc_id = request.form.get("doc_id", type=int)
    proof = session.get("verify_proof") or {}
    if not doc_id or proof.get("doc_id") != doc_id:
        return _flash_redirect(
            "Berita Acara hanya bisa dicetak setelah Anda mengecek file di bagian 'Cek Keaslian Dokumen'.",
            "warning",
            "card-verify",
        )

    with db_session() as conn:
        doc = conn.execute("SELECT approval_status FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
    if not doc or doc["approval_status"] != "APPROVED" or not (payload := _verify_result_from_proof(proof)):
        return _flash_redirect("Dokumen tidak ditemukan atau belum disetujui.")

    with tempfile.TemporaryDirectory() as tmp:
        cert_path = create_verification_certificate_pdf(
            payload,
            inspector_username=session["username"],
            inspector_role=session["role"],
            actor_user_id=session["user_id"],
            output_dir=Path(tmp),
        )
        return _attachment_response(cert_path.read_bytes(), "application/pdf", cert_path.name)


@app.route("/scan", methods=["POST"])
@require_perm("VERIFY", action="BATCH_SCAN", denied_msg="Role Anda tidak diizinkan memindai arsip.")
def scan_all_route() -> Any:
    result = scan_all_documents_integrity(session["user_id"])
    key = secrets.token_urlsafe(16)
    _SCAN_RESULTS[key] = result
    while len(_SCAN_RESULTS) > _SCAN_RESULTS_MAX:
        _SCAN_RESULTS.popitem(last=False)
    session["scan_key"] = key
    return redirect(url_for("dashboard") + "#hasil")


@app.route("/logs/export-csv")
@require_perm("VIEW_LOGS", action="EXPORT_LOGS", denied_msg="Hanya Admin dan Auditor yang dapat mengunduh log aktivitas.")
def export_logs_route() -> Response:
    return _attachment_response(export_audit_logs_csv(session["user_id"]), "text/csv", "DocSeal_Audit_Trail.csv")


@app.route("/encrypt", methods=["POST"])
@require_perm("ENCRYPT", action="ENCRYPT", denied_msg="Role Anda tidak diizinkan mengunci dokumen.")
def encrypt_route() -> Any:
    doc_id = request.form.get("doc_id", type=int)
    passphrase = request.form.get("passphrase", "")
    if not doc_id or len(passphrase) < 4:
        return _flash_redirect("Pilih dokumen dan isi passphrase minimal 4 karakter.", "warning", "card-encrypt")
    if passphrase != request.form.get("passphrase_confirm", ""):
        return _flash_redirect("Passphrase konfirmasi tidak sama. Dokumen tidak dikunci.", "warning", "card-encrypt")

    try:
        encrypt_document(doc_id, passphrase, session["user_id"])
    except (ValueError, OSError, sqlite3.Error) as exc:
        return _flash_redirect(f"Dokumen gagal dikunci. {exc}", anchor="card-encrypt")
    return _flash_redirect(
        "Dokumen berhasil dikunci. Simpan passphrase dengan aman: tanpa passphrase, dokumen tidak bisa dibuka.",
        "success",
        "card-docs",
    )


@app.route("/decrypt", methods=["POST"])
@require_perm("DECRYPT", action="DECRYPT", denied_msg="Role Anda tidak diizinkan membuka dokumen terkunci.")
def decrypt_route() -> Any:
    doc_id = request.form.get("doc_id", type=int)
    passphrase = request.form.get("passphrase", "")
    if not (doc_id and passphrase):
        return _flash_redirect("Pilih dokumen terkunci dan isi passphrase-nya.", "warning", "card-decrypt")
    if not (resolved := _resolve_encrypted_seal(doc_id)):
        return redirect(url_for("dashboard") + "#card-decrypt")

    doc, seal_path = resolved
    ext = Path(doc["file_path"]).suffix or ".pdf"
    download_name = secure_filename(f"Decrypted_{Path(doc['doc_name']).name}_v{doc['version']}{ext}") or f"Decrypted{ext}"
    try:
        # Hasil dekripsi hanya dibuat di folder sementara lalu dikirim dari memori,
        # sehingga salinan polos tidak tertinggal di data/ maupun ikut ke paket backup.
        with tempfile.TemporaryDirectory() as tmp:
            output_path = Path(tmp) / download_name
            decrypt_document(seal_path, passphrase, output_path, session["user_id"], doc_id=doc_id)
            plaintext = output_path.read_bytes()
    except (ValueError, OSError, sqlite3.Error) as exc:
        return _flash_redirect(str(exc), anchor="card-decrypt")
    return send_file(io.BytesIO(plaintext), as_attachment=True, download_name=download_name, mimetype="application/pdf")


# ---------------------------------------------------------------------------
# Akun & sistem
# ---------------------------------------------------------------------------
@app.route("/users/create", methods=["POST"])
@require_perm("MANAGE_USERS", action="MANAGE_USERS", denied_msg="Hanya Admin yang dapat mengelola pengguna.")
def create_user_route() -> Any:
    try:
        res = create_user(
            request.form.get("username", ""),
            request.form.get("password", ""),
            request.form.get("role", ""),
            session["user_id"],
        )
        return _flash_redirect(res["message"], "success", "card-userlist")
    except (ValueError, sqlite3.Error) as exc:
        return _flash_redirect(f"Akun tidak dibuat. {exc}", anchor="card-users")


@app.route("/users/change-password", methods=["POST"])
@login_required
def change_password_route() -> Any:
    try:
        res = change_password(
            session["user_id"],
            request.form.get("old_password", ""),
            request.form.get("new_password", ""),
        )
        return _flash_redirect(res["message"], "success")
    except (ValueError, sqlite3.Error) as exc:
        return _flash_redirect(f"Password tidak diubah. {exc}", anchor="card-password")


@app.route("/admin/backup")
@require_perm("MANAGE_USERS", action="SYSTEM_BACKUP", denied_msg="Hanya Admin yang dapat mengunduh paket backup sistem.")
def backup_system_route() -> Response:
    return _attachment_response(
        create_system_backup_zip(session["user_id"]),
        "application/zip",
        "DocSeal_System_Backup.zip",
    )


@app.route("/download-seal/<int:doc_id>")
@require_perm("ENCRYPT", "DECRYPT", action="DOWNLOAD_SEAL", denied_msg="Role Anda tidak memiliki izin mengunduh file terkunci (.seal).")
def download_seal(doc_id: int) -> Any:
    if not (resolved := _resolve_encrypted_seal(doc_id)):
        return redirect(url_for("dashboard"))

    _, seal_path = resolved
    log_action(session["user_id"], "DOWNLOAD_SEAL", "SUCCESS", doc_id=doc_id, details=f"Mengunduh arsip terenkripsi {seal_path.name}")
    return send_file(seal_path, as_attachment=True)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
