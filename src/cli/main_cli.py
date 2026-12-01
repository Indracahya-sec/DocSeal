import argparse
import hashlib
import hmac
import secrets
import sqlite3
import sys
from collections.abc import Callable
from getpass import getpass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from src.config import DATA_DIR, DB_PATH, DUMMY_DIR, ENCRYPTED_DIR, ensure_directories
from src.core.audit import create_system_backup_zip, export_audit_logs_csv, log_action
from src.core.crypto import decrypt_document, encrypt_document
from src.core.hasher import (
    register_document,
    review_document,
    scan_all_documents_integrity,
    verify_document_integrity,
)
from src.core.rbac import (
    ROLE_PERMISSIONS,
    authenticate_user,
    change_password,
    create_user,
    has_permission,
    list_users,
)
from src.database.connection import db_session
from src.database.seed import seed_database
from tests.generate_dummy import (
    create_custom_pdf,
    create_verification_certificate_pdf,
    interactive_prompt,
)

SESSION_FILE = DATA_DIR / ".cli_session"
KEY_FILE = DATA_DIR / ".cli_key"


def _cli_key() -> bytes:
    ensure_directories()
    if not KEY_FILE.exists():
        KEY_FILE.write_bytes(secrets.token_bytes(32))
        KEY_FILE.chmod(0o600)
    return KEY_FILE.read_bytes()


def _save_session(username: str) -> None:
    sig = hmac.new(_cli_key(), username.encode(), hashlib.sha256).hexdigest()
    SESSION_FILE.write_text(f"{username}:{sig}", encoding="utf-8")
    SESSION_FILE.chmod(0o600)


def _load_session() -> str | None:
    if not SESSION_FILE.exists() or ":" not in (raw := SESSION_FILE.read_text(encoding="utf-8").strip()):
        return None
    username, sig = raw.split(":", 1)
    return username if hmac.compare_digest(sig, hmac.new(_cli_key(), username.encode(), hashlib.sha256).hexdigest()) else None


def _ask_pwd(pwd: str | None = None, prompt: str = "Masukkan sandi: ") -> str:
    return pwd if pwd is not None else (getpass(prompt) if sys.stdin.isatty() else input(prompt).strip())


def _req(val: Any, msg: str) -> Any:
    if val is None or val == "":
        raise ValueError(msg)
    return val


def _find_pdf(name_or_path: str) -> Path:
    p = Path(name_or_path)
    return next((c for c in (p, p.with_suffix(".pdf"), DUMMY_DIR / p.name, DUMMY_DIR / f"{p.stem}.pdf") if c.is_file()), p)


def _resolve_doc_id(target: Any, pending_only: bool = False) -> int:
    raw = str(_req(target, "Masukkan ID atau nama dokumen!")).strip()
    if raw.isdigit():
        return int(raw)
    status_val = "PENDING" if pending_only else "APPROVED"
    with db_session() as conn:
        row = conn.execute(
            "SELECT doc_id FROM documents WHERE doc_name = ? AND approval_status = ? ORDER BY version DESC LIMIT 1",
            (Path(raw).stem, status_val),
        ).fetchone()
    if not row:
        raise ValueError(f"Dokumen '{raw}' berstatus {status_val} tidak ditemukan.")
    return int(row["doc_id"])


def require_auth_and_perm(username: str | None, password: str | None, action: str | None = None) -> dict[str, Any]:
    """Memvalidasi sesi/kredensial pengguna dengan sandi wajib dan mengecek izin RBAC."""
    if username:
        user = authenticate_user(username, _ask_pwd(password))
    elif saved := _load_session():
        if password is not None:
            user = authenticate_user(saved, password)
        else:
            with db_session() as conn:
                row = conn.execute("SELECT * FROM users WHERE username = ?", (saved,)).fetchone()
            user = dict(row) if row else None
    else:
        sys.exit("[-] Belum login! Jalankan './docseal login <role/username>' terlebih dahulu.")

    if not user:
        sys.exit("[-] Autentikasi Gagal: Username atau sandi salah (atau akun terkunci)!")

    if action and not has_permission(user["role"], action):
        log_action(user["user_id"], action, "ACCESS_DENIED", details=f"Role '{user['role']}' ditolak aksi '{action}' via CLI")
        sys.exit(f"[-] Akses Ditolak (RBAC): Role '{user['role']}' tidak diizinkan melakukan '{action}'.")
    return user


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DocSeal CLI - Sistem Proteksi & Integritas Dokumen")
    subs = parser.add_subparsers(dest="command", required=True)

    def auth_sub(name: str, help_text: str, *aliases: str) -> argparse.ArgumentParser:
        s = subs.add_parser(name, aliases=list(aliases), help=help_text)
        s.add_argument("-u", "--user", default=None, help="Username pegawai")
        s.add_argument("-p", "--password", default=None, help="Sandi pegawai")
        return s

    lg = subs.add_parser("login", help="Login pegawai dengan sandi (contoh: ./docseal login admin)")
    lg.add_argument("username", help="Username pegawai (admin / operator / staf / auditor)")
    lg.add_argument("-p", "--password", default=None, help="Sandi (kosongkan agar ditanya interaktif)")
    subs.add_parser("logout", aliases=["exit"], help="Keluar dari sesi CLI aktif (contoh: ./docseal exit)")
    subs.add_parser("list", aliases=["ls"], help="Lihat daftar semua dokumen")
    subs.add_parser("pending", help="Lihat daftar dokumen yang menunggu persetujuan (PENDING)")
    rst = subs.add_parser("reset", help="Reset database & arsip percobaan kembali ke ID 1")
    rst.add_argument("-y", "--yes", action="store_true", help="Langsung reset tanpa konfirmasi")

    for name, desc in (("approve", "Setujui pengajuan dokumen Staf (contoh: ./docseal approve 5 atau nama)"), ("reject", "Tolak pengajuan dokumen Staf (contoh: ./docseal reject 6 atau nama)")):
        ap = auth_sub(name, desc)
        ap.add_argument("pos_id", nargs="?", default=None)
        ap.add_argument("-i", "--id", default=None)

    gen = subs.add_parser("generate", aliases=["gen", "make-dummy"], help="Generate dokumen PDF paragraf otomatis")
    gen.add_argument("pos_name", nargs="?", default=None)
    gen.add_argument("-n", "--name", default=None)
    gen.add_argument("-i", "--isi", dest="content", default=None)

    up = auth_sub("upload", "Unggah dokumen (contoh: ./docseal upload Surat_01)")
    up.add_argument("pos_file", nargs="?", default=None)
    up.add_argument("pos_name", nargs="?", default=None)
    up.add_argument("-f", "--file", default=None)
    up.add_argument("-n", "--name", default=None)

    ver = auth_sub("verify", "Verifikasi keaslian (contoh: ./docseal verify 1 Surat_01)")
    ver.add_argument("pos_id", nargs="?", default=None)
    ver.add_argument("pos_file", nargs="?", default=None)
    ver.add_argument("-i", "--id", default=None)
    ver.add_argument("-f", "--file", default=None)
    ver.add_argument("--cert", action="store_true", help="Cetak Berita Acara PDF")

    for name, desc in (("scan", "Pindai keutuhan seluruh arsip"), ("logs", "Lihat 20 Audit Trail terbaru"), ("users", "Lihat daftar pegawai")):
        auth_sub(name, desc)

    enc = auth_sub("encrypt", "Enkripsi dokumen ke .seal (contoh: ./docseal encrypt 1 Kunci123)")
    enc.add_argument("pos_id", nargs="?", default=None)
    enc.add_argument("pos_key", nargs="?", default=None)
    enc.add_argument("-i", "--id", default=None)
    enc.add_argument("-k", "--key", default=None)

    dec = auth_sub("decrypt", "Dekripsi .seal ke PDF (contoh: ./docseal decrypt 1 Kunci123)")
    dec.add_argument("pos_target", nargs="?", default=None)
    dec.add_argument("pos_key", nargs="?", default=None)
    dec.add_argument("-f", "--file", default=None)
    dec.add_argument("-i", "--id", type=int, default=None)
    dec.add_argument("-k", "--key", default=None)
    dec.add_argument("-o", "--output", default=None)

    au = auth_sub("add-user", "Tambah pegawai baru (contoh: ./docseal add-user budi pass123 staf)")
    au.add_argument("pos_new_user", nargs="?", default=None)
    au.add_argument("pos_new_pass", nargs="?", default=None)
    au.add_argument("pos_role", nargs="?", choices=tuple(ROLE_PERMISSIONS), default=None)
    au.add_argument("-n", "--new-user", default=None)
    au.add_argument("-w", "--new-pass", default=None)
    au.add_argument("-r", "--role", choices=tuple(ROLE_PERMISSIONS), default=None)

    for name, desc, alias in (("export", "Ekspor Audit Trail ke CSV", ("export-logs",)), ("backup", "Buat backup sistem .zip", ())):
        s = auth_sub(name, desc, *alias)
        s.add_argument("pos_output", nargs="?", default=None)
        s.add_argument("-o", "--output", default=None)

    cp = auth_sub("passwd", "Ganti sandi sendiri", "change-password")
    cp.add_argument("pos_new_pass", nargs="?", default=None)
    cp.add_argument("-w", "--new-pass", default=None)
    return parser


def _cmd_login(a: argparse.Namespace) -> None:
    if not (user := authenticate_user(a.username, _ask_pwd(a.password))):
        sys.exit("[-] Login gagal! Username atau sandi salah (atau akun terkunci).")
    _save_session(user["username"])
    print(f"[+] Login berhasil: {user['username']} (Role: {user['role'].upper()})")


def _cmd_logout(_: argparse.Namespace) -> None:
    if not (saved := _load_session()):
        return print("[=] Tidak ada sesi CLI yang aktif.")
    with db_session() as conn:
        if row := conn.execute("SELECT user_id FROM users WHERE username = ?", (saved,)).fetchone():
            log_action(row["user_id"], "LOGOUT", "SUCCESS", details=f"User '{saved}' logout dari sesi CLI")
    SESSION_FILE.unlink(missing_ok=True)
    print(f"[+] Sesi '{saved}' berhasil diakhiri.")


def _cmd_reset(a: argparse.Namespace) -> None:
    if not a.yes and input("Yakin reset seluruh database & file percobaan ke awal (ID mulai dari 1)? [y/N]: ").strip().lower() != "y":
        return print("[=] Reset dibatalkan.")
    for f in (*DUMMY_DIR.glob("*.pdf"), *ENCRYPTED_DIR.glob("*.seal"), *DATA_DIR.glob("*.csv"), *DATA_DIR.glob("*.zip"), DB_PATH, SESSION_FILE):
        f.unlink(missing_ok=True)
    seed_database()
    print("[+] Sistem berhasil di-reset bersih! Dokumen baru akan dimulai dari ID: 1.")


def _handle_list(_: argparse.Namespace, only_pending: bool = False) -> None:
    sql = (
        "SELECT d.*, u.username, ap.username AS approver FROM documents d "
        "JOIN users u ON d.uploaded_by = u.user_id LEFT JOIN users ap ON d.approved_by = ap.user_id "
        "WHERE (? = 0 OR d.approval_status = 'PENDING') ORDER BY d.doc_id ASC"
    )
    with db_session() as conn:
        rows = conn.execute(sql, (1 if only_pending else 0,)).fetchall()
    if not rows:
        return print("[=] Tidak ada dokumen berstatus PENDING." if only_pending else "[=] Belum ada dokumen yang terdaftar di database.")
    print("\n=== ANTREAN APPROVAL DOKUMEN (PENDING) ===" if only_pending else "\n=== DAFTAR DOKUMEN DOCSEAL ===")
    for r in rows:
        appr_note = f" | Reviewer: {r['approver']}" if r["approver"] else ""
        print(
            f"ID: {r['doc_id']} | {r['doc_name']} (v{r['version']}) [{r['approval_status']}] [{'ENCRYPTED' if r['is_encrypted'] else 'PLAIN'}]\n"
            f"    SHA-256 : {r['sha256_hash']}\n"
            f"    Uploader: {r['username']} pada {r['created_at']}{appr_note}\n"
        )


def _handle_logs(a: argparse.Namespace) -> None:
    require_auth_and_perm(a.user, a.password, "VIEW_LOGS")
    with db_session() as conn:
        rows = conn.execute("SELECT a.*, COALESCE(u.username, 'UNKNOWN') AS actor FROM audit_logs a LEFT JOIN users u ON a.user_id = u.user_id ORDER BY a.log_id DESC LIMIT 20").fetchall()
    print("\n=== RIWAYAT AUDIT TRAIL (20 TERBARU) ===")
    for r in rows:
        doc_tag = f"DocID:{r['doc_id']}" if r["doc_id"] else "-"
        print(f"[{r['timestamp']}] #{r['log_id']} | {r['actor']} | {r['action']} ({doc_tag}) -> {r['status_result']}")
        if r["details"]:
            print(f"    Detail: {r['details']}")


def _handle_verify(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "VERIFY")
    res = verify_document_integrity(
        _resolve_doc_id(a.id if a.id is not None else a.pos_id),
        _find_pdf(_req(a.file or a.pos_file, "Masukkan nama/path file uji!")),
        u["user_id"],
    )
    print(f"\n=== HASIL VERIFIKASI INTEGRITAS ===\nDokumen       : {res['doc_name']} (v{res['version']})\nStatus        : {res['status']}\nHash Database : {res['expected_hash']}\nHash File Ini : {res['current_hash']}")
    if a.cert:
        print(f"[+] Berita Acara Verifikasi PDF diterbitkan: {create_verification_certificate_pdf(res, u['username'], u['role'], u['user_id'])}")


def _handle_decrypt(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "DECRYPT")
    target = _req(a.file or a.pos_target, "Masukkan ID dokumen atau file .seal!")
    key = _req(a.key or a.pos_key, "Masukkan passphrase dekripsi!")
    doc_id = a.id
    if str(target).isdigit() and not a.file:
        doc_id = int(target)
        with db_session() as conn:
            doc = _req(conn.execute("SELECT file_path, version FROM documents WHERE doc_id = ?", (doc_id,)).fetchone(), f"Dokumen ID {doc_id} tidak ditemukan.")
        seal_path = ENCRYPTED_DIR / f"{Path(doc['file_path']).stem}_v{doc['version']}.seal"
    else:
        p = Path(target)
        seal_path = next((c for c in (p, ENCRYPTED_DIR / p.name, ENCRYPTED_DIR / f"{p.stem}.seal") if c.is_file()), p)
    out = a.output or str(DUMMY_DIR / f"Decrypted_{seal_path.stem}.pdf")
    print(f"[+] {decrypt_document(seal_path, key, out, u['user_id'], doc_id=doc_id)['message']}")


def main() -> None:
    a = _build_parser().parse_args()
    cmd = {"exit": "logout", "ls": "list", "gen": "generate", "make-dummy": "generate", "export-logs": "export", "change-password": "passwd"}.get(a.command, a.command)
    handlers: dict[str, Callable[[argparse.Namespace], None]] = {
        "login": _cmd_login,
        "logout": _cmd_logout,
        "reset": _cmd_reset,
        "list": _handle_list,
        "pending": lambda x: _handle_list(x, only_pending=True),
        "approve": lambda x: (
            u := require_auth_and_perm(x.user, x.password, "APPROVE"),
            print(f"[+] {review_document(_resolve_doc_id(x.id if x.id is not None else x.pos_id, pending_only=True), True, u['user_id'])['message']}"),
        ),
        "reject": lambda x: (
            u := require_auth_and_perm(x.user, x.password, "APPROVE"),
            print(f"[!] {review_document(_resolve_doc_id(x.id if x.id is not None else x.pos_id, pending_only=True), False, u['user_id'])['message']}"),
        ),
        "logs": _handle_logs,
        "verify": _handle_verify,
        "decrypt": _handle_decrypt,
        "generate": lambda x: create_custom_pdf(x.name or x.pos_name or "Dokumen_Baru", x.content) if x.content else interactive_prompt(x.name or x.pos_name),
        "upload": lambda x: (
            u := require_auth_and_perm(x.user, x.password, "UPLOAD"),
            f := _find_pdf(_req(x.file or x.pos_file, "Masukkan nama/path file PDF!")),
            r := register_document(f, x.name or x.pos_name or f.stem.replace("_Revisi", "").replace("_Copy", ""), u["user_id"]),
            print(f"[{r['status']}] {r['message']}\nSHA-256: {r['sha256']}"),
        ),
        "scan": lambda x: (
            r := scan_all_documents_integrity(require_auth_and_perm(x.user, x.password, "VERIFY")["user_id"]),
            print(f"\n=== BATCH SCAN ({r['overall_status']}) ===\nTotal: {r['total']} | Valid: {r['valid_count']} | Modified: {r['modified_count']} | Missing: {r['missing_count']}"),
            [print(f"  - [ID:{i['doc_id']}] {i['doc_name']} (v{i['version']}) -> {i['status']}") for i in r["results"]],
        ),
        "users": lambda x: (
            require_auth_and_perm(x.user, x.password, "MANAGE_USERS"),
            print("\n=== DAFTAR AKUN PENGGUNA DOCSEAL ==="),
            [print(f"ID: {u['user_id']} | {u['username']} | Role: {u['role'].upper()} | Dibuat: {u['created_at']}") for u in list_users()],
        ),
        "encrypt": lambda x: (
            u := require_auth_and_perm(x.user, x.password, "ENCRYPT"),
            r := encrypt_document(_resolve_doc_id(x.id if x.id is not None else x.pos_id), _req(x.key or x.pos_key, "Masukkan passphrase!"), u["user_id"]),
            print(f"[+] {r['message']} -> {r['encrypted_file']}"),
        ),
        "add-user": lambda x: (
            r := create_user(_req(x.new_user or x.pos_new_user, "Masukkan username!"), _req(x.new_pass or x.pos_new_pass, "Masukkan sandi!"), _req(x.role or x.pos_role, "Masukkan role!"), require_auth_and_perm(x.user, x.password, "MANAGE_USERS")["user_id"]),
            print(f"[+] {r['message']} (ID: {r['user_id']})"),
        ),
        "export": lambda x: (out := x.output or x.pos_output or "data/DocSeal_Audit_Trail.csv", export_audit_logs_csv(require_auth_and_perm(x.user, x.password, "VIEW_LOGS")["user_id"], output_path=out), print(f"[+] Laporan Audit Trail diekspor ke: {out}")),
        "backup": lambda x: (out := x.output or x.pos_output or "data/DocSeal_System_Backup.zip", create_system_backup_zip(require_auth_and_perm(x.user, x.password, "MANAGE_USERS")["user_id"], output_path=out), print(f"[+] Paket backup disimpan di: {out}")),
        "passwd": lambda x: (
            u := require_auth_and_perm(x.user, x.password),
            old_p := _ask_pwd(x.password, "Masukkan sandi lama: "),
            new_p := _ask_pwd(x.new_pass or x.pos_new_pass, "Masukkan sandi baru: "),
            print(f"[+] {change_password(u['user_id'], old_p, new_p)['message']}"),
        ),
    }

    try:
        handlers[cmd](a)
    except (ValueError, FileNotFoundError, sqlite3.Error, InvalidTag) as exc:
        sys.exit(f"[-] Error: {exc}")


if __name__ == "__main__":
    main()
