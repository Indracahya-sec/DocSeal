import argparse
import hashlib
import hmac
import secrets
import shlex
import sqlite3
import sys
from collections.abc import Callable
from contextlib import suppress
from getpass import getpass
from pathlib import Path
from typing import Any

with suppress(ImportError):
    import readline  # noqa: F401

from cryptography.exceptions import InvalidTag

from src.config import DATA_DIR, DB_PATH, DUMMY_DIR, ENCRYPTED_DIR, ensure_directories
from src.core.audit import create_system_backup_zip, export_audit_logs_csv, log_action
from src.core.crypto import decrypt_document, encrypt_document, seal_path_for
from src.core.hasher import (
    register_document,
    review_document,
    scan_all_documents_integrity,
    store_document_file,
    validate_pdf_file,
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
from src.core.timefmt import to_local_time
from src.database import connection as db_connection
from src.database.connection import db_session
from src.database.seed import seed_database
from tests.generate_dummy import (
    create_custom_pdf,
    create_verification_certificate_pdf,
    interactive_prompt,
    sanitize_pdf_filename,
)

SESSION_FILE = DATA_DIR / ".cli_session"
KEY_FILE = DATA_DIR / ".cli_key"

SHELL_HELP = """=== PANDUAN PERINTAH DOCSEAL SHELL (TANPA ./docseal) ===
  Sesi & Akun  : login <user>       | status (whoami)   | passwd          | logout (ganti akun)
  Dokumen Umum : list (ls)          | pending           | generate <nama>
  Operasi Staf : upload <file>      | verify <id> <file> [--cert]         | scan
  Checker/Ops  : approve <id/nama>  | reject <id/nama>  | encrypt <id>    | decrypt <id>
  Auditor      : logs               | export [file.csv]
  Khusus Admin : users              | add-user <user> <role>              | backup [file.zip] | reset
  Kontrol Shell: help [perintah]    | clear             | exit / quit (kembali ke terminal)
  Passphrase dan sandi akan ditanyakan tanpa tampil di layar bila tidak ditulis di perintah."""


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


def _ask_secret(prompt: str, confirm: bool = False) -> str:
    """Menanyakan sandi/passphrase tanpa menampilkannya; confirm=True meminta pengetikan ulang."""
    first = _ask_pwd(None, prompt)
    if not first:
        raise ValueError("Isian tidak boleh kosong.")
    if confirm and _ask_pwd(None, "Ketik ulang untuk konfirmasi: ") != first:
        raise ValueError("Konfirmasi tidak sama. Tidak ada yang diubah, silakan ulangi perintahnya.")
    return first


def _secret_arg(value: str | None, prompt: str, confirm: bool = False) -> str:
    """Memakai rahasia dari argumen (dengan peringatan) atau menanyakannya secara tersembunyi."""
    if value:
        print("[!] Rahasia yang ditulis di perintah tersimpan di riwayat terminal. Lain kali kosongkan saja, nanti ditanyakan.")
        return value
    return _ask_secret(prompt, confirm=confirm)


def _ensure_db() -> None:
    """Membuat database + akun awal otomatis pada pemakaian pertama agar perintah apa pun langsung bisa dipakai."""
    try:
        with db_session() as conn:
            if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                return
    except sqlite3.DatabaseError:
        pass
    try:
        print("[+] Database belum ada. Membuat database dan akun awal...")
        seed_database()
    except sqlite3.DatabaseError as exc:
        print(f"[-] Database tidak bisa dibuka ({exc}). Jalankan './docseal reset' untuk membuat ulang.")


def _req(val: Any, msg: str) -> Any:
    if val is None or val == "":
        raise ValueError(msg)
    return val


def _find_pdf(name_or_path: str) -> Path:
    p = Path(name_or_path)
    if not p.name:  # mis. "." atau "/" : bukan nama file, biarkan validasi yang menjelaskan
        return p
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
        sys.exit("[-] Belum login! Jalankan 'login <role/username>' terlebih dahulu.")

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

    lg = subs.add_parser("login", help="Login pegawai dengan sandi (contoh: login admin)")
    lg.add_argument("username", help="Username pegawai (admin / operator / staf / auditor)")
    lg.add_argument("-p", "--password", default=None, help="Sandi (kosongkan agar ditanya interaktif)")
    subs.add_parser("logout", aliases=["exit"], help="Keluar dari sesi aktif")
    subs.add_parser("status", aliases=["whoami"], help="Lihat akun dan izin role yang sedang aktif")
    subs.add_parser("shell", help="Masuk ke mode Shell Interaktif DocSeal")
    auth_sub("list", "Lihat daftar semua dokumen", "ls")
    auth_sub("pending", "Lihat daftar dokumen yang menunggu persetujuan (PENDING)")
    rst = auth_sub("reset", "Reset database & arsip percobaan kembali ke ID 1 (khusus Admin)")
    rst.add_argument("-y", "--yes", action="store_true", help="Langsung reset tanpa konfirmasi")

    for name, desc in (("approve", "Setujui pengajuan dokumen Staf (contoh: approve 5 atau nama)"), ("reject", "Tolak pengajuan dokumen Staf (contoh: reject 6 atau nama)")):
        ap = auth_sub(name, desc)
        ap.add_argument("pos_id", nargs="?", default=None)
        ap.add_argument("-i", "--id", default=None)

    gen = auth_sub("generate", "Generate dokumen PDF paragraf otomatis", "gen", "make-dummy")
    gen.add_argument("pos_name", nargs="?", default=None)
    gen.add_argument("-n", "--name", default=None)
    gen.add_argument("-i", "--isi", dest="content", default=None)

    up = auth_sub("upload", "Unggah dokumen (contoh: upload Surat_01)")
    up.add_argument("pos_file", nargs="?", default=None)
    up.add_argument("pos_name", nargs="?", default=None)
    up.add_argument("-f", "--file", default=None)
    up.add_argument("-n", "--name", default=None)

    ver = auth_sub("verify", "Verifikasi keaslian (contoh: verify 1 Surat_01)")
    ver.add_argument("pos_id", nargs="?", default=None)
    ver.add_argument("pos_file", nargs="?", default=None)
    ver.add_argument("-i", "--id", default=None)
    ver.add_argument("-f", "--file", default=None)
    ver.add_argument("--cert", action="store_true", help="Cetak Berita Acara PDF")

    for name, desc in (("scan", "Pindai keutuhan seluruh arsip"), ("logs", "Lihat 20 Audit Trail terbaru"), ("users", "Lihat daftar pegawai")):
        auth_sub(name, desc)

    enc = auth_sub("encrypt", "Enkripsi dokumen ke .seal (contoh: encrypt 1, passphrase ditanyakan)")
    enc.add_argument("pos_id", nargs="?", default=None)
    enc.add_argument("pos_key", nargs="?", default=None)
    enc.add_argument("-i", "--id", default=None)
    enc.add_argument("-k", "--key", default=None)

    dec = auth_sub("decrypt", "Dekripsi .seal ke PDF (contoh: decrypt 1, passphrase ditanyakan)")
    dec.add_argument("pos_target", nargs="?", default=None)
    dec.add_argument("pos_key", nargs="?", default=None)
    dec.add_argument("-f", "--file", default=None)
    dec.add_argument("-i", "--id", type=int, default=None)
    dec.add_argument("-k", "--key", default=None)
    dec.add_argument("-o", "--output", default=None)

    au = auth_sub("add-user", "Tambah pegawai baru (contoh: add-user budi staf, sandi ditanyakan)")
    au.add_argument("pos_new_user", nargs="?", default=None)
    au.add_argument("pos_new_pass", nargs="?", default=None)
    au.add_argument("pos_role", nargs="?", default=None)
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


def _cmd_status(_: argparse.Namespace) -> None:
    if not (saved := _load_session()):
        return print("[=] Status: Belum login. Ketik 'login <username>' (admin / operator / staf / auditor).")
    with db_session() as conn:
        row = conn.execute("SELECT username, role FROM users WHERE username = ?", (saved,)).fetchone()
    if not row:
        return print("[=] Sesi tidak valid. Silakan login ulang.")
    perms = ", ".join(sorted(ROLE_PERMISSIONS.get(row["role"], set())))
    print(f"[+] Aktif sebagai: {row['username']} | Role: {row['role'].upper()} | Izin: {perms}")


def _session_prompt() -> str:
    if not (saved := _load_session()):
        return "[belum-login@docseal]> "
    try:
        with db_session() as conn:
            row = conn.execute("SELECT username, role FROM users WHERE username = ?", (saved,)).fetchone()
    except sqlite3.Error:
        return "[belum-login@docseal]> "
    if not row:
        return "[belum-login@docseal]> "
    u, r = row["username"], row["role"]
    label = u if u == r else f"{u}({r})"
    return f"[{label}@docseal]> "


def _db_has_users() -> bool:
    """True bila database sudah berisi akun; database yang belum ada atau rusak boleh di-reset tanpa login."""
    if not Path(db_connection.DB_PATH).exists():
        return False
    try:
        with db_session() as conn:
            return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None
    except sqlite3.DatabaseError:
        return False


def _cmd_reset(a: argparse.Namespace) -> None:
    if _db_has_users():
        require_auth_and_perm(a.user, a.password, "MANAGE_USERS")
    if not a.yes and input("Yakin reset seluruh database & file percobaan ke awal (ID mulai dari 1)? [y/N]: ").strip().lower() != "y":
        return print("[=] Reset dibatalkan.")
    for f in (*DUMMY_DIR.glob("*.pdf"), *ENCRYPTED_DIR.glob("*.seal"), *DATA_DIR.glob("*.csv"), *DATA_DIR.glob("*.zip"), DB_PATH, SESSION_FILE):
        f.unlink(missing_ok=True)
    seed_database()
    print("[+] Sistem berhasil di-reset bersih! Dokumen baru akan dimulai dari ID: 1.")


def _handle_list(a: argparse.Namespace, only_pending: bool = False) -> None:
    require_auth_and_perm(a.user, a.password)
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
            f"    Uploader: {r['username']} pada {to_local_time(r['created_at'])}{appr_note}\n"
        )


def _handle_logs(a: argparse.Namespace) -> None:
    require_auth_and_perm(a.user, a.password, "VIEW_LOGS")
    with db_session() as conn:
        rows = conn.execute("SELECT a.*, COALESCE(u.username, 'UNKNOWN') AS actor FROM audit_logs a LEFT JOIN users u ON a.user_id = u.user_id ORDER BY a.log_id DESC LIMIT 20").fetchall()
    print("\n=== RIWAYAT AUDIT TRAIL (20 TERBARU) ===")
    for r in rows:
        doc_tag = f"DocID:{r['doc_id']}" if r["doc_id"] else "-"
        print(f"[{to_local_time(r['timestamp'])}] #{r['log_id']} | {r['actor']} | {r['action']} ({doc_tag}) -> {r['status_result']}")
        if r["details"]:
            print(f"    Detail: {r['details']}")


def _handle_verify(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "VERIFY")
    test_file = _find_pdf(_req(a.file or a.pos_file, "Masukkan nama/path file uji!"))
    validate_pdf_file(test_file)
    res = verify_document_integrity(_resolve_doc_id(a.id if a.id is not None else a.pos_id), test_file, u["user_id"])
    print(f"\n=== HASIL VERIFIKASI INTEGRITAS ===\nDokumen       : {res['doc_name']} (v{res['version']})\nStatus        : {res['status']}\nHash Database : {res['expected_hash']}\nHash File Ini : {res['current_hash']}")
    if a.cert:
        print(f"[+] Berita Acara Verifikasi PDF diterbitkan: {create_verification_certificate_pdf(res, u['username'], u['role'], u['user_id'])}")


def _handle_decrypt(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "DECRYPT")
    target = _req(a.file or a.pos_target, "Masukkan ID dokumen atau file .seal!")
    key = _secret_arg(a.key or a.pos_key, "Passphrase dekripsi: ")
    doc_id = a.id
    if str(target).isdigit() and not a.file:
        doc_id = int(target)
        with db_session() as conn:
            doc = _req(conn.execute("SELECT doc_id, doc_name, file_path, version FROM documents WHERE doc_id = ?", (doc_id,)).fetchone(), f"Dokumen ID {doc_id} tidak ditemukan.")
        seal_path = seal_path_for(doc)
        default_name = f"Decrypted_{sanitize_pdf_filename(doc['doc_name'])[:-4]}_v{doc['version']}.pdf"
    else:
        p = Path(target)
        seal_path = next((c for c in (p, ENCRYPTED_DIR / p.name, ENCRYPTED_DIR / f"{p.stem}.seal") if c.is_file()), p)
        default_name = f"Decrypted_{seal_path.stem}.pdf"
    # Bawaan: folder kerja saat ini, bukan data/, agar salinan polos tidak ikut terarsip/ter-backup.
    out = a.output or str(Path.cwd() / default_name)
    print(f"[+] {decrypt_document(seal_path, key, out, u['user_id'], doc_id=doc_id)['message']}")
    print("[!] File hasil dekripsi TIDAK terenkripsi. Hapus setelah selesai dipakai.")


def _handle_upload(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "UPLOAD")
    source = _find_pdf(_req(a.file or a.pos_file, "Masukkan nama/path file PDF!"))
    validate_pdf_file(source)
    doc_name = a.name or a.pos_name or source.stem.replace("_Revisi", "").replace("_Copy", "")
    r = register_document(source, doc_name, u["user_id"])
    if r["status"] != "DUPLICATE":
        # Salinan disimpan di arsip DocSeal agar scan tidak bergantung pada lokasi file asli pengguna.
        stored = store_document_file(source, r["doc_id"], doc_name, r["version"], target_dir=DUMMY_DIR)
        print(f"[{r['status']}] {r['message']}\nSHA-256: {r['sha256']}\nSalinan arsip: {stored}")
    else:
        print(f"[{r['status']}] {r['message']}\nSHA-256: {r['sha256']}")


def _handle_generate(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "UPLOAD")
    name = a.name or a.pos_name
    path = create_custom_pdf(name or "Dokumen_Baru", a.content) if a.content else interactive_prompt(name)
    log_action(u["user_id"], "GENERATE_DUMMY", "SUCCESS", details=f"Membuat berkas PDF dummy via CLI: {path.name}")


def _handle_encrypt(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password, "ENCRYPT")
    doc_id = _resolve_doc_id(a.id if a.id is not None else a.pos_id)
    key = _secret_arg(a.key or a.pos_key, "Passphrase enkripsi (min. 4 karakter): ", confirm=True)
    if len(key) < 4:
        raise ValueError("Passphrase minimal 4 karakter.")
    r = encrypt_document(doc_id, key, u["user_id"])
    print(f"[+] {r['message']} -> {r['encrypted_file']}")
    print("[!] Simpan passphrase dengan aman. Tanpa passphrase, file .seal tidak bisa dibuka.")


def _handle_add_user(a: argparse.Namespace) -> None:
    actor = require_auth_and_perm(a.user, a.password, "MANAGE_USERS")
    new_pass, role = a.new_pass or a.pos_new_pass, a.role or a.pos_role
    # Bentuk singkat 'add-user budi staf': argumen kedua ternyata role, sandi ditanyakan.
    if role is None and new_pass in ROLE_PERMISSIONS:
        new_pass, role = None, new_pass
    role = _req(role, f"Masukkan role: {', '.join(ROLE_PERMISSIONS)}")
    password = _secret_arg(new_pass, "Sandi untuk akun baru (min. 4 karakter): ", confirm=True)
    r = create_user(_req(a.new_user or a.pos_new_user, "Masukkan username!"), password, role, actor["user_id"])
    print(f"[+] {r['message']} (ID: {r['user_id']})")


def _handle_passwd(a: argparse.Namespace) -> None:
    u = require_auth_and_perm(a.user, a.password)
    old_p = _ask_pwd(a.password, "Masukkan sandi lama: ")
    new_p = _secret_arg(a.new_pass or a.pos_new_pass, "Masukkan sandi baru: ", confirm=True)
    print(f"[+] {change_password(u['user_id'], old_p, new_p)['message']}")


def run_cli_tokens(tokens: list[str]) -> None:
    """Mengeksekusi satu perintah CLI tervalidasi dari argumen terminal atau baris shell interaktif."""
    a = _build_parser().parse_args(tokens)
    cmd = {
        "exit": "logout",
        "whoami": "status",
        "ls": "list",
        "gen": "generate",
        "make-dummy": "generate",
        "export-logs": "export",
        "change-password": "passwd",
    }.get(a.command, a.command)
    handlers: dict[str, Callable[[argparse.Namespace], None]] = {
        "login": _cmd_login,
        "logout": _cmd_logout,
        "status": _cmd_status,
        "shell": lambda _: interactive_shell(),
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
        "generate": _handle_generate,
        "upload": _handle_upload,
        "scan": lambda x: (
            r := scan_all_documents_integrity(require_auth_and_perm(x.user, x.password, "VERIFY")["user_id"]),
            print(f"\n=== BATCH SCAN ({r['overall_status']}) ===\nTotal: {r['total']} | Valid: {r['valid_count']} | Modified: {r['modified_count']} | Missing: {r['missing_count']}"),
            [print(f"  - [ID:{i['doc_id']}] {i['doc_name']} (v{i['version']}) -> {i['status']}") for i in r["results"]],
        ),
        "users": lambda x: (
            require_auth_and_perm(x.user, x.password, "MANAGE_USERS"),
            print("\n=== DAFTAR AKUN PENGGUNA DOCSEAL ==="),
            [print(f"ID: {u['user_id']} | {u['username']} | Role: {u['role'].upper()} | Dibuat: {to_local_time(u['created_at'])}") for u in list_users()],
        ),
        "encrypt": _handle_encrypt,
        "add-user": _handle_add_user,
        "export": lambda x: (out := x.output or x.pos_output or str(DATA_DIR / "DocSeal_Audit_Trail.csv"), export_audit_logs_csv(require_auth_and_perm(x.user, x.password, "VIEW_LOGS")["user_id"], output_path=out), print(f"[+] Laporan Audit Trail diekspor ke: {out}")),
        "backup": lambda x: (out := x.output or x.pos_output or str(DATA_DIR / "DocSeal_System_Backup.zip"), create_system_backup_zip(require_auth_and_perm(x.user, x.password, "MANAGE_USERS")["user_id"], output_path=out), print(f"[+] Paket backup disimpan di: {out}")),
        "passwd": _handle_passwd,
    }

    try:
        handlers[cmd](a)
    except (ValueError, OSError, sqlite3.Error, InvalidTag) as exc:
        # OSError mencakup FileNotFoundError, IsADirectoryError, dan PermissionError.
        sys.exit(f"[-] Error: {exc}")
    except KeyboardInterrupt:
        sys.exit("\n[=] Dibatalkan.")


def _dispatch_shell_line(line: str) -> bool:
    """Memproses satu baris perintah interaktif tanpa menghentikan loop shell saat validasi ditolak."""
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        print(f"[-] Format tanda kutip tidak valid: {exc}")
        return True
    if not tokens:
        return True
    if tokens[0] in {"docseal", "./docseal"}:
        tokens = tokens[1:]
    if not tokens or tokens[0].lower() == "shell":
        return True

    head = tokens[0].lower()
    if head in {"exit", "quit"}:
        if _load_session():
            _cmd_logout(argparse.Namespace())
        print("[+] Keluar dari DocSeal Shell.")
        return False
    if head in {"clear", "cls"}:
        print("\033c", end="", flush=True)
        return True
    if head in {"help", "?"}:
        if len(tokens) == 1:
            print(f"\n{SHELL_HELP}\n")
            return True
        tokens = [tokens[1], "-h"]

    try:
        run_cli_tokens(tokens)
    except SystemExit as exc:
        if isinstance(exc.code, str) and exc.code:
            print(exc.code)
    except Exception as exc:  # noqa: BLE001 - shell tidak boleh mati karena satu perintah gagal
        print(f"[-] Terjadi kesalahan tak terduga: {type(exc).__name__}: {exc}")
    return True


def _read_shell_input() -> str | None:
    try:
        return input(_session_prompt())
    except EOFError:
        print()
        return "exit"
    except KeyboardInterrupt:
        print("\n[=] Ketik 'exit' atau 'quit' untuk keluar dari DocSeal Shell.")
        return ""


def interactive_shell() -> None:
    """Menjalankan shell interaktif lokal agar seluruh role dapat bekerja tanpa prefix './docseal'."""
    _ensure_db()
    print(
        "===============================================================\n"
        "  DOCSEAL INTERACTIVE SHELL (Ketik 'help' untuk daftar perintah)\n"
        "  Contoh: login admin | status | logout | exit\n"
        "==============================================================="
    )
    while (line := _read_shell_input()) is not None:
        if not _dispatch_shell_line(line):
            break


def main() -> None:
    if len(sys.argv) == 1 or sys.argv[1] == "shell":
        return interactive_shell()
    if sys.argv[1] != "reset":
        _ensure_db()
    run_cli_tokens(sys.argv[1:])


if __name__ == "__main__":
    main()
