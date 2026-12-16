import io
import sqlite3
from pathlib import Path

import pytest

from src.config import resolve_safe_path
from src.core.audit import export_audit_logs_csv
from src.core.hasher import (
    register_document,
    scan_all_documents_integrity,
    validate_pdf_stream,
)
from src.core.rbac import (
    authenticate_user,
    create_user,
    has_permission,
    is_account_locked,
    list_users,
)
from src.database.connection import get_db_connection
from src.database.seed import seed_database
from src.web.app import app
from tests.generate_dummy import create_custom_pdf


@pytest.fixture
def full_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Menyiapkan environment database dan direktori penyimpanan terisolasi."""
    test_db = tmp_path / "test_docseal.db"
    test_dummy_dir = tmp_path / "dummy_docs"
    test_enc_dir = tmp_path / "encrypted"
    test_dummy_dir.mkdir(parents=True, exist_ok=True)
    test_enc_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr("src.database.connection.DB_PATH", test_db)
    monkeypatch.setattr("src.core.crypto.ENCRYPTED_DIR", test_enc_dir)
    monkeypatch.setattr("src.core.audit.DATA_DIR", tmp_path)
    monkeypatch.setattr("src.web.app.DATA_DIR", tmp_path)
    monkeypatch.setattr("src.web.app.DUMMY_DIR", test_dummy_dir)
    monkeypatch.setattr("src.web.app.DEMO_MODE", True)
    monkeypatch.setitem(app.config, "CSRF_ENABLED", False)
    seed_database()
    app.config["TESTING"] = True
    return tmp_path


def test_rbac_authentication_and_user_management(full_env: Path):
    admin = authenticate_user("admin", "admin123")
    assert admin is not None
    assert admin["role"] == "admin"

    failed = authenticate_user("admin", "password_salah")
    assert failed is None

    assert has_permission("admin", "MANAGE_USERS") is True
    assert has_permission("operator", "UPLOAD") is True
    assert has_permission("operator", "MANAGE_USERS") is False
    assert has_permission("staf", "VERIFY") is True
    assert has_permission("staf", "ENCRYPT") is False
    assert has_permission("auditor", "VIEW_LOGS") is True
    assert has_permission("auditor", "DECRYPT") is False

    new_u = create_user("staf_baru", "rahasia123", "staf", actor_user_id=admin["user_id"])
    assert new_u["username"] == "staf_baru"
    assert len(list_users()) == 5

    with pytest.raises(ValueError, match="sudah terdaftar"):
        create_user("staf_baru", "rahasia123", "staf", actor_user_id=admin["user_id"])


def test_immutable_audit_log_triggers(full_env: Path):
    authenticate_user("staf", "staf123")

    conn = get_db_connection()
    row = conn.execute("SELECT log_id FROM audit_logs LIMIT 1").fetchone()
    assert row is not None

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("UPDATE audit_logs SET action = 'HACKED' WHERE log_id = ?", (row["log_id"],))

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("DELETE FROM audit_logs WHERE log_id = ?", (row["log_id"],))
    conn.close()


def test_web_ui_versioning_encrypt_decrypt_and_rbac(full_env: Path):
    client = app.test_client()

    res_login = client.post("/login", data={"username": "operator", "password": "operator123"}, follow_redirects=True)
    assert res_login.status_code == 200

    pdf_v1 = b"%PDF-1.4 ISI_VERSI_1"
    pdf_v2 = b"%PDF-1.4 ISI_VERSI_2_REVISI"

    client.post(
        "/upload",
        data={"doc_name": "Berkas_Tes", "file": (io.BytesIO(pdf_v1), "berkas.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    client.post(
        "/upload",
        data={"doc_name": "Berkas_Tes", "file": (io.BytesIO(pdf_v2), "berkas.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    res_ver = client.post(
        "/verify",
        data={"doc_id": 1, "file": (io.BytesIO(pdf_v1), "uji.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Dokumen ASLI" in res_ver.data

    client.post("/encrypt", data={"doc_id": 1, "passphrase": "kunci_web_123", "passphrase_confirm": "kunci_web_123"}, follow_redirects=True)
    res_dec = client.post("/decrypt", data={"doc_id": 1, "passphrase": "kunci_web_123"})
    assert res_dec.status_code == 200
    assert res_dec.data == pdf_v1

    client.get("/logout")
    client.post("/login", data={"username": "staf", "password": "staf123"}, follow_redirects=True)
    res_seal = client.get("/download-seal/1", follow_redirects=True)
    assert b"Akses Ditolak" in res_seal.data


def test_batch_scan_export_csv_and_bruteforce_lockout(full_env: Path):
    f_doc = full_env / "dummy_docs" / "arsip_penting.pdf"
    f_doc.write_bytes(b"%PDF-1.4 DATA_ARSIP_ASLI")
    register_document(f_doc, "Arsip_Penting", user_id=2)

    scan_ok = scan_all_documents_integrity(user_id=3)
    assert scan_ok["overall_status"] == "ALL_VALID"
    assert scan_ok["valid_count"] == 1

    f_doc.write_bytes(b"%PDF-1.4 DATA_ARSIP_DIPALSUKAN_DI_DISK")
    scan_bad = scan_all_documents_integrity(user_id=3)
    assert scan_bad["overall_status"] == "ANOMALY_DETECTED"
    assert scan_bad["modified_count"] == 1

    csv_path = full_env / "audit_export.csv"
    csv_text = export_audit_logs_csv(actor_user_id=4, output_path=csv_path)
    assert csv_path.exists()
    assert "BATCH_SCAN" in csv_text
    assert "ANOMALY_DETECTED" in csv_text

    for _ in range(5):
        assert authenticate_user("auditor", "salah_terus") is None

    assert is_account_locked("auditor") is True
    assert authenticate_user("auditor", "auditor123") is None


def test_custom_dummy_pdf_generator(full_env: Path):
    out_pdf = create_custom_pdf(
        filename="Surat Tugas Tabanan",
        content="Nama: I Wayan Dummy\nKeterangan: Petugas Kloter 05",
        output_dir=full_env / "dummy_docs",
    )
    assert out_pdf.exists()
    assert out_pdf.name == "Surat_Tugas_Tabanan.pdf"
    assert out_pdf.read_bytes().startswith(b"%PDF-")

    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    res = client.post(
        "/generate-dummy",
        data={
            "doc_name": "Rekomendasi_Paspor_01",
            "content": "Isi surat rekomendasi paspor jamaah dummy.",
            "mode": "register",
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Rekomendasi_Paspor_01" in res.data


def test_security_validation_pdf_header_and_path_sanitization(full_env: Path):
    # 1. Tolak file palsu yang tidak memiliki header 5-byte %PDF-
    fake_stream = io.BytesIO(b"MZ_FAKE_EXECUTABLE_CONTENT")
    with pytest.raises(ValueError, match="bukan dokumen PDF"):
        validate_pdf_stream(fake_stream)

    # 2. Tolak file yang melampaui batas ukuran memori (Anti-DoS)
    oversized_stream = io.BytesIO(b"%PDF-" + b"A" * 100)
    with pytest.raises(ValueError, match="melebihi batas maksimum 32 byte"):
        validate_pdf_stream(oversized_stream, max_size=32)

    # 3. Pastikan Path Sanitization mengisolasi file tetap di dalam direktori data/
    safe_resolved = resolve_safe_path("../../etc/passwd.pdf", target_dir=full_env / "dummy_docs", root_dir=full_env)
    assert safe_resolved.parent == (full_env / "dummy_docs").resolve()
    assert safe_resolved.name == "passwd.pdf"

    with pytest.raises(ValueError):
        resolve_safe_path("..", target_dir=full_env / "dummy_docs", root_dir=full_env)


def test_partner_ready_features_password_cert_and_backup(full_env: Path):
    sample_pdf = full_env / "dummy_docs" / "Sample_Mitra.pdf"
    sample_pdf.write_bytes(b"%PDF-1.4 Dokumen Resmi Kemenhaj Tabanan")
    reg = register_document(sample_pdf, "Berkas_Jamaah_Tabanan", user_id=1)

    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin123"})

    # 1. Cetak Berita Acara Verifikasi (PDF) setelah file benar-benar diverifikasi
    client.post(
        "/verify",
        data={"doc_id": reg["doc_id"], "file": (io.BytesIO(sample_pdf.read_bytes()), "uji.pdf")},
        content_type="multipart/form-data",
    )
    cert_res = client.post("/verify/certificate", data={"doc_id": reg["doc_id"]})
    assert cert_res.status_code == 200
    assert cert_res.data.startswith(b"%PDF-")

    # 2. Unduh Paket Backup Sistem (.ZIP) oleh Admin
    backup_res = client.get("/admin/backup")
    assert backup_res.status_code == 200
    assert backup_res.mimetype == "application/zip"
    assert backup_res.data.startswith(b"PK")

    # 3. Ganti Password Mandiri via Web UI & tolak password lama yang salah
    bad_pwd = client.post(
        "/users/change-password",
        data={"old_password": "salah", "new_password": "admin_tabanan_2026"},
        follow_redirects=True,
    )
    assert b"Password lama yang dimasukkan salah" in bad_pwd.data

    pwd_res = client.post(
        "/users/change-password",
        data={"old_password": "admin123", "new_password": "admin_tabanan_2026"},
        follow_redirects=True,
    )
    assert pwd_res.status_code == 200
    assert b"berhasil diperbarui" in pwd_res.data
    assert authenticate_user("admin", "admin_tabanan_2026") is not None

    # 4. Non-admin ditolak mengakses backup sistem & hash sertifikat tidak valid ditolak
    client.post("/login", data={"username": "staf", "password": "staf123"})
    denied_backup = client.get("/admin/backup", follow_redirects=True)
    assert b"Hanya Admin" in denied_backup.data
    bad_cert = client.post("/verify/certificate", data={"doc_id": reg["doc_id"], "current_hash": "bukan-hash"})
    assert bad_cert.status_code == 302


def test_simplified_cli_role_commands(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    import sys

    from src.cli import main_cli

    monkeypatch.setattr(main_cli, "DUMMY_DIR", full_env / "dummy_docs")
    monkeypatch.setattr(main_cli, "ENCRYPTED_DIR", full_env / "encrypted")
    monkeypatch.setattr(main_cli, "SESSION_FILE", full_env / ".cli_session")
    monkeypatch.setattr(main_cli, "KEY_FILE", full_env / ".cli_key")
    monkeypatch.setattr("tests.generate_dummy.DUMMY_DIR", full_env / "dummy_docs")
    monkeypatch.chdir(full_env)

    def run_cli(*args: str, pwd: str | None = None) -> None:
        if pwd is not None:
            monkeypatch.setattr(main_cli.sys.stdin, "isatty", lambda: False)
            monkeypatch.setattr("builtins.input", lambda prompt="": pwd)
        monkeypatch.setattr(sys, "argv", ["docseal", *args])
        main_cli.main()

    # Sandi salah wajib ditolak
    with pytest.raises(SystemExit):
        run_cli("login", "admin", pwd="salah123")

    # Generate PDF + Operator workflow (dengan input sandi)
    # Generate kini butuh login (izin UPLOAD), sama seperti di web
    with pytest.raises(SystemExit):
        run_cli("gen", "Surat_Tanpa_Login", "-i", "tidak boleh dibuat")
    run_cli("login", "operator", pwd="operator123")
    run_cli("gen", "Surat_CLI_01", "-i", "Paragraf satu.\n\nParagraf dua.")
    run_cli("upload", "Surat_CLI_01")
    run_cli("encrypt", "1", "KunciCLI123")
    run_cli("decrypt", "1", "KunciCLI123")
    # Hasil dekripsi CLI ditulis ke folder kerja, bukan ke data/dummy_docs/
    assert (full_env / "Decrypted_Surat_CLI_01_v1.pdf").exists()
    assert not (full_env / "dummy_docs" / "Decrypted_Surat_CLI_01_v1.pdf").exists()

    # Staf workflow: upload masuk PENDING, Staf dilarang approve sendiri, Operator approve
    run_cli("gen", "Surat_Staf_01", "-i", "Pengajuan dokumen dari loket staf.")
    run_cli("login", "staf", pwd="staf123")
    run_cli("verify", "1", "Surat_CLI_01")
    run_cli("upload", "Surat_Staf_01")
    run_cli("pending")
    with pytest.raises(SystemExit):
        run_cli("approve", "2")
    with pytest.raises(SystemExit):
        run_cli("verify", "2", "Surat_Staf_01")

    run_cli("login", "operator", pwd="operator123")
    run_cli("approve", "2")

    run_cli("login", "staf", pwd="staf123")
    run_cli("verify", "2", "Surat_Staf_01")
    run_cli("scan")

    # Auditor & Admin workflows
    run_cli("login", "auditor", pwd="auditor123")
    run_cli("logs")
    run_cli("export", str(full_env / "cli_audit.csv"))
    assert (full_env / "cli_audit.csv").exists()

    run_cli("login", "admin", pwd="admin123")
    run_cli("add-user", "pegawai_cli", "pass123", "staf")
    run_cli("users")
    run_cli("backup", str(full_env / "cli_backup.zip"))
    assert (full_env / "cli_backup.zip").exists()
    run_cli("exit")
    assert not (full_env / ".cli_session").exists()


def test_interactive_shell_all_roles_without_prefix(
    full_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    import sys

    from src.cli import main_cli

    monkeypatch.setattr(main_cli, "DB_PATH", full_env / "test_docseal.db")
    monkeypatch.setattr(main_cli, "DUMMY_DIR", full_env / "dummy_docs")
    monkeypatch.setattr(main_cli, "ENCRYPTED_DIR", full_env / "encrypted")
    monkeypatch.setattr(main_cli, "SESSION_FILE", full_env / ".cli_session")
    monkeypatch.setattr(main_cli, "KEY_FILE", full_env / ".cli_key")
    monkeypatch.setattr("tests.generate_dummy.DUMMY_DIR", full_env / "dummy_docs")

    inputs = iter(
        [
            "help",
            "status",
            "login staf",
            "staf123",
            'gen Surat_Shell_01 -i "Pengajuan via interactive shell."',
            "upload Surat_Shell_01",
            "approve 1",
            "logout",
            "login operator",
            "operator123",
            "approve 1",
            "encrypt 1 KunciShell99",
            "logout",
            "login auditor",
            "auditor123",
            "scan",
            "logs",
            "logout",
            "login admin",
            "admin123",
            "status",
            "add-user staf_shell sandi123 staf",
            "users",
            "exit",
        ]
    )
    prompts: list[str] = []

    def fake_input(prompt: str = "") -> str:
        prompts.append(prompt)
        return next(inputs)

    monkeypatch.setattr(main_cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(sys, "argv", ["docseal"])

    main_cli.main()
    out = capsys.readouterr().out

    assert "[belum-login@docseal]> " in prompts
    assert "[staf@docseal]> " in prompts
    assert "[operator@docseal]> " in prompts
    assert "[auditor@docseal]> " in prompts
    assert "[admin@docseal]> " in prompts
    assert "Akses Ditolak (RBAC)" in out
    assert "staf_shell" in out
    assert "Keluar dari DocSeal Shell." in out
    assert not (full_env / ".cli_session").exists()


def test_web_approval_workflow_staf_operator_admin(full_env: Path):
    client = app.test_client()

    # 1. Staf unggah 2 berkas -> keduanya masuk PENDING_APPROVAL
    client.post("/login", data={"username": "staf", "password": "staf123"})
    r1 = client.post(
        "/upload",
        data={"doc_name": "Ajuan_Staf_A", "file": (io.BytesIO(b"%PDF-1.4 AJUAN_STAF_A"), "a.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"PENDING" in r1.data

    client.post(
        "/upload",
        data={"doc_name": "Ajuan_Staf_B", "file": (io.BytesIO(b"%PDF-1.4 AJUAN_STAF_B"), "b.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    # 2. Staf ditolak jika mencoba approve sendiri
    denied = client.post("/documents/1/review", data={"decision": "approve"}, follow_redirects=True)
    assert b"Akses Ditolak" in denied.data

    # 3. Operator menyetujui berkas #1 -> APPROVED
    client.post("/login", data={"username": "operator", "password": "operator123"})
    ok_app = client.post("/documents/1/review", data={"decision": "approve"}, follow_redirects=True)
    assert b"APPROVED" in ok_app.data

    # 4. Admin menolak berkas #2 -> REJECTED
    client.post("/login", data={"username": "admin", "password": "admin123"})
    ok_rej = client.post("/documents/2/review", data={"decision": "reject"}, follow_redirects=True)
    assert b"REJECTED" in ok_rej.data


def test_web_encrypt_rejects_mismatched_passphrase_confirmation(full_env: Path):
    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    client.post(
        "/upload",
        data={"doc_name": "Berkas_Konfirmasi", "file": (io.BytesIO(b"%PDF-1.4 KONFIRMASI"), "k.pdf")},
        content_type="multipart/form-data",
    )

    res = client.post(
        "/encrypt",
        data={"doc_id": 1, "passphrase": "kunci_benar", "passphrase_confirm": "kunci_salah"},
        follow_redirects=True,
    )
    assert b"Passphrase konfirmasi tidak sama" in res.data
    assert not list((full_env / "encrypted").glob("*.seal"))


def test_login_page_hides_demo_accounts_unless_enabled(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    client = app.test_client()
    monkeypatch.setattr("src.web.app.DEMO_MODE", False)
    assert b"admin123" not in client.get("/login").data

    monkeypatch.setattr("src.web.app.DEMO_MODE", True)
    assert b"admin123" in client.get("/login").data


def test_certificate_requires_server_side_verification(full_env: Path):
    sample_pdf = full_env / "dummy_docs" / "Asli.pdf"
    sample_pdf.write_bytes(b"%PDF-1.4 dokumen asli")
    reg = register_document(sample_pdf, "Dokumen_Asli", user_id=1)

    client = app.test_client()
    client.post("/login", data={"username": "staf", "password": "staf123"})
    # Mengirim hash acuan langsung (tanpa verifikasi file) tidak boleh menghasilkan Berita Acara.
    forged = client.post("/verify/certificate", data={"doc_id": reg["doc_id"], "current_hash": reg["sha256"]})
    assert forged.status_code == 302

    # Hasil verifikasi file yang diubah tetap tercetak MODIFIED, apa pun hash yang dikirim form.
    client.post(
        "/verify",
        data={"doc_id": reg["doc_id"], "file": (io.BytesIO(b"%PDF-1.4 dokumen palsu"), "uji.pdf")},
        content_type="multipart/form-data",
    )
    with client.session_transaction() as sess:
        assert sess["verify_proof"]["current_hash"] != reg["sha256"]
    res = client.post("/verify/certificate", data={"doc_id": reg["doc_id"], "current_hash": reg["sha256"]})
    assert res.status_code == 200 and res.data.startswith(b"%PDF-")


def test_upload_names_that_sanitize_alike_do_not_share_a_file(full_env: Path):
    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    for name, body in (("Surat Tugas", b"%PDF-1.4 pertama"), ("Surat_Tugas", b"%PDF-1.4 kedua")):
        client.post("/upload", data={"doc_name": name, "file": (io.BytesIO(body), "f.pdf")}, content_type="multipart/form-data")

    scan = scan_all_documents_integrity(user_id=2)
    assert scan["overall_status"] == "ALL_VALID"
    assert len({r["file_path"] for r in scan["results"]}) == 2


def test_generate_refuses_to_overwrite_registered_file(full_env: Path):
    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    client.post("/generate-dummy", data={"doc_name": "Surat_X", "content": "isi awal", "mode": "register"})
    res = client.post(
        "/generate-dummy", data={"doc_name": "Surat_X", "content": "isi pengganti", "mode": "save_only"}, follow_redirects=True
    )
    assert b"sudah dipakai file dokumen terdaftar" in res.data
    assert scan_all_documents_integrity(user_id=2)["overall_status"] == "ALL_VALID"


def test_seal_files_are_unique_per_document_and_not_reencrypted(full_env: Path):
    from src.core.crypto import decrypt_document, encrypt_document

    (full_env / "a").mkdir()
    (full_env / "b").mkdir()
    file_a, file_b = full_env / "a" / "Surat.pdf", full_env / "b" / "Surat.pdf"
    file_a.write_bytes(b"%PDF-1.4 kantor A")
    file_b.write_bytes(b"%PDF-1.4 kantor B")
    id_a = register_document(file_a, "Dok_A", user_id=1)["doc_id"]
    id_b = register_document(file_b, "Dok_B", user_id=1)["doc_id"]

    seal_a = Path(encrypt_document(id_a, "kunciA", user_id=1)["encrypted_file"])
    seal_b = Path(encrypt_document(id_b, "kunciB", user_id=1)["encrypted_file"])
    assert seal_a != seal_b

    out = full_env / "out.pdf"
    decrypt_document(seal_a, "kunciA", out, user_id=1, doc_id=id_a)
    assert out.read_bytes() == b"%PDF-1.4 kantor A"

    with pytest.raises(ValueError, match="sudah terenkripsi"):
        encrypt_document(id_a, "kunci_lain", user_id=1)


def test_web_decrypt_leaves_no_plaintext_on_disk(full_env: Path):
    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    client.post("/upload", data={"doc_name": "Rahasia", "file": (io.BytesIO(b"%PDF-1.4 rahasia"), "r.pdf")}, content_type="multipart/form-data")
    client.post("/encrypt", data={"doc_id": 1, "passphrase": "kunci123", "passphrase_confirm": "kunci123"})
    res = client.post("/decrypt", data={"doc_id": 1, "passphrase": "kunci123"})
    assert res.data == b"%PDF-1.4 rahasia"
    assert not list(full_env.rglob("Decrypted_*"))


def test_cli_reset_requires_admin(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    from src.cli import main_cli

    monkeypatch.setattr(main_cli, "DB_PATH", full_env / "test_docseal.db")
    monkeypatch.setattr(main_cli, "SESSION_FILE", full_env / ".cli_session")
    monkeypatch.setattr(main_cli, "KEY_FILE", full_env / ".cli_key")
    monkeypatch.setattr(main_cli, "DUMMY_DIR", full_env / "dummy_docs")
    monkeypatch.setattr(main_cli, "ENCRYPTED_DIR", full_env / "encrypted")
    monkeypatch.setattr(main_cli, "DATA_DIR", full_env)
    register_document(_write(full_env / "dummy_docs" / "Tetap.pdf", b"%PDF-1.4 tetap"), "Tetap", user_id=1)

    def doc_count() -> int:
        with get_db_connection() as conn:
            return conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]

    # Tanpa sesi: ditolak
    with pytest.raises(SystemExit):
        main_cli.run_cli_tokens(["reset", "-y"])
    # Staf: ditolak
    with pytest.raises(SystemExit):
        main_cli.run_cli_tokens(["reset", "-y", "-u", "staf", "-p", "staf123"])
    assert doc_count() == 1

    # Admin: diizinkan
    main_cli.run_cli_tokens(["reset", "-y", "-u", "admin", "-p", "admin123"])
    assert doc_count() == 0


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


@pytest.fixture
def cli(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    """CLI terisolasi: semua path diarahkan ke folder sementara, input sandi lewat antrean."""
    from src.cli import main_cli

    for attr, value in {
        "DB_PATH": full_env / "test_docseal.db",
        "DATA_DIR": full_env,
        "DUMMY_DIR": full_env / "dummy_docs",
        "ENCRYPTED_DIR": full_env / "encrypted",
        "SESSION_FILE": full_env / ".cli_session",
        "KEY_FILE": full_env / ".cli_key",
    }.items():
        monkeypatch.setattr(main_cli, attr, value)
    monkeypatch.setattr("tests.generate_dummy.DUMMY_DIR", full_env / "dummy_docs")
    monkeypatch.setattr(main_cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.chdir(full_env)
    answers: list[str] = []
    monkeypatch.setattr("builtins.input", lambda prompt="": answers.pop(0))
    main_cli.answers = answers
    return main_cli


def test_cli_list_requires_login(cli):
    with pytest.raises(SystemExit, match="Belum login"):
        cli.run_cli_tokens(["list"])


def test_cli_upload_rejects_non_pdf_and_copies_pdf_into_archive(cli, full_env: Path):
    cli.run_cli_tokens(["login", "operator", "-p", "operator123"])
    (full_env / "catatan.txt").write_text("bukan pdf")
    with pytest.raises(SystemExit, match="bukan dokumen PDF"):
        cli.run_cli_tokens(["upload", "catatan.txt", "Catatan"])

    source = full_env / "luar" / "Surat.pdf"
    source.parent.mkdir()
    source.write_bytes(b"%PDF-1.4 dari folder pengguna")
    cli.run_cli_tokens(["upload", str(source), "Surat_Luar"])
    source.unlink()  # file asli dipindah/dihapus pengguna

    scan = scan_all_documents_integrity(user_id=2)
    assert scan["overall_status"] == "ALL_VALID"
    assert Path(scan["results"][0]["file_path"]).parent == full_env / "dummy_docs"


def test_shell_survives_folder_argument_and_ctrl_c(cli, full_env: Path, monkeypatch, capsys):
    cli.run_cli_tokens(["login", "admin", "-p", "admin123"])
    assert cli._dispatch_shell_line("verify 1 dummy_docs") is True
    assert "bukan file" in capsys.readouterr().out

    def interrupted(prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", interrupted)
    assert cli._dispatch_shell_line("add-user budi staf") is True
    assert "Dibatalkan" in capsys.readouterr().out


def test_cli_secrets_are_prompted_with_confirmation(cli, full_env: Path):
    cli.run_cli_tokens(["login", "admin", "-p", "admin123"])
    cli.answers[:] = ["sandi_budi", "sandi_beda"]
    with pytest.raises(SystemExit, match="Konfirmasi tidak sama"):
        cli.run_cli_tokens(["add-user", "budi", "staf"])
    assert authenticate_user("budi", "sandi_budi") is None

    cli.answers[:] = ["sandi_budi", "sandi_budi"]
    cli.run_cli_tokens(["add-user", "budi", "staf"])
    assert authenticate_user("budi", "sandi_budi")["role"] == "staf"

    (full_env / "dummy_docs" / "R.pdf").write_bytes(b"%PDF-1.4 rahasia")
    cli.run_cli_tokens(["upload", "R", "Rahasia"])
    cli.answers[:] = ["kunci123", "kunci124"]
    with pytest.raises(SystemExit, match="Konfirmasi tidak sama"):
        cli.run_cli_tokens(["encrypt", "1"])
    assert not list((full_env / "encrypted").glob("*.seal"))
    cli.answers[:] = ["kunci123", "kunci123"]
    cli.run_cli_tokens(["encrypt", "1"])
    cli.answers[:] = ["kunci123"]
    cli.run_cli_tokens(["decrypt", "1"])
    assert (full_env / "Decrypted_Rahasia_v1.pdf").read_bytes() == b"%PDF-1.4 rahasia"


def test_cli_first_run_creates_database(cli, full_env: Path, monkeypatch):
    fresh_db = full_env / "baru.db"
    monkeypatch.setattr("src.database.connection.DB_PATH", fresh_db)
    monkeypatch.setattr(cli.sys, "argv", ["docseal", "login", "admin", "-p", "admin123"])
    cli.main()
    assert fresh_db.exists() and (full_env / ".cli_session").exists()


def test_local_time_conversion(monkeypatch):
    import time

    from src.core.timefmt import to_local_time

    monkeypatch.setenv("TZ", "Asia/Makassar")
    time.tzset()
    try:
        assert to_local_time("2026-12-12 18:17:53") == "2026-12-13 02:17:53 WITA"
        assert to_local_time(None) == "-"
        assert to_local_time("bukan waktu") == "bukan waktu"
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_web_csrf_token_required(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    import re

    monkeypatch.setitem(app.config, "CSRF_ENABLED", True)
    client = app.test_client()
    page = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

    # Tanpa token: ditolak, belum login
    res = client.post("/login", data={"username": "admin", "password": "admin123"}, follow_redirects=True)
    assert b"Formulir kedaluwarsa" in res.data
    assert b"Daftar Dokumen" not in res.data

    res = client.post("/login", data={"username": "admin", "password": "admin123", "csrf_token": token}, follow_redirects=True)
    assert b"Daftar Dokumen" in res.data
    # Token dari sesi lain tidak berlaku setelah login (session dibersihkan)
    res = client.post("/users/create", data={"username": "x", "password": "xxxx", "role": "staf", "csrf_token": token}, follow_redirects=True)
    assert b"Formulir kedaluwarsa" in res.data


def test_web_friendly_error_pages(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    client = app.test_client()
    res = client.get("/halaman-tidak-ada")
    assert res.status_code == 404 and b"Halaman tidak ditemukan" in res.data

    client.post("/login", data={"username": "operator", "password": "operator123"})
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 1024)
    res = client.post(
        "/upload",
        data={"doc_name": "Besar", "file": (io.BytesIO(b"%PDF-" + b"0" * 4096), "b.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert res.status_code == 200 and b"File terlalu besar" in res.data


def test_web_verify_and_scan_use_redirect_so_refresh_is_safe(full_env: Path):
    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    client.post("/upload", data={"doc_name": "Surat", "file": (io.BytesIO(b"%PDF-1.4 a"), "a.pdf")}, content_type="multipart/form-data")

    res = client.post("/verify", data={"doc_id": 1, "file": (io.BytesIO(b"%PDF-1.4 a"), "a.pdf")}, content_type="multipart/form-data")
    assert res.status_code == 302
    assert b"Dokumen ASLI" in client.get("/").data
    assert b"Dokumen ASLI" not in client.get("/").data  # hasil tampil sekali, refresh tidak mengulang

    res = client.post("/scan")
    assert res.status_code == 302
    assert b"Semua arsip utuh" in client.get("/").data
    assert b"Semua arsip utuh" not in client.get("/").data


def test_web_generate_hidden_outside_demo_mode(full_env: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("src.web.app.DEMO_MODE", False)
    client = app.test_client()
    client.post("/login", data={"username": "operator", "password": "operator123"})
    assert b"Buat PDF Contoh" not in client.get("/").data
    res = client.post("/generate-dummy", data={"doc_name": "X", "content": "y"}, follow_redirects=True)
    assert b"hanya tersedia di mode demo" in res.data
    assert not list((full_env / "dummy_docs").glob("*.pdf"))
