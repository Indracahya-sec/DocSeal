import hashlib
import os
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

from werkzeug.utils import secure_filename

from src.config import MAX_FILE_SIZE, PDF_MAGIC_HEADER, resolve_safe_path
from src.core.audit import log_action
from src.core.rbac import has_permission
from src.database.connection import db_session


def _fmt_size(n: int) -> str:
    """Ukuran berkas yang mudah dibaca: 10 MB, 512 KB, atau 32 byte."""
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.1f}".rstrip("0").rstrip(".") + " MB"
    return f"{n // 1024} KB" if n >= 1024 else f"{n} byte"


def validate_pdf_stream(file_obj: Any, max_size: int = MAX_FILE_SIZE) -> None:
    """Memverifikasi magic bytes %PDF- dan batas ukuran file untuk mencegah upload berbahaya & DoS memori."""
    file_obj.seek(0)
    header = file_obj.read(5)
    file_obj.seek(0, os.SEEK_END)
    size = file_obj.tell()
    file_obj.seek(0)

    if header != PDF_MAGIC_HEADER:
        raise ValueError("File ini bukan dokumen PDF. Pilih file berakhiran .pdf.")
    if size > max_size:
        raise ValueError(f"Ukuran file ({_fmt_size(size)}) melebihi batas maksimum {_fmt_size(max_size)}.")


def validate_pdf_file(file_path: str | Path) -> None:
    """Versi validate_pdf_stream untuk berkas di disk (dipakai CLI)."""
    path = Path(file_path)
    if path.is_dir():
        raise ValueError(f"'{path}' adalah folder, bukan file. Sebutkan nama file PDF-nya.")
    if not path.is_file():
        raise FileNotFoundError(f"Berkas '{path}' tidak ditemukan. Periksa nama file atau jalankan 'list'.")
    with path.open("rb") as f:
        validate_pdf_stream(f)


def store_document_file(
    source: str | Path, doc_id: int, doc_name: str, version: int, target_dir: Path, move: bool = False
) -> Path:
    """Menyimpan file fisik dokumen ke arsip DocSeal dengan nama unik per doc_id, lalu mencatat path-nya.

    move=True memindahkan file (unggahan sementara dari web); move=False menyalin (berkas milik pengguna di CLI).
    """
    src_path = Path(source)
    ext = src_path.suffix.lower() or ".pdf"
    final_name = f"doc{doc_id}_{secure_filename(Path(doc_name).name) or 'Dokumen'}_v{version}{ext}"
    final_path = resolve_safe_path(final_name, target_dir=target_dir, root_dir=target_dir)
    final_path.parent.mkdir(parents=True, exist_ok=True)
    if move:
        src_path.replace(final_path)
    else:
        shutil.copy2(src_path, final_path)
    with db_session() as conn:
        conn.execute("UPDATE documents SET file_path = ? WHERE doc_id = ?", (str(final_path), doc_id))
    return final_path


def calculate_sha256(file_path: str | Path) -> str:
    """Menghitung fingerprint SHA-256 per 4KB chunk dengan batas ukuran anti-DoS."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Berkas tidak ditemukan: {path}")
    if not path.is_file():
        raise ValueError(f"'{path}' adalah folder, bukan file. Sebutkan nama file PDF-nya.")
    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("Ukuran berkas melebihi batas keamanan maksimum.")

    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4096):
            digest.update(chunk)
    return digest.hexdigest()


def is_path_registered(file_path: str | Path) -> bool:
    """Mengecek apakah sebuah path sudah menjadi file fisik dokumen terdaftar (agar tidak ditimpa)."""
    target = str(Path(file_path).resolve())
    with db_session() as conn:
        paths = [r["file_path"] for r in conn.execute("SELECT file_path FROM documents WHERE approval_status != 'REJECTED'")]
    return any(str(Path(p).resolve()) == target for p in paths)


def register_document(
    file_path: str | Path, doc_name: str, user_id: int
) -> dict[str, Any]:
    """Mendaftarkan dokumen (APPROVED otomatis untuk Admin/Operator, PENDING untuk Staf)."""
    file_hash = calculate_sha256(file_path)

    with db_session() as conn:
        user_row = conn.execute("SELECT role FROM users WHERE user_id = ?", (user_id,)).fetchone()
        auto_approve = bool(user_row and has_permission(user_row["role"], "APPROVE"))
        approval_status = "APPROVED" if auto_approve else "PENDING"

        if dup := conn.execute(
            "SELECT * FROM documents WHERE sha256_hash = ? AND approval_status != 'REJECTED'",
            (file_hash,),
        ).fetchone():
            dup_data = dict(dup)
        else:
            dup_data = None
            (new_version,) = conn.execute(
                "SELECT COALESCE(MAX(version), 0) + 1 FROM documents WHERE doc_name = ? AND approval_status != 'REJECTED'",
                (doc_name,),
            ).fetchone()
            doc_id = conn.execute(
                "INSERT INTO documents (doc_name, file_path, sha256_hash, version, approval_status, uploaded_by, approved_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (doc_name, str(file_path), file_hash, new_version, approval_status, user_id, user_id if auto_approve else None),
            ).lastrowid

    if dup_data:
        log_action(
            user_id,
            "UPLOAD",
            "DUPLICATE_REJECTED",
            doc_id=dup_data["doc_id"],
            details=f"File identik dengan {dup_data['doc_name']} (v{dup_data['version']})",
        )
        return {
            "status": "DUPLICATE",
            "message": f"File ini sama persis dengan dokumen '{dup_data['doc_name']}' (v{dup_data['version']}) yang sudah terdaftar, jadi tidak didaftarkan lagi.",
            "sha256": file_hash,
        }

    status = ("NEW_VERSION" if new_version > 1 else "NEW_DOCUMENT") if auto_approve else "PENDING_APPROVAL"
    msg = (
        f"Berhasil disimpan sebagai {doc_name} (v{new_version})"
        if auto_approve
        else f"Dokumen {doc_name} (v{new_version}) masuk antrean PENDING menunggu persetujuan Admin/Operator"
    )
    log_action(user_id, "UPLOAD", status, doc_id=doc_id, details=f"Terdaftar sebagai {doc_name} v{new_version} [{approval_status}]")
    return {
        "status": status,
        "approval_status": approval_status,
        "doc_id": doc_id,
        "version": new_version,
        "sha256": file_hash,
        "message": msg,
    }


def review_document(doc_id: int, approve: bool, reviewer_id: int) -> dict[str, Any]:
    """Menyetujui (APPROVED) atau menolak (REJECTED) pengajuan dokumen berstatus PENDING."""
    new_status = "APPROVED" if approve else "REJECTED"
    with db_session() as conn:
        if not (doc := conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()):
            raise ValueError(f"Dokumen ID {doc_id} tidak ditemukan.")
        if doc["approval_status"] != "PENDING":
            raise ValueError(f"Dokumen ID {doc_id} sudah berstatus {doc['approval_status']} (bukan PENDING).")
        conn.execute(
            "UPDATE documents SET approval_status = ?, approved_by = ? WHERE doc_id = ?",
            (new_status, reviewer_id, doc_id),
        )

    action = "APPROVE" if approve else "REJECT"
    label = "disetujui" if approve else "ditolak"
    log_action(
        reviewer_id,
        action,
        new_status,
        doc_id=doc_id,
        details=f"Pengajuan {doc['doc_name']} (v{doc['version']}) {label}",
    )
    return {
        "doc_id": doc_id,
        "doc_name": doc["doc_name"],
        "version": doc["version"],
        "approval_status": new_status,
        "message": f"Dokumen '{doc['doc_name']}' (v{doc['version']}) berhasil {label} [{new_status}].",
    }


def verify_document_integrity(
    doc_id: int, target_file_path: str | Path, user_id: int
) -> dict[str, Any]:
    """Membandingkan hash SHA-256 file uji terhadap referensi database yang sudah APPROVED."""
    with db_session() as conn:
        if not (doc := conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()):
            raise ValueError(f"Dokumen dengan ID {doc_id} tidak ditemukan di database.")
        if doc["approval_status"] != "APPROVED":
            raise ValueError(f"Dokumen ID {doc_id} masih berstatus {doc['approval_status']} (belum disetujui).")

    expected_hash = doc["sha256_hash"]
    current_hash = calculate_sha256(target_file_path)
    is_valid = current_hash == expected_hash
    status = "VALID" if is_valid else "MODIFIED"

    log_action(
        user_id,
        "VERIFY",
        status,
        doc_id=doc_id,
        details="Hash cocok" if is_valid else f"Mismatch! DB: {expected_hash[:10]}... vs File: {current_hash[:10]}...",
    )
    return {
        "doc_id": doc_id,
        "doc_name": doc["doc_name"],
        "version": doc["version"],
        "is_valid": is_valid,
        "status": status,
        "expected_hash": expected_hash,
        "current_hash": current_hash,
    }


def _inspect_doc_row(doc: Any) -> dict[str, Any]:
    """Memeriksa eksistensi dan kecocokan hash satu berkas dokumen di media penyimpanan."""
    fpath, expected = Path(doc["file_path"]), doc["sha256_hash"]
    if not fpath.exists():
        current, status = "-", "MISSING"
    else:
        current = calculate_sha256(fpath)
        status = "VALID" if current == expected else "MODIFIED"

    return {
        "doc_id": doc["doc_id"],
        "doc_name": doc["doc_name"],
        "version": doc["version"],
        "file_path": str(fpath),
        "expected_hash": expected,
        "current_hash": current,
        "status": status,
    }


def scan_all_documents_integrity(user_id: int) -> dict[str, Any]:
    """Memindai keutuhan seluruh arsip terdaftar untuk mendeteksi manipulasi langsung di disk."""
    with db_session() as conn:
        docs = conn.execute("SELECT * FROM documents WHERE approval_status = 'APPROVED' ORDER BY doc_id ASC").fetchall()

    results = [_inspect_doc_row(doc) for doc in docs]
    counts = Counter(item["status"] for item in results)
    valid_count, modified_count, missing_count = counts["VALID"], counts["MODIFIED"], counts["MISSING"]
    overall_status = "ALL_VALID" if not (modified_count or missing_count) else "ANOMALY_DETECTED"

    log_action(
        user_id,
        "BATCH_SCAN",
        overall_status,
        details=f"Total: {len(results)} | Valid: {valid_count} | Modified: {modified_count} | Missing: {missing_count}",
    )
    return {
        "total": len(results),
        "valid_count": valid_count,
        "modified_count": modified_count,
        "missing_count": missing_count,
        "overall_status": overall_status,
        "results": results,
    }
