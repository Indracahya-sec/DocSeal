import argparse
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from src.config import DUMMY_DIR, ensure_directories, resolve_safe_path
from src.core.audit import log_action
from src.core.hasher import is_path_registered

DEFAULT_TITLE = "DOKUMEN SIMULASI PENGUJIAN (DATA DUMMY)"


def _latin1(text: str) -> str:
    return text.encode("latin-1", errors="replace").decode("latin-1")


def sanitize_pdf_filename(name: str) -> str:
    """Membersihkan nama file dokumen dan memastikan ekstensi .pdf."""
    clean = re.sub(r"[^\w\-. ]+", "_", Path(name.strip()).name).strip().replace(" ", "_") or "Dokumen_Dummy"
    return clean if clean.lower().endswith(".pdf") else f"{clean}.pdf"


def create_custom_pdf(
    filename: str,
    content: str,
    title: str = DEFAULT_TITLE,
    output_dir: Path | None = None,
) -> Path:
    """Membuat dokumen PDF dengan penyesuaian paragraf otomatis."""
    ensure_directories()
    target_dir = output_dir or DUMMY_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    pdf = FPDF()
    pdf.set_margins(20, 20, 20)
    pdf.set_auto_page_break(True, 20)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "KEMENTERIAN HAJI DAN UMRAH - KABUPATEN TABANAN", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    pdf.set_font("Helvetica", "I", 10)
    pdf.cell(0, 6, _latin1(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    pdf.ln(2)
    pdf.line(20, pdf.get_y(), 190, pdf.get_y())
    pdf.ln(6)

    pdf.set_font("Helvetica", "", 11)
    lines = (content.replace("\\n", "\n").strip() or "Dokumen simulasi DocSeal.").splitlines()
    for para in lines:
        if stripped := para.strip():
            pdf.multi_cell(0, 7, _latin1(stripped), align="J", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)
        else:
            pdf.ln(3)

    out_path = resolve_safe_path(sanitize_pdf_filename(filename), target_dir=target_dir, root_dir=target_dir)
    if out_path.exists() and is_path_registered(out_path):
        raise ValueError(
            f"Nama '{out_path.stem}' sudah dipakai file dokumen terdaftar. Pakai nama lain agar file itu tidak tertimpa."
        )
    pdf.output(str(out_path))
    print(f"[+] Dokumen PDF berhasil dibuat: {out_path}")
    return out_path


def create_verification_certificate_pdf(
    verify_result: dict[str, Any],
    inspector_username: str,
    inspector_role: str,
    actor_user_id: int,
    output_dir: Path | None = None,
) -> Path:
    """Membuat Berita Acara Hasil Verifikasi SHA-256 dalam format PDF."""
    valid = verify_result["is_valid"]
    now = datetime.now()
    body = (
        f"Nomor Dokumen : #{verify_result['doc_id']} | {verify_result['doc_name']} (v{verify_result['version']})\n"
        f"Waktu & Petugas: {now:%Y-%m-%d %H:%M:%S} WITA | {inspector_username} ({inspector_role.upper()})\n\n"
        f"Status Keaslian: {'VALID (DOKUMEN ASLI 100%)' if valid else 'MODIFIED (TERDETEKSI PERUBAHAN!)'}\n"
        f"SHA-256 DB     : {verify_result['expected_hash']}\n"
        f"SHA-256 Uji    : {verify_result['current_hash']}\n\n"
        f"{'Sidik jari digital cocok 100% dengan database DocSeal. Dokumen sah dan utuh.' if valid else 'Sidik jari digital TIDAK COCOK dengan database DocSeal. Dokumen telah berubah.'}\n\n"
        f"Tabanan, {now:%d-%m-%Y}\nPetugas Verifikasi: ({inspector_username} - {inspector_role.upper()})"
    )
    out = create_custom_pdf(
        filename=f"Berita_Acara_Verifikasi_{verify_result['doc_name']}_v{verify_result['version']}.pdf",
        content=body,
        title="BERITA ACARA VERIFIKASI INTEGRITAS DOKUMEN DIGITAL",
        output_dir=output_dir,
    )
    log_action(actor_user_id, "EXPORT_CERTIFICATE", verify_result["status"], doc_id=verify_result["doc_id"], details=f"Mencetak Berita Acara PDF: {out.name}")
    return out


def generate_all_dummies() -> None:
    """Membangkitkan 3 PDF dummy standar (Asli, Copy Identik, dan Revisi)."""
    base = "Nama Jamaah: I Made Dummy Simulasi\nNIK: 5102010000000001\nNomor Porsi: 5100099901\nAlamat: "
    orig = create_custom_pdf("Berkas_Jamaah_01.pdf", base + "Jl. Pahlawan No. 10, Tabanan")
    shutil.copyfile(orig, DUMMY_DIR / "Berkas_Jamaah_01_Copy.pdf")
    create_custom_pdf("Berkas_Jamaah_01_Revisi.pdf", base + "Jl. Diponegoro No. 99, Kediri, Tabanan (REVISI)")


def interactive_prompt(name: str | None = None) -> Path:
    """Input interaktif ringkas: masukkan nama dokumen dan paragraf isi."""
    print("\n=== GENERATE DOKUMEN PDF ===")
    doc_name = name or input("Nama dokumen [Dokumen_Baru]: ").strip() or "Dokumen_Baru"
    print("Masukkan isi dokumen per paragraf (tekan Enter kosong jika selesai):")
    paragraphs: list[str] = []
    try:
        while line := input("> ").strip():
            paragraphs.append(line)
    except EOFError:
        pass
    return create_custom_pdf(doc_name, "\n\n".join(paragraphs) or "Dokumen simulasi DocSeal.")


def main() -> None:
    p = argparse.ArgumentParser(description="Generator Dokumen PDF DocSeal")
    p.add_argument("-n", "--name", help="Nama dokumen PDF")
    p.add_argument("-i", "--isi", "--content", dest="content", help="Isi paragraf dokumen")
    p.add_argument("--default", action="store_true", help="Buat 3 dokumen dummy standar otomatis")
    args = p.parse_args()

    if args.default:
        generate_all_dummies()
    elif args.content:
        create_custom_pdf(args.name or "Dokumen_Baru", args.content)
    else:
        interactive_prompt(args.name)


if __name__ == "__main__":
    main()
