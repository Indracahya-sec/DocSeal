from datetime import datetime, timezone
from typing import Any


def to_local_time(value: Any) -> str:
    """Mengubah timestamp SQLite (CURRENT_TIMESTAMP, selalu UTC) ke waktu lokal server, mis. '2026-12-13 02:17:53 WITA'.

    Nilai yang tidak bisa dibaca dikembalikan apa adanya agar tampilan tidak pernah gagal.
    """
    if value is None or value == "":
        return "-"
    try:
        utc_dt = datetime.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return str(value)
    return utc_dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
