"""Tes tema Web UI: aset harus lokal (offline) dan setiap font yang dirujuk tersedia."""
import re
from pathlib import Path

from src.web.app import app

CSS_PATH = Path(__file__).resolve().parent.parent / "src" / "web" / "static" / "css" / "app.css"


def _css() -> str:
    return CSS_PATH.read_text(encoding="utf-8")


def test_css_has_no_external_urls():
    css = _css()
    assert "http://" not in css
    assert "https://" not in css
    assert "@import" not in css


def test_font_files_served():
    urls = re.findall(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", _css())
    font_urls = [u for u in urls if u.endswith(".woff2")]
    assert font_urls, "app.css harus memuat font lokal lewat @font-face"

    client = app.test_client()
    for rel in font_urls:
        # url() relatif terhadap /static/css/
        path = "/static/" + rel.removeprefix("../")
        resp = client.get(path)
        assert resp.status_code == 200, path
        resp.close()
