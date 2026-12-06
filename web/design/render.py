"""Inline Phosphor icons into the page templates: {{icon:name}} or {{icon:name:size}}.

Usage, from the repository root:
    PHOSPHOR=<path to @phosphor-icons/core 2.1.1>/assets/regular \
    python3 web/design/render.py web/design/index.html.tmpl web/index.html \
        web/design/privacy.html.tmpl web/privacy.html web/design/404.html.tmpl web/404.html
"""
import os
import re
import sys
from pathlib import Path

ICONS = Path(os.environ["PHOSPHOR"])


def svg(name: str, size: str | None) -> str:
    raw = (ICONS / f"{name}.svg").read_text()
    inner = re.search(r"<svg[^>]*>(.*)</svg>", raw, re.S).group(1).strip()
    cls = "icon" + (f" {size}" if size else "")
    return (f'<svg class="{cls}" aria-hidden="true" focusable="false" '
            f'viewBox="0 0 256 256" fill="currentColor">{inner}</svg>')


for src, dst in zip(sys.argv[1::2], sys.argv[2::2]):
    text = Path(src).read_text()
    out = re.sub(r"\{\{icon:([a-z0-9-]+)(?::([a-z]+))?\}\}", lambda m: svg(m[1], m[2]), text)
    assert "{{" not in out, "unrendered placeholder"
    Path(dst).write_text(out)
    print(f"{dst}: {len(out)} bytes")
