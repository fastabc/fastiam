#!/usr/bin/env python3
"""Check local file links and Markdown heading anchors in repository Markdown."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys
import unicodedata
from urllib.parse import unquote, urlsplit

# Ignore fenced examples and inline code before recognizing Markdown links.
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
HTML_ANCHOR = re.compile(r'<a\s+[^>]*(?:id|name)=["\']([^"\']+)["\']', re.IGNORECASE)
LINK = re.compile(r'!?\[[^\]\n]*\]\(\s*(<[^>\n]+>|[^\s)]+)(?:\s+"[^"\n]*")?\s*\)')
REFERENCE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
MD_LINK_INLINE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")


def slugify_heading(text: str) -> str:
    """Approximate GitHub-flavored Markdown heading slugification."""
    text = MD_LINK_INLINE.sub(r"\1", text)
    text = text.replace("`", "")
    text = re.sub(r"<[^>]+>", "", text)
    text = text.strip().lower()
    out: list[str] = []
    for ch in text:
        if ch == " ":
            out.append("-")
        elif ch in ("-", "_"):
            out.append(ch)
        else:
            cat = unicodedata.category(ch)
            if cat[0] in ("L", "N"):
                out.append(ch)
    return "".join(out)


def collect_anchors(markdown: str) -> set[str]:
    """Collect GitHub-style heading anchors and explicit HTML anchors from Markdown."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    fence: str | None = None
    for line in markdown.splitlines():
        match = FENCE.match(line)
        if match:
            marker = match[1]
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        for html_match in HTML_ANCHOR.finditer(line):
            anchors.add(html_match[1])
        h_match = HEADING.match(line)
        if h_match:
            base = slugify_heading(h_match[1])
            if not base:
                continue
            n = counts.get(base, 0)
            counts[base] = n + 1
            anchors.add(base if n == 0 else f"{base}-{n}")
    return anchors


def destinations(markdown: str):
    fence: str | None = None
    for line in markdown.splitlines():
        match = FENCE.match(line)
        if match:
            marker = match[1]
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        line = re.sub(r"(`+).*?\1", "", line)
        for match in LINK.finditer(line):
            yield match[1].strip("<>")
        match = REFERENCE.match(line)
        if match:
            yield match[1].strip("<>")


def missing_links(root: Path, files: list[str]):
    anchor_cache: dict[Path, set[str]] = {}

    def get_anchors(path: Path) -> set[str]:
        resolved = path.resolve()
        if resolved not in anchor_cache:
            anchor_cache[resolved] = collect_anchors(resolved.read_text(encoding="utf-8"))
        return anchor_cache[resolved]

    for file in files:
        if not file:
            continue
        source = root / file
        if not source.is_file():  # Include unstaged moves/deletions.
            continue
        for destination in destinations(source.read_text(encoding="utf-8")):
            parsed = urlsplit(destination)
            if parsed.scheme or parsed.netloc:
                continue
            if not parsed.path and not parsed.fragment:
                continue
            if parsed.path:
                path = unquote(parsed.path)
                target = root / path.lstrip("/") if path.startswith("/") else source.parent / path
                if not target.exists():
                    yield f"{file}: missing {destination}"
                    continue
            else:
                target = source
            if parsed.fragment and target.is_file() and target.suffix.lower() == ".md":
                fragment = unquote(parsed.fragment)
                if fragment not in get_anchors(target):
                    yield f"{file}: missing anchor {destination}"


def check(root: Path, files: list[str]) -> bool:
    if not files:
        output = subprocess.check_output(
            [
                "git",
                "-C",
                str(root),
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
                "--",
                "*.md",
                ":(exclude)docs/archive/**",
            ]
        )
        files = sorted({name for name in output.decode().split("\0") if name})
    errors = list(missing_links(root, files))
    for error in errors:
        print(error, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(1 if check(Path.cwd(), sys.argv[1:]) else 0)
