#!/usr/bin/env python3
"""Check that marked formal test extracts match the locked verifier source."""

import re
import sys
from pathlib import Path
from textwrap import dedent


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/GlauxSlhVerifier.sol"
# Every entry is required. Pinning the range and substitution here prevents a marker
# from narrowing its own coverage.
EXTRACTS = {
    "node-at": (64, 66, None),
    "wots-step": (122, 128, ("2", "target")),
    "wots-step-precompile": (122, 128, None),
    "wots-store": (130, 130, None),
}
BEGIN = re.compile(
    r"[ \t]*// @formal-extract:(?P<name>[A-Za-z0-9_-]+):begin "
    r"(?P<source>[^:\s]+):(?P<start>[0-9]+)-(?P<end>[0-9]+)"
    r"(?: subst=(?P<old>[A-Za-z0-9_]+)->(?P<new>[A-Za-z0-9_]+))?[ \t]*"
)
END = re.compile(r"[ \t]*// @formal-extract:(?P<name>[A-Za-z0-9_-]+):end[ \t]*")


def read_lines(path):
    # Keep line endings intact so parity also covers whitespace within an extract.
    with path.open(encoding="utf-8", newline="") as source:
        return source.readlines()


def substitute(text, old, new, location):
    matches = list(re.finditer(rf"(?<![\w$]){re.escape(old)}(?![\w$])", text))
    if len(matches) != 1:
        raise ValueError(f"{location}: substitution matched {len(matches)} tokens instead of one")
    start, end = matches[0].span()
    if "//" in text[text.rfind("\n", 0, start) + 1 : start]:
        raise ValueError(f"{location}: substitution matched a comment")
    return text[:start] + new + text[end:]


def expected_extract(source_lines, marker, extracts, location):
    if marker["source"] != SOURCE:
        raise ValueError(f"{location}: source path is not allowlisted")
    name = marker["name"]
    if name not in extracts:
        raise ValueError(f"{location}: extract {name} is not registered")
    start, end = int(marker["start"]), int(marker["end"])
    if not 1 <= start <= end <= len(source_lines):
        raise ValueError(f"{location}: source line range is out of bounds")

    registered_start, registered_end, registered_substitution = extracts[name]
    if (start, end) != (registered_start, registered_end):
        raise ValueError(f"{location}: source line range is not allowlisted")
    substitution = None if marker["old"] is None else (marker["old"], marker["new"])
    if substitution != registered_substitution:
        raise ValueError(f"{location}: substitution is not allowlisted")

    expected = dedent("".join(source_lines[start - 1 : end]))
    if substitution is not None:
        expected = substitute(expected, *substitution, location)
    return expected


def check_extracts(root, extracts=EXTRACTS):
    source_lines = read_lines(root / SOURCE)
    seen = set()
    for path in sorted((root / "test/formal").rglob("*.sol")):
        lines = read_lines(path)
        active = None
        for line_number, line in enumerate(lines, start=1):
            if "@formal-extract" not in line:
                continue
            location = f"{path.relative_to(root)}:{line_number}"
            # A block comment could disable an extract while its text still matches.
            if any("/*" in text for text in lines):
                raise ValueError(f"{location}: block comment in a file with formal extracts")
            directive = line.rstrip("\r\n")
            if marker := BEGIN.fullmatch(directive):
                name = marker["name"]
                if active is not None:
                    raise ValueError(f"{location}: nested extract {name}")
                if name in seen:
                    raise ValueError(f"{location}: duplicate extract {name}")
                expected = expected_extract(source_lines, marker, extracts, location)
                active = name, line_number, expected
                seen.add(name)
            elif marker := END.fullmatch(directive):
                name = marker["name"]
                if active is None or active[0] != name:
                    raise ValueError(f"{location}: unmatched end marker for {name}")
                _, begin, expected = active
                actual = dedent("".join(lines[begin : line_number - 1]))
                if actual != expected:
                    raise ValueError(f"{location}: extract {name} differs from the verifier source")
                active = None
            else:
                raise ValueError(f"{location}: invalid formal extract marker")
        if active is not None:
            name, begin, _ = active
            raise ValueError(f"{path.relative_to(root)}:{begin}: unclosed extract {name}")
    missing = extracts.keys() - seen
    if missing:
        raise ValueError(f"missing formal extracts: {', '.join(sorted(missing))}")
    return len(seen)


def main():
    try:
        count = check_extracts(ROOT)
    except (OSError, ValueError) as error:
        print(f"Formal extract parity check failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified formal extracts ({count}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
