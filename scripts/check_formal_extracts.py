#!/usr/bin/env python3
"""Check that marked formal test extracts match the locked verifier source."""

import re
import sys
from pathlib import Path
from textwrap import dedent


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/GlauxSlhVerifier.sol"
ALLOWED_SUBSTITUTIONS = {("wots-step", "2", "target")}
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


def expected_extract(source_lines, marker, location):
    if marker["source"] != SOURCE:
        raise ValueError(f"{location}: source path is not allowlisted")
    start, end = int(marker["start"]), int(marker["end"])
    if not 1 <= start <= end <= len(source_lines):
        raise ValueError(f"{location}: source line range is out of bounds")

    expected = dedent("".join(source_lines[start - 1 : end]))
    old, new = marker["old"], marker["new"]
    if old is not None:
        if (marker["name"], old, new) not in ALLOWED_SUBSTITUTIONS:
            raise ValueError(f"{location}: substitution is not allowlisted")
        expected, count = re.subn(rf"(?<![\w$]){re.escape(old)}(?![\w$])", new, expected)
        if count != 1:
            raise ValueError(f"{location}: substitution matched {count} tokens instead of one")
    return expected


def check_extracts(root):
    source_lines = read_lines(root / SOURCE)
    seen = set()
    for path in sorted((root / "test/formal").glob("*.t.sol")):
        lines = read_lines(path)
        active = None
        for line_number, line in enumerate(lines, start=1):
            if "@formal-extract" not in line:
                continue
            location = f"{path.relative_to(root)}:{line_number}"
            directive = line.rstrip("\r\n")
            if marker := BEGIN.fullmatch(directive):
                name = marker["name"]
                if active is not None:
                    raise ValueError(f"{location}: nested extract {name}")
                if name in seen:
                    raise ValueError(f"{location}: duplicate extract {name}")
                expected = expected_extract(source_lines, marker, location)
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
    if not seen:
        raise ValueError("no formal extracts found")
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
