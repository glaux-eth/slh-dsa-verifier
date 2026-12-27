import tempfile
import unittest
from pathlib import Path

from scripts.check_formal_extracts import SOURCE, check_extracts


EXTRACT = (
    f"    // @formal-extract:wots-step:begin {SOURCE}:2-3\n"
    "    mstore8(add(p, 85), j)\n"
    "    if iszero(staticcall(gas(), 2, p, 102, add(p, 86), 32)) { revert(0, 0) }\n"
    "    // @formal-extract:wots-step:end\n"
)
SUBSTITUTED_EXTRACT = EXTRACT.replace(":2-3\n", ":2-3 subst=2->target\n").replace("gas(), 2,", "gas(), target,")


class FormalExtractTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / SOURCE
        self.source.parent.mkdir()
        self.source.write_text(
            "// Excluded from the extract.\n"
            "        mstore8(add(p, 85), j)\n"
            "        if iszero(staticcall(gas(), 2, p, 102, add(p, 86), 32)) { revert(0, 0) }\n",
            encoding="utf-8",
        )
        self.formal = self.root / "test/formal/Extract.t.sol"
        self.formal.parent.mkdir(parents=True)

    def assert_rejected(self, extract, error):
        self.formal.write_text(extract, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, error):
            check_extracts(self.root)

    def test_exact_extract(self):
        self.formal.write_text(EXTRACT, encoding="utf-8")
        self.assertEqual(check_extracts(self.root), 1)

    def test_allowlisted_substitution(self):
        self.formal.write_text(SUBSTITUTED_EXTRACT, encoding="utf-8")
        self.assertEqual(check_extracts(self.root), 1)

    def test_one_byte_mutation(self):
        self.assert_rejected(EXTRACT.replace("p, 85", "p, 84"), "differs from the verifier source")

    def test_missing_markers(self):
        self.assert_rejected("mstore8(add(p, 85), j)\n", "no formal extracts found")

    def test_invalid_substitution(self):
        self.assert_rejected(SUBSTITUTED_EXTRACT.replace("2->target", "2->other"), "substitution is not allowlisted")
        self.assert_rejected(SUBSTITUTED_EXTRACT.replace("2->target", "2=target"), "invalid formal extract marker")

    def test_substitution_requires_one_token(self):
        original = self.source.read_text(encoding="utf-8")
        for new_source, count in ((original.replace("gas(), 2,", "gas(), 3,"), 0), (original.replace("85", "2"), 2)):
            with self.subTest(count=count):
                self.source.write_text(new_source, encoding="utf-8")
                self.assert_rejected(SUBSTITUTED_EXTRACT, f"substitution matched {count} tokens")

    def test_unclosed_and_unmatched_markers(self):
        begin, *_, end = EXTRACT.splitlines(keepends=True)
        self.assert_rejected(begin, "unclosed extract")
        self.assert_rejected(end, "unmatched end marker")
        self.assert_rejected(EXTRACT.replace("wots-step:end", "other:end"), "unmatched end marker")

    def test_nested_and_duplicate_markers(self):
        begin = EXTRACT.splitlines(keepends=True)[0]
        self.assert_rejected(begin + EXTRACT, "nested extract")
        self.formal.with_name("Other.t.sol").write_text(EXTRACT, encoding="utf-8")
        self.assert_rejected(EXTRACT, "duplicate extract")

    def test_invalid_source_and_ranges(self):
        self.assert_rejected(EXTRACT.replace(SOURCE, "src/Other.sol"), "source path is not allowlisted")
        for line_range in ("0-3", "3-2", "2-4"):
            with self.subTest(line_range=line_range):
                self.assert_rejected(EXTRACT.replace("2-3", line_range), "source line range is out of bounds")


if __name__ == "__main__":
    unittest.main()
