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
EXACT = {"wots-step": (2, 3, None)}
SUBSTITUTED = {"wots-step": (2, 3, ("2", "target"))}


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

    def assert_rejected(self, extract, error, extracts=EXACT):
        self.formal.write_text(extract, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, error):
            check_extracts(self.root, extracts)

    def test_exact_extract(self):
        self.formal.write_text(EXTRACT, encoding="utf-8")
        self.assertEqual(check_extracts(self.root, EXACT), 1)

    def test_allowlisted_substitution(self):
        self.formal.write_text(SUBSTITUTED_EXTRACT, encoding="utf-8")
        self.assertEqual(check_extracts(self.root, SUBSTITUTED), 1)

    def test_one_byte_mutation(self):
        self.assert_rejected(EXTRACT.replace("p, 85", "p, 84"), "differs from the verifier source")

    def test_line_and_whitespace_drift(self):
        for label, extract in (
            ("extra line", EXTRACT.replace("    if iszero", "    mstore(p, 0)\n    if iszero")),
            ("missing line", EXTRACT.replace("    mstore8(add(p, 85), j)\n", "")),
            ("trailing space", EXTRACT.replace("j)\n", "j) \n")),
            ("trailing comment", EXTRACT.replace("j)\n", "j) // Changed.\n")),
        ):
            with self.subTest(label):
                self.assert_rejected(extract, "differs from the verifier source")

    def test_missing_extracts(self):
        self.assert_rejected("mstore8(add(p, 85), j)\n", "missing formal extracts: wots-step")
        self.assert_rejected(EXTRACT, "missing formal extracts: other", EXACT | {"other": (2, 3, None)})

    def test_unregistered_extract(self):
        self.assert_rejected(EXTRACT.replace("wots-step", "other"), "extract other is not registered")

    def test_narrowed_range(self):
        begin, store, call, end = EXTRACT.splitlines(keepends=True)
        changed_call = call.replace("102", "101")
        self.assert_rejected(
            begin.replace(":2-3", ":2-2") + store + end + changed_call, "source line range is not allowlisted"
        )

    def test_block_comment(self):
        self.assert_rejected("/*\n" + EXTRACT + "*/\n", "block comment")

    def test_nested_directory_and_helper_file(self):
        helper = self.formal.parent / "helpers/Helper.sol"
        helper.parent.mkdir()
        helper.write_text(EXTRACT.replace("p, 85", "p, 84"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "differs from the verifier source"):
            check_extracts(self.root, EXACT)

    def test_invalid_substitution(self):
        for extract, extracts in (
            (SUBSTITUTED_EXTRACT.replace("2->target", "2->other"), SUBSTITUTED),
            (EXTRACT, SUBSTITUTED),
            (SUBSTITUTED_EXTRACT, EXACT),
        ):
            with self.subTest(extract=extract, extracts=extracts):
                self.assert_rejected(extract, "substitution is not allowlisted", extracts)
        self.assert_rejected(
            SUBSTITUTED_EXTRACT.replace("2->target", "2=target"), "invalid formal extract marker", SUBSTITUTED
        )

    def test_substitution_requires_one_token(self):
        original = self.source.read_text(encoding="utf-8")
        for new_source, count in ((original.replace("gas(), 2,", "gas(), 3,"), 0), (original.replace("85", "2"), 2)):
            with self.subTest(count=count):
                self.source.write_text(new_source, encoding="utf-8")
                self.assert_rejected(SUBSTITUTED_EXTRACT, f"substitution matched {count} tokens", SUBSTITUTED)

    def test_substitution_rejects_comment_token(self):
        original = self.source.read_text(encoding="utf-8")
        self.source.write_text(
            original.replace("gas(), 2,", "gas(), 3,").replace("j)\n", "j) // Precompile 2.\n"), encoding="utf-8"
        )
        self.assert_rejected(SUBSTITUTED_EXTRACT, "substitution matched a comment", SUBSTITUTED)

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
        for source in ("src/Other.sol", f"../{SOURCE}", "src/../src/GlauxSlhVerifier.sol"):
            with self.subTest(source=source):
                self.assert_rejected(EXTRACT.replace(SOURCE, source), "source path is not allowlisted")
        for line_range in ("0-3", "3-2", "2-4"):
            with self.subTest(line_range=line_range):
                self.assert_rejected(EXTRACT.replace("2-3", line_range), "source line range is out of bounds")


if __name__ == "__main__":
    unittest.main()
