import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import validate_catalog


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / "controls", self.root / "controls")
        (self.root / "tools/adcheck").mkdir(parents=True)
        shutil.copy(ROOT / "tools/adcheck/controls.json", self.root / "tools/adcheck/controls.json")
        self.file = sorted((self.root / "controls").glob("*.yaml"))[0]

    def change(self, fn):
        data = yaml.safe_load(self.file.read_text())
        fn(data["controls"])
        self.file.write_text(yaml.safe_dump(data, sort_keys=False))

    def assert_error(self, fragment):
        errors, _ = validate_catalog.validate(self.root)
        self.assertTrue(any(fragment in e for e in errors), errors)

    def test_repository_catalog_valid(self):
        errors, count = validate_catalog.validate(ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(count, 60)

    def test_duplicate_id(self):
        self.change(lambda cs: cs[1].update(id=cs[0]["id"]))
        self.assert_error("duplicate control id")

    def test_missing_field(self):
        self.change(lambda cs: cs[0].pop("rationale"))
        self.assert_error("missing fields")

    def test_extra_field(self):
        self.change(lambda cs: cs[0].update(extra="value"))
        self.assert_error("unknown fields")

    def test_invalid_severity(self):
        self.change(lambda cs: cs[0].update(severity="urgent"))
        self.assert_error("invalid severity")

    def test_invalid_reference(self):
        self.change(lambda cs: cs[0].update(references=["https://example.com/doc"]))
        self.assert_error("references must")

    def test_empty_implementation(self):
        self.change(lambda cs: cs[0].update(implementation=[]))
        self.assert_error("implementation must")

    def test_gap_in_ids(self):
        self.change(lambda cs: cs.pop())
        self.assert_error("contiguous")

    def test_duplicate_yaml_key(self):
        with self.file.open("a") as f:
            f.write("\ncontrols: []\n")
        self.assert_error("duplicate key")

    def test_invalid_catalog_structure(self):
        self.file.write_text("- item\n")
        self.assert_error("expected an object")

    def test_markdown_dashes(self):
        for char, name in (("\u2013", "en dash"), ("\u2014", "em dash")):
            with self.subTest(name=name):
                (self.root / "README.md").write_text("Before " + char + " after\n", encoding="utf-8")
                self.assert_error(name)

    def test_yaml_dash(self):
        with self.file.open("a", encoding="utf-8") as f:
            f.write("# Before " + chr(0x2014) + " after" + chr(10))
        self.assert_error("em dash")

    def test_broken_markdown_link(self):
        (self.root / "README.md").write_text("[Missing](missing.md)\n")
        self.assert_error("broken local link")

    def test_broken_html_image(self):
        (self.root / "README.md").write_text('<img src="assets/missing.svg">\n')
        self.assert_error("broken local link")

    def test_valid_external_and_anchor_links(self):
        (self.root / "README.md").write_text("[Web](https://example.com) [Top](#top) [Guide](controls/01-privileged-access.yaml)\n")
        self.assertEqual(validate_catalog.validate(self.root)[0], [])

    def test_unknown_control_reference(self):
        (self.root / "README.md").write_text("See ADH-99.\n")
        self.assert_error("unknown control reference")

    def test_metadata_mismatch(self):
        path = self.root / "tools/adcheck/controls.json"
        data = json.loads(path.read_text())
        data["ADH-01"]["severity"] = "low"
        path.write_text(json.dumps(data))
        self.assert_error("does not match")

    def test_cli_failure(self):
        (self.root / "README.md").write_text("[Missing](missing.md)\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(validate_catalog.main(["--root", str(self.root)]), 1)

    def test_cli_success(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(validate_catalog.main(["--root", str(self.root)]), 0)


if __name__ == "__main__":
    unittest.main()
