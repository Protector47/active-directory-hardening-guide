#!/usr/bin/env python3
"""Validate the control catalog, related files, dashes, and local Markdown links."""

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:
    import yaml
except ImportError:
    print("error: PyYAML is required; install requirements.txt", file=sys.stderr)
    raise SystemExit(2)

FIELDS = {"id", "title", "domain", "severity", "rationale", "implementation", "verify", "references"}
SEVERITIES = {"low", "medium", "high", "critical"}
DASHES = {"\u2013": "en dash", "\u2014": "em dash"}
ALLOWED_HOSTS = {
    "learn.microsoft.com", "www.cisecurity.org", "cyber.gouv.fr",
    "www.ssi.gouv.fr", "cyber.gouv.fr",
}
SKIP = {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules"}


class UniqueLoader(yaml.SafeLoader):
    pass


def unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in result
        except TypeError as exc:
            raise yaml.YAMLError("unhashable mapping key") from exc
        if duplicate:
            raise yaml.YAMLError("duplicate key: %s" % key)
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def repo_files(root):
    for path in sorted(root.rglob("*")):
        if path.is_file() and not any(part in SKIP for part in path.relative_to(root).parts):
            yield path


def valid_reference(value):
    if not nonempty(value):
        return False
    parts = urlsplit(value)
    return parts.scheme == "https" and parts.hostname in ALLOWED_HOSTS and not parts.username and not parts.password


def strip_fences(text):
    lines = []
    fence = False
    for line in text.splitlines():
        if line.lstrip().startswith(chr(96) * 3):
            fence = not fence
            continue
        if not fence:
            lines.append(line)
    return "\n".join(lines)


def validate(root):
    root = Path(root)
    errors = []
    controls = {}
    control_files = sorted((root / "controls").glob("*.y*ml"))
    if not control_files:
        errors.append("no control catalog files found")

    for path in control_files:
        rel = path.relative_to(root)
        try:
            data = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueLoader)
        except (yaml.YAMLError, UnicodeError) as exc:
            errors.append("%s: invalid YAML: %s" % (rel, exc))
            continue
        if not isinstance(data, dict) or set(data) != {"controls"} or not isinstance(data["controls"], list):
            errors.append("%s: expected an object containing a controls list" % rel)
            continue
        if not data["controls"]:
            errors.append("%s: controls list is empty" % rel)
        for index, c in enumerate(data["controls"]):
            where = "%s[%d]" % (rel, index)
            if not isinstance(c, dict):
                errors.append("%s: control must be an object" % where)
                continue
            missing = FIELDS - set(c)
            extra = set(c) - FIELDS
            if missing:
                errors.append("%s: missing fields: %s" % (where, ", ".join(sorted(missing))))
            if extra:
                errors.append("%s: unknown fields: %s" % (where, ", ".join(sorted(map(str, extra)))))
            cid = c.get("id")
            if not isinstance(cid, str) or not re.fullmatch(r"ADH-\d{2}", cid):
                errors.append("%s: invalid control id" % where)
            elif cid in controls:
                errors.append("%s: duplicate control id %s" % (where, cid))
            else:
                controls[cid] = c
            for field in ("title", "domain", "rationale", "verify"):
                if field in c and not nonempty(c[field]):
                    errors.append("%s: %s must be a nonempty string" % (where, field))
            if c.get("severity") not in SEVERITIES:
                errors.append("%s: invalid severity" % where)
            impl = c.get("implementation")
            if not isinstance(impl, list) or not impl or not all(nonempty(i) for i in impl):
                errors.append("%s: implementation must be a nonempty list of strings" % where)
            refs = c.get("references")
            if not isinstance(refs, list) or not refs or not all(valid_reference(r) for r in refs):
                errors.append("%s: references must be HTTPS links to Microsoft Learn, CIS, or ANSSI" % where)
            elif len(set(refs)) != len(refs):
                errors.append("%s: duplicate references" % where)

    ids = sorted(controls)
    expected = ["ADH-%02d" % n for n in range(1, len(ids) + 1)]
    if ids != expected:
        errors.append("control IDs must be contiguous starting at ADH-01")

    metadata_path = root / "tools/adcheck/controls.json"
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        expected_meta = {
            cid: {k: c.get(k) for k in ("title", "domain", "severity")}
            for cid, c in sorted(controls.items())
        }
        if metadata != expected_meta:
            errors.append("tools/adcheck/controls.json does not match the control catalog")
    except (OSError, ValueError) as exc:
        errors.append("cannot read checker metadata: %s" % exc)

    for path in repo_files(root):
        rel = path.relative_to(root)
        if path.suffix.lower() not in {".md", ".yaml", ".yml"}:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeError:
            errors.append("%s: file is not UTF-8" % rel)
            continue
        for n, line in enumerate(content.splitlines(), 1):
            for char, name in DASHES.items():
                if char in line:
                    errors.append("%s:%d: contains %s" % (rel, n, name))
        if path.suffix.lower() in {".yaml", ".yml"} and path.parent != root / "controls":
            try:
                yaml.load(content, Loader=UniqueLoader)
            except yaml.YAMLError as exc:
                errors.append("%s: invalid YAML: %s" % (rel, exc))
        if path.suffix.lower() == ".md":
            body = strip_fences(content)
            links = re.findall(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", body)
            links += re.findall(r"""(?:src|href)=["']([^"']+)["']""", body)
            for link in links:
                parts = urlsplit(link)
                if parts.scheme or parts.netloc or not parts.path:
                    continue
                target = (root / unquote(parts.path).lstrip("/")) if parts.path.startswith("/") else path.parent / unquote(parts.path)
                if not target.exists():
                    errors.append("%s: broken local link: %s" % (rel, link))

        for match in re.finditer(r"\bADH-\d{2}\b", content):
            if match.group(0) not in controls:
                errors.append("%s: unknown control reference %s" % (rel, match.group(0)))

    return errors, len(controls)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    errors, count = validate(args.root)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print("%d validation error(s)" % len(errors), file=sys.stderr)
        return 1
    print("Validated %d controls; no errors." % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
