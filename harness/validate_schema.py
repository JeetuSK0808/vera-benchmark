#!/usr/bin/env python3
# VERA schema conformance checker (WORKING NAME - Jeetu to approve or rename).
#
# Validates the VERA labeled entries against ../schema/entry.schema.json using a
# small, self-contained JSON Schema evaluator. This is a companion to
# score.py --validate (which does lightweight structural checks only): this tool
# checks the entries against the actual JSON Schema document, so a drift between
# the schema and the data is caught without pulling in the third-party
# `jsonschema` package.
#
# Design constraints (hard, same as score.py):
#   * Python 3 standard library ONLY. No third-party packages.
#   * No network access of any kind.
#   * Deterministic. A built-in self-test runs with --selftest.
#   * Python 3.9 compatible.
#
# Author: Satyajeeth Suresh Kannan. Built with AI assistance (Claude).
# No emojis anywhere by project rule.
#
# ----------------------------------------------------------------------------
# Supported JSON Schema subset
# ----------------------------------------------------------------------------
# This evaluator implements exactly the keywords that entry.schema.json uses.
# It is NOT a general JSON Schema implementation. Supported assertion keywords:
#
#   type                 string or list of strings; one of
#                        object, array, string, number, integer, boolean, null.
#                        (Python bool is NOT accepted for number/integer; null
#                        means JSON null / Python None.)
#   required             list of property names that must be present on an object
#   properties           per-property subschemas (validated when the key present)
#   additionalProperties when false, forbids keys not named in `properties`
#   enum                 instance must equal one of the listed values
#   pattern              string must match the regex (re.search semantics; the
#                        schema anchors its patterns with ^...$)
#   items                single subschema applied to every array element
#   minItems             minimum array length
#   minLength            minimum string length
#   format               only "uri" is asserted, and only for string instances
#                        (a loose "scheme:" check; non-strings are ignored, as
#                        JSON Schema applies format to strings only)
#
# Annotation-only keywords ($schema, $id, title, description, $comment) are
# ignored. Any other keyword is ignored (and reported once as an unsupported
# keyword note) so that a future schema change degrades loudly rather than
# silently passing. The exact supported set is asserted by --selftest.
#
# ----------------------------------------------------------------------------
# Usage
# ----------------------------------------------------------------------------
#   python3 harness/validate_schema.py --selftest
#   python3 harness/validate_schema.py                      # schema+data defaults
#   python3 harness/validate_schema.py --data data/seed
#   python3 harness/validate_schema.py --schema schema/entry.schema.json \
#                                      --data data/seed/mcp-inspector-cve-2025-49596.json
#   python3 harness/validate_schema.py --data data/seed --json
#
# Exit status: 0 all valid, 1 a usage/data error or any validation failure,
# 2 a failed self-test.

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SCHEMA = os.path.normpath(os.path.join(HERE, "..", "schema", "entry.schema.json"))
DEFAULT_DATA = os.path.normpath(os.path.join(HERE, "..", "data", "seed"))

# Assertion + annotation keywords this evaluator understands. Anything outside
# this set is reported as an unsupported-keyword note (see _unsupported_keywords).
SUPPORTED_KEYWORDS = frozenset({
    "type", "required", "properties", "additionalProperties",
    "enum", "pattern", "items", "minItems", "minLength", "format",
})
ANNOTATION_KEYWORDS = frozenset({"$schema", "$id", "title", "description", "$comment"})

_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


# ----------------------------------------------------------------------------
# Type checking
# ----------------------------------------------------------------------------
def _json_type_matches(instance, type_name):
    """True if `instance` has JSON type `type_name`.

    Python bool is a subclass of int; JSON Schema treats booleans as a distinct
    type, so a bool is NOT a valid number/integer here, and 1 is NOT a boolean.
    """
    if type_name == "object":
        return isinstance(instance, dict)
    if type_name == "array":
        return isinstance(instance, list)
    if type_name == "string":
        return isinstance(instance, str)
    if type_name == "boolean":
        return isinstance(instance, bool)
    if type_name == "null":
        return instance is None
    if type_name == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if type_name == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    # Unknown type name in the schema: do not silently pass.
    return False


def _check_type(instance, type_spec, path, errors):
    if isinstance(type_spec, str):
        allowed = [type_spec]
    elif isinstance(type_spec, list):
        allowed = type_spec
    else:
        errors.append("%s: schema 'type' must be a string or list of strings" % (path or "/"))
        return
    for t in allowed:
        if _json_type_matches(instance, t):
            return
    errors.append(
        "%s: type mismatch - got %s, expected %s"
        % (path or "/", _type_of(instance), "/".join(allowed))
    )


def _type_of(instance):
    if instance is None:
        return "null"
    if isinstance(instance, bool):
        return "boolean"
    if isinstance(instance, str):
        return "string"
    if isinstance(instance, dict):
        return "object"
    if isinstance(instance, list):
        return "array"
    if isinstance(instance, int):
        return "integer"
    if isinstance(instance, float):
        return "number"
    return type(instance).__name__


# ----------------------------------------------------------------------------
# Core validator
# ----------------------------------------------------------------------------
def _unsupported_keywords(schema):
    out = []
    for k in schema:
        if k in SUPPORTED_KEYWORDS or k in ANNOTATION_KEYWORDS:
            continue
        out.append(k)
    return out


def validate(instance, schema, path="", notes=None):
    """Validate `instance` against `schema`. Return a list of error strings.

    `path` is a JSON-pointer-ish location used in messages. `notes` collects
    one-off advisories (e.g. unsupported keywords) and is optional.
    """
    errors = []
    if not isinstance(schema, dict):
        errors.append("%s: schema node is not an object" % (path or "/"))
        return errors

    if notes is not None:
        for k in _unsupported_keywords(schema):
            msg = "unsupported schema keyword %r at %s (ignored)" % (k, path or "/")
            if msg not in notes:
                notes.append(msg)

    # type
    if "type" in schema:
        _check_type(instance, schema["type"], path, errors)

    # enum
    if "enum" in schema:
        if instance not in schema["enum"]:
            errors.append(
                "%s: value %r not in enum %r" % (path or "/", instance, schema["enum"])
            )

    # string constraints
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(
                "%s: string shorter than minLength %d (len=%d)"
                % (path or "/", schema["minLength"], len(instance))
            )
        if "pattern" in schema:
            try:
                if re.search(schema["pattern"], instance) is None:
                    errors.append(
                        "%s: string %r does not match pattern %r"
                        % (path or "/", instance, schema["pattern"])
                    )
            except re.error as exc:
                errors.append("%s: invalid regex in schema pattern: %s" % (path or "/", exc))
        if schema.get("format") == "uri":
            if _URI_RE.match(instance) is None:
                errors.append(
                    "%s: string %r is not a uri (expected a 'scheme:' prefix)"
                    % (path or "/", instance)
                )

    # array constraints
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(
                "%s: array shorter than minItems %d (len=%d)"
                % (path or "/", schema["minItems"], len(instance))
            )
        if "items" in schema:
            item_schema = schema["items"]
            for i, item in enumerate(instance):
                errors.extend(validate(item, item_schema, "%s/%d" % (path, i), notes))

    # object constraints
    if isinstance(instance, dict):
        props = schema.get("properties", {})
        required = schema.get("required", [])
        for key in required:
            if key not in instance:
                errors.append("%s: missing required property %r" % (path or "/", key))
        if schema.get("additionalProperties") is False:
            allowed = set(props.keys())
            for key in instance:
                if key not in allowed:
                    errors.append(
                        "%s: additional property %r is not allowed" % (path or "/", key)
                    )
        for key, subschema in props.items():
            if key in instance:
                errors.extend(
                    validate(instance[key], subschema, "%s/%s" % (path, key), notes)
                )

    return errors


# ----------------------------------------------------------------------------
# Loading
# ----------------------------------------------------------------------------
def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid JSON in %s: %s" % (path, exc))


def _entries_in_file(path):
    """Return a list of (label, entry) for a data file.

    Mirrors score.py's loader: a file may hold one entry object or an array of
    entry objects.
    """
    data = load_json(path)
    base = os.path.basename(path)
    if isinstance(data, list):
        return [("%s[%d]" % (base, i), e) for i, e in enumerate(data)]
    if isinstance(data, dict):
        return [(base, data)]
    raise ValueError("%s must hold a JSON object or an array of objects" % path)


def data_files(data_path):
    if os.path.isdir(data_path):
        files = sorted(glob.glob(os.path.join(data_path, "*.json")))
        if not files:
            raise ValueError("no *.json files found in directory: %s" % data_path)
        return files
    if os.path.isfile(data_path):
        return [data_path]
    raise ValueError("data path does not exist: %s" % data_path)


# ----------------------------------------------------------------------------
# Run over a data set
# ----------------------------------------------------------------------------
def validate_dataset(schema, data_path):
    """Validate every entry under data_path. Returns a results dict."""
    results = {"files": [], "n_files": 0, "n_entries": 0, "n_invalid": 0, "notes": []}
    notes = []
    for fp in data_files(data_path):
        results["n_files"] += 1
        try:
            labeled = _entries_in_file(fp)
        except ValueError as exc:
            results["n_invalid"] += 1
            results["files"].append(
                {"file": os.path.basename(fp), "label": os.path.basename(fp),
                 "ok": False, "errors": [str(exc)]}
            )
            continue
        for label, entry in labeled:
            results["n_entries"] += 1
            errs = validate(entry, schema, "", notes)
            if errs:
                results["n_invalid"] += 1
            results["files"].append(
                {
                    "file": os.path.basename(fp),
                    "label": label,
                    "entry_id": entry.get("id") if isinstance(entry, dict) else None,
                    "ok": not errs,
                    "errors": errs,
                }
            )
    results["notes"] = notes
    return results


def format_report(results):
    lines = []
    lines.append("VERA schema conformance")
    lines.append("=" * 32)
    lines.append(
        "checked %d file(s), %d entr(y/ies)"
        % (results["n_files"], results["n_entries"])
    )
    lines.append("")
    for rec in results["files"]:
        if rec["ok"]:
            lines.append("  OK    %s" % rec["label"])
        else:
            lines.append("  FAIL  %s" % rec["label"])
            for e in rec["errors"]:
                lines.append("          - %s" % e)
    lines.append("")
    if results["notes"]:
        lines.append("notes:")
        for n in results["notes"]:
            lines.append("  - %s" % n)
        lines.append("")
    if results["n_invalid"] == 0:
        lines.append("RESULT: OK (%d entr(y/ies) conform to the schema)" % results["n_entries"])
    else:
        lines.append(
            "RESULT: FAIL (%d of %d entr(y/ies) do not conform)"
            % (results["n_invalid"], results["n_entries"])
        )
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# Self-test
# ----------------------------------------------------------------------------
def selftest():
    failures = []

    # The supported keyword set is part of the contract; pin it so an accidental
    # edit that drops or renames a keyword is caught.
    expected_keywords = {
        "type", "required", "properties", "additionalProperties",
        "enum", "pattern", "items", "minItems", "minLength", "format",
    }
    if set(SUPPORTED_KEYWORDS) != expected_keywords:
        failures.append("SUPPORTED_KEYWORDS drifted: %r" % (set(SUPPORTED_KEYWORDS),))

    # A schema exercising every supported keyword.
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["id", "kind", "cwe"],
        "properties": {
            "id": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9-]{2,}$", "minLength": 3},
            "kind": {"type": "string", "enum": ["positive", "negative"]},
            "cwe": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string", "pattern": "^CWE-[0-9]+$"},
            },
            "url": {"type": "string", "format": "uri"},
            "commit": {"type": ["string", "null"]},
            "flag": {"type": "boolean"},
            "count": {"type": "integer"},
            "nested": {
                "type": "object",
                "additionalProperties": False,
                "required": ["x"],
                "properties": {"x": {"type": "string"}},
            },
        },
    }

    def expect_valid(name, inst):
        errs = validate(inst, schema)
        if errs:
            failures.append("%s: expected valid, got errors: %r" % (name, errs))

    def expect_error(name, inst, needle):
        errs = validate(inst, schema)
        if not any(needle in e for e in errs):
            failures.append(
                "%s: expected an error containing %r, got %r" % (name, needle, errs)
            )

    base = {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-346"]}

    expect_valid("fully-valid-minimal", dict(base))
    expect_valid(
        "fully-valid-rich",
        {
            "id": "ABC-1", "kind": "negative", "cwe": ["CWE-346", "CWE-1385"],
            "url": "https://example.org/x", "commit": None, "flag": True,
            "count": 3, "nested": {"x": "y"},
        },
    )
    expect_valid("union-type-string", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "commit": "deadbee"})
    expect_valid("union-type-null", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "commit": None})
    expect_valid("file-uri", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "url": "file:///tmp/x.md"})

    # type
    expect_error("type-mismatch", {"id": 7, "kind": "positive", "cwe": ["CWE-1"]}, "type mismatch")
    expect_error("bool-not-integer", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "count": True}, "type mismatch")
    expect_error("int-not-boolean", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "flag": 1}, "type mismatch")
    expect_error("union-type-bad", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "commit": 5}, "type mismatch")

    # required
    expect_error("missing-required", {"id": "ABC-1", "kind": "positive"}, "missing required property 'cwe'")
    expect_error("missing-required-nested", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "nested": {}}, "missing required property 'x'")

    # enum
    expect_error("enum-violation", {"id": "ABC-1", "kind": "maybe", "cwe": ["CWE-1"]}, "not in enum")

    # additionalProperties
    expect_error("additional-prop", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "extra": 1}, "additional property 'extra'")
    expect_error("additional-prop-nested", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "nested": {"x": "y", "z": 1}}, "additional property 'z'")

    # pattern
    expect_error("pattern-id", {"id": "lower", "kind": "positive", "cwe": ["CWE-1"]}, "does not match pattern")
    expect_error("pattern-items", {"id": "ABC-1", "kind": "positive", "cwe": ["cwe-1"]}, "does not match pattern")

    # minItems / minLength
    expect_error("min-items", {"id": "ABC-1", "kind": "positive", "cwe": []}, "minItems")
    expect_error("min-length", {"id": "AB", "kind": "positive", "cwe": ["CWE-1"]}, "minLength")
    # 'AB' also violates the id pattern (needs 3+ chars); both messages are acceptable,
    # we only asserted that a minLength error is present above.

    # items element path is reported
    expect_error("items-path", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1", "nope"]}, "/cwe/1")

    # format uri
    expect_error("bad-uri", {"id": "ABC-1", "kind": "positive", "cwe": ["CWE-1"], "url": "not a uri"}, "is not a uri")

    # unsupported-keyword note surfaces, does not fail validation
    weird_schema = {"type": "object", "multipleOf": 3, "properties": {}}
    notes = []
    validate({"a": 1}, weird_schema, "", notes)
    if not any("multipleOf" in n for n in notes):
        failures.append("unsupported-keyword note missing for 'multipleOf'")

    # The real project schema must load and be an object, and the synthetic
    # self-test entry used by the scorer should be schema-shaped at the top level.
    if os.path.isfile(DEFAULT_SCHEMA):
        try:
            real = load_json(DEFAULT_SCHEMA)
            if not isinstance(real, dict) or real.get("type") != "object":
                failures.append("project schema did not load as an object schema")
        except ValueError as exc:
            failures.append("project schema failed to load: %s" % exc)

    if failures:
        sys.stderr.write("selftest: FAIL\n")
        for f in failures:
            sys.stderr.write("  - %s\n" % f)
        return False

    print("selftest: PASS")
    print("  exercised type (incl. unions + null + bool/int distinction), required,")
    print("  enum, additionalProperties, pattern, items (+element paths), minItems,")
    print("  minLength, format:uri, nested objects, and unsupported-keyword notes.")
    return True


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="validate_schema.py",
        description="Check VERA labeled entries against schema/entry.schema.json "
                    "(stdlib-only JSON Schema subset evaluator).",
    )
    p.add_argument("--selftest", action="store_true", help="run the built-in self-test and exit")
    p.add_argument("--schema", metavar="PATH", default=DEFAULT_SCHEMA,
                   help="JSON Schema document (default: ../schema/entry.schema.json)")
    p.add_argument("--data", metavar="PATH", default=DEFAULT_DATA,
                   help="a directory of *.json entries or one JSON file (default: ../data/seed)")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of a text report")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.selftest:
        return 0 if selftest() else 2

    try:
        schema = load_json(args.schema)
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1
    if not isinstance(schema, dict):
        sys.stderr.write("error: schema %s is not a JSON object\n" % args.schema)
        return 1

    try:
        results = validate_dataset(schema, args.data)
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1

    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(format_report(results))
    return 0 if results["n_invalid"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
