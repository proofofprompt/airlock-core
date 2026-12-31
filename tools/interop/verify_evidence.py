#!/usr/bin/env python3
"""
Airlock Core — Independent Interoperability Consumer (Python 3.9+ stdlib only)

Independently verifies `al9.evidence-bundle.v1` bundles with ZERO third-party
dependencies (Python standard library only):
  1. Strict RFC 8259 JSON parser (1 MiB cap, max depth 64, duplicate-key
     rejection including `__proto__`, lone UTF-16 surrogate rejection,
     non-finite number rejection, trailing-data rejection).
  2. RFC 8785 JCS canonicalization (UTF-16-BE code-unit key sorting and
     ES2015+ IEEE-754 shortest round-trip number serialization).
  3. Recomputation of all 5 canonical SHA-256 digests (`descriptorDigest`,
     `buildDigest`, `witnessDigest`, `reportDigest`, `bundleDigest`) plus
     embedded `model.sourceText` SHA-256 verification.
  4. Structural & non-false-pass invariant enforcement (`witness is None` when
     `verdict != "FAIL"`, `len(steps) == len(actions) == stepCount`,
     `len(states) == stepCount + 1`, state-chain continuity).
  5. Emits a structured JSON interoperability report (`al9.interop-report.v1`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

EVIDENCE_BUNDLE_SCHEMA = "al9.evidence-bundle.v1"
INTEROP_REPORT_SCHEMA = "al9.interop-report.v1"

DEFAULT_MAX_IMPORT_BYTES = 1024 * 1024  # 1 MiB = 1,048,576 bytes
DEFAULT_MAX_JSON_DEPTH = 64

VALID_MODES = frozenset({"curated-wasm", "authored-bir"})
VALID_VERDICTS = frozenset(
    {"PASS", "FAIL", "INCONCLUSIVE", "ERROR", "CANCELLED", "COMPILE_ERROR"}
)
VALID_TERMINATION_REASONS = frozenset(
    {
        "EXHAUSTED",
        "VIOLATION_FOUND",
        "STATE_LIMIT",
        "EDGE_LIMIT",
        "DEPTH_LIMIT",
        "STEP_LIMIT",
        "MEMORY_LIMIT",
        "ALLOC_LIMIT",
        "TIME_LIMIT",
        "CANCELLED",
        "COMPILE_ERROR",
        "TRAP",
        "ERROR",
    }
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_SAFE_INT = 9007199254740991  # 2^53 - 1


class StrictJsonError(Exception):
    def __init__(self, code: str, message: str, offset: int = -1) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset


# ---------------------------------------------------------------------------
# 1. Strict RFC 8259 JSON Parser (Independent Recursive-Descent)
# ---------------------------------------------------------------------------


def parse_strict_json(
    text: str,
    *,
    max_bytes: int = DEFAULT_MAX_IMPORT_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> Any:
    if not isinstance(text, str):
        raise StrictJsonError("INVALID_INPUT", "JSON input must be a string.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise StrictJsonError("INVALID_OPTION", "max_bytes must be a positive integer.")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise StrictJsonError("INVALID_OPTION", "max_depth must be a positive integer.")

    # Check raw lone surrogates before UTF-8 encoding
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise StrictJsonError(
                "LONE_SURROGATE",
                f"Raw lone surrogate U+{cp:04X} at offset {idx}.",
                idx,
            )

    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise StrictJsonError(
            "PAYLOAD_TOO_LARGE",
            f"JSON payload ({len(raw_bytes)} bytes) exceeds limit ({max_bytes} bytes).",
            0,
        )

    length = len(text)
    pos = 0

    def skip_ws() -> None:
        nonlocal pos
        while pos < length and text[pos] in (" ", "\t", "\n", "\r"):
            pos += 1

    def parse_hex4() -> int:
        nonlocal pos
        if pos + 4 > length:
            raise StrictJsonError(
                "INVALID_UNICODE_ESCAPE",
                f"Incomplete \\uXXXX escape at offset {pos}.",
                pos,
            )
        chunk = text[pos : pos + 4]
        for i, c in enumerate(chunk):
            if c not in "0123456789abcdefABCDEF":
                raise StrictJsonError(
                    "INVALID_UNICODE_ESCAPE",
                    f"Invalid hex digit in \\u escape at offset {pos + i}.",
                    pos + i,
                )
        pos += 4
        return int(chunk, 16)

    def parse_string() -> str:
        nonlocal pos
        pos += 1  # skip opening '"'
        out: List[str] = []
        while pos < length:
            ch = text[pos]
            cp = ord(ch)
            if ch == '"':
                pos += 1
                return "".join(out)
            if cp < 0x20:
                raise StrictJsonError(
                    "UNESCAPED_CONTROL_CHAR",
                    f"Unescaped control character 0x{cp:x} at offset {pos}.",
                    pos,
                )
            if ch == "\\":
                pos += 1
                if pos >= length:
                    raise StrictJsonError(
                        "UNTERMINATED_ESCAPE", "Unterminated escape sequence.", pos
                    )
                esc = text[pos]
                pos += 1
                if esc == '"':
                    out.append('"')
                elif esc == "\\":
                    out.append("\\")
                elif esc == "/":
                    out.append("/")
                elif esc == "b":
                    out.append("\b")
                elif esc == "f":
                    out.append("\f")
                elif esc == "n":
                    out.append("\n")
                elif esc == "r":
                    out.append("\r")
                elif esc == "t":
                    out.append("\t")
                elif esc == "u":
                    code = parse_hex4()
                    if 0xD800 <= code <= 0xDBFF:
                        if pos + 2 > length or text[pos : pos + 2] != "\\u":
                            raise StrictJsonError(
                                "LONE_SURROGATE",
                                f"Lone high surrogate \\u{code:04x} at offset {pos}.",
                                pos,
                            )
                        pos += 2
                        low = parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise StrictJsonError(
                                "LONE_SURROGATE",
                                f"Invalid low surrogate \\u{low:04x} at offset {pos}.",
                                pos,
                            )
                        combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                        out.append(chr(combined))
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise StrictJsonError(
                            "LONE_SURROGATE",
                            f"Lone low surrogate \\u{code:04x} at offset {pos}.",
                            pos,
                        )
                    else:
                        out.append(chr(code))
                else:
                    raise StrictJsonError(
                        "INVALID_ESCAPE",
                        f"Invalid escape '\\{esc}' at offset {pos - 1}.",
                        pos - 1,
                    )
            else:
                out.append(ch)
                pos += 1
        raise StrictJsonError("UNTERMINATED_STRING", "Unterminated JSON string.", pos)

    def parse_number() -> Any:
        nonlocal pos
        start = pos
        if text[pos] == "-":
            pos += 1
        if pos >= length:
            raise StrictJsonError(
                "INVALID_NUMBER", f"Invalid number at offset {start}.", start
            )
        if text[pos] == "0":
            pos += 1
        elif "1" <= text[pos] <= "9":
            pos += 1
            while pos < length and "0" <= text[pos] <= "9":
                pos += 1
        else:
            raise StrictJsonError(
                "INVALID_NUMBER", f"Invalid number at offset {start}.", start
            )

        is_float = False
        if pos < length and text[pos] == ".":
            is_float = True
            pos += 1
            if pos >= length or not ("0" <= text[pos] <= "9"):
                raise StrictJsonError(
                    "INVALID_NUMBER",
                    f"Invalid fractional number at offset {start}.",
                    start,
                )
            while pos < length and "0" <= text[pos] <= "9":
                pos += 1

        if pos < length and text[pos] in ("e", "E"):
            is_float = True
            pos += 1
            if pos < length and text[pos] in ("+", "-"):
                pos += 1
            if pos >= length or not ("0" <= text[pos] <= "9"):
                raise StrictJsonError(
                    "INVALID_NUMBER",
                    f"Invalid exponent in number at offset {start}.",
                    start,
                )
            while pos < length and "0" <= text[pos] <= "9":
                pos += 1

        raw = text[start:pos]
        fval = float(raw)
        if not math.isfinite(fval):
            raise StrictJsonError(
                "NON_FINITE_NUMBER",
                f"Non-finite number '{raw}' at offset {start}.",
                start,
            )
        if not is_float:
            if raw == "-0":
                return 0
            ival = int(raw)
            if -MAX_SAFE_INT <= ival <= MAX_SAFE_INT:
                return ival
        return fval

    def parse_literal(lit: str, val: Any) -> Any:
        nonlocal pos
        if text.startswith(lit, pos):
            pos += len(lit)
            return val
        raise StrictJsonError(
            "INVALID_LITERAL", f"Invalid literal at offset {pos}.", pos
        )

    def parse_object(depth: int) -> Dict[str, Any]:
        nonlocal pos
        pos += 1  # skip '{'
        skip_ws()
        obj: Dict[str, Any] = {}
        seen_keys: Set[str] = set()
        if pos < length and text[pos] == "}":
            pos += 1
            return obj
        while True:
            skip_ws()
            if pos >= length or text[pos] != '"':
                raise StrictJsonError(
                    "EXPECTED_KEY", f"Expected string key at offset {pos}.", pos
                )
            key_offset = pos
            key = parse_string()
            if key in seen_keys:
                raise StrictJsonError(
                    "DUPLICATE_KEY",
                    f"Duplicate JSON object key {json.dumps(key)} at offset {key_offset}.",
                    key_offset,
                )
            seen_keys.add(key)

            skip_ws()
            if pos >= length or text[pos] != ":":
                raise StrictJsonError(
                    "EXPECTED_COLON", f"Expected ':' after key at offset {pos}.", pos
                )
            pos += 1

            val = parse_value(depth)
            obj[key] = val

            skip_ws()
            if pos >= length:
                raise StrictJsonError(
                    "UNTERMINATED_OBJECT", "Unterminated JSON object.", pos
                )
            sep = text[pos]
            if sep == ",":
                pos += 1
                continue
            if sep == "}":
                pos += 1
                return obj
            raise StrictJsonError(
                "EXPECTED_COMMA_OR_BRACE",
                f"Expected ',' or '}}' at offset {pos}.",
                pos,
            )

    def parse_array(depth: int) -> List[Any]:
        nonlocal pos
        pos += 1  # skip '['
        skip_ws()
        arr: List[Any] = []
        if pos < length and text[pos] == "]":
            pos += 1
            return arr
        while True:
            arr.append(parse_value(depth))
            skip_ws()
            if pos >= length:
                raise StrictJsonError(
                    "UNTERMINATED_ARRAY", "Unterminated JSON array.", pos
                )
            sep = text[pos]
            if sep == ",":
                pos += 1
                continue
            if sep == "]":
                pos += 1
                return arr
            raise StrictJsonError(
                "EXPECTED_COMMA_OR_BRACKET",
                f"Expected ',' or ']' at offset {pos}.",
                pos,
            )

    def parse_value(depth: int) -> Any:
        if depth > max_depth:
            raise StrictJsonError(
                "MAX_DEPTH_EXCEEDED",
                f"Maximum JSON nesting depth ({max_depth}) exceeded.",
                pos,
            )
        skip_ws()
        if pos >= length:
            raise StrictJsonError("UNEXPECTED_EOF", "Unexpected end of JSON input.", pos)
        ch = text[pos]
        if ch == "{":
            return parse_object(depth + 1)
        if ch == "[":
            return parse_array(depth + 1)
        if ch == '"':
            return parse_string()
        if ch == "t":
            return parse_literal("true", True)
        if ch == "f":
            return parse_literal("false", False)
        if ch == "n":
            return parse_literal("null", None)
        if ch == "-" or ("0" <= ch <= "9"):
            return parse_number()
        raise StrictJsonError(
            "UNEXPECTED_TOKEN",
            f"Unexpected character {ch!r} at offset {pos}.",
            pos,
        )

    result = parse_value(0)
    skip_ws()
    if pos != length:
        raise StrictJsonError(
            "TRAILING_DATA", f"Unexpected trailing token at offset {pos}.", pos
        )
    return result


# ---------------------------------------------------------------------------
# 2. RFC 8785 JCS Canonicalization + SHA-256
# ---------------------------------------------------------------------------


def serialize_jcs_string(s: str) -> str:
    out: List[str] = ['"']
    for i, ch in enumerate(s):
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise TypeError(f"Cannot JCS-serialize lone surrogate at index {i}.")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def format_es_number(num: Any) -> str:
    """
    Format an IEEE-754 double according to RFC 8785 §3.2.2.3 (ECMAScript ES2015+
    Number::toString shortest round-trip serialization).
    """
    if isinstance(num, bool):
        raise TypeError("Boolean is not a JSON number.")
    if isinstance(num, int) and -MAX_SAFE_INT <= num <= MAX_SAFE_INT:
        return "0" if num == 0 else str(num)

    fval = float(num)
    if not math.isfinite(fval):
        raise TypeError(f"RFC 8785 prohibits non-finite numbers (got {fval}).")
    if fval == 0.0:
        return "0"

    sign = "-" if fval < 0.0 else ""
    av = abs(fval)

    # Python's repr(float) uses David Gay's shortest round-trip decimal digits.
    rep = repr(av)
    if "e" in rep or "E" in rep:
        mantissa, exp_str = rep.lower().split("e")
        exp_val = int(exp_str)
    else:
        mantissa = rep
        exp_val = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".")
        combined = int_part + frac_part
        # n = position of decimal point relative to first nonzero digit
        # Remove leading zeros
        stripped_lead = combined.lstrip("0")
        leading_zeros = len(combined) - len(stripped_lead)
        n = len(int_part) - leading_zeros + exp_val
        s = stripped_lead.rstrip("0")
    else:
        stripped_lead = mantissa.lstrip("0")
        n = len(stripped_lead) + exp_val
        s = stripped_lead.rstrip("0")

    k = len(s)

    # ECMA-262 §7.1.12.1 Number::toString cases:
    if k <= n <= 21:
        return sign + s + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + s[:n] + "." + s[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + s
    exp_sign = "+" if (n - 1) >= 0 else "-"
    exp_mag = str(abs(n - 1))
    if k == 1:
        return f"{sign}{s}e{exp_sign}{exp_mag}"
    return f"{sign}{s[0]}.{s[1:]}e{exp_sign}{exp_mag}"


def canonicalize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return format_es_number(value)
    if isinstance(value, str):
        return serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 §3.2.3: sort property names by UTF-16 code units (UTF-16-BE byte order)
        sorted_keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        parts = [
            serialize_jcs_string(k) + ":" + canonicalize_jcs(value[k])
            for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported value type for RFC 8785 JCS: {type(value).__name__}")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_hash(value: Any) -> Tuple[str, str]:
    canon = canonicalize_jcs(value)
    return canon, sha256_hex(canon)


def canonical_values_equal(a: Any, b: Any) -> bool:
    return canonicalize_jcs(a) == canonicalize_jcs(b)


def compute_bundle_digests(bundle: Dict[str, Any]) -> Dict[str, Optional[str]]:
    _, descriptor_digest = canonical_hash(bundle["model"])
    _, build_digest = canonical_hash(bundle["engine"])
    witness = bundle.get("witness")
    witness_digest = None if witness is None else canonical_hash(witness)[1]

    normalized_report = dict(bundle["report"])
    normalized_report["witnessDigest"] = witness_digest

    _, report_digest = canonical_hash(
        {
            "descriptorDigest": descriptor_digest,
            "buildDigest": build_digest,
            "limits": bundle["limits"],
            "report": normalized_report,
        }
    )

    _, bundle_digest = canonical_hash(
        {
            "schema": bundle["schema"],
            "mode": bundle["mode"],
            "model": bundle["model"],
            "engine": bundle["engine"],
            "limits": bundle["limits"],
            "report": normalized_report,
            "witness": witness,
        }
    )

    return {
        "descriptorDigest": descriptor_digest,
        "buildDigest": build_digest,
        "witnessDigest": witness_digest,
        "reportDigest": report_digest,
        "bundleDigest": bundle_digest,
    }


# ---------------------------------------------------------------------------
# 3. Structural & Non-False-Pass Invariant Validator
# ---------------------------------------------------------------------------


def is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and bool(HEX64_RE.match(val))


def is_non_neg_int(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return val >= 0
    if isinstance(val, float):
        return math.isfinite(val) and val.is_integer() and val >= 0
    return False


def is_nullable_non_neg_int(val: Any) -> bool:
    return val is None or is_non_neg_int(val)


def is_non_empty_str(val: Any) -> bool:
    return isinstance(val, str) and len(val) > 0


def check_allowed_keys(
    obj: Dict[str, Any],
    required: List[str],
    optional: List[str],
    path: str,
    errors: List[Dict[str, str]],
) -> None:
    allowed = set(required) | set(optional)
    for k in required:
        if k not in obj:
            errors.append(
                {
                    "code": "MISSING_FIELD",
                    "path": f"{path}.{k}",
                    "message": f"Missing required field '{k}'.",
                }
            )
    for k in obj.keys():
        if k not in allowed:
            errors.append(
                {
                    "code": "UNEXPECTED_FIELD",
                    "path": f"{path}.{k}",
                    "message": f"Unexpected field '{k}' at {path}.",
                }
            )


def validate_bundle_structure(bundle: Any) -> List[Dict[str, str]]:
    errors: List[Dict[str, str]] = []
    if not isinstance(bundle, dict):
        return [
            {
                "code": "INVALID_ROOT",
                "path": "$",
                "message": "Evidence bundle root must be a JSON object.",
            }
        ]

    if bundle.get("schema") != EVIDENCE_BUNDLE_SCHEMA:
        return [
            {
                "code": "UNKNOWN_SCHEMA_VERSION",
                "path": "$.schema",
                "message": f"Unsupported schema {bundle.get('schema')!r}; expected '{EVIDENCE_BUNDLE_SCHEMA}'.",
            }
        ]

    check_allowed_keys(
        bundle,
        ["schema", "mode", "model", "engine", "limits", "report", "witness", "digests"],
        ["nonDeterministicObservation"],
        "$",
        errors,
    )

    if bundle.get("mode") not in VALID_MODES:
        errors.append(
            {
                "code": "OUT_OF_DOMAIN",
                "path": "$.mode",
                "message": f"Invalid mode {bundle.get('mode')!r}.",
            }
        )

    # Validate model
    model = bundle.get("model")
    if not isinstance(model, dict):
        errors.append(
            {"code": "INVALID_TYPE", "path": "$.model", "message": "model must be an object."}
        )
    else:
        check_allowed_keys(
            model,
            [
                "id",
                "revision",
                "variant",
                "sourceSha256",
                "assumptions",
                "initialState",
                "finiteDomains",
                "invariants",
            ],
            [
                "sourceText",
                "name",
                "title",
                "namespace",
                "entry",
                "actions",
                "stateFields",
                "exclusions",
                "semanticsVersion",
                "sourcePath",
                "sourceFiles",
            ],
            "$.model",
            errors,
        )
        if not isinstance(model.get("id"), str) or not MODEL_ID_RE.match(model["id"]):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.id",
                    "message": "model.id must match /^[A-Za-z0-9._-]+$/.",
                }
            )
        if not is_non_empty_str(model.get("revision")):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.revision",
                    "message": "model.revision must be a non-empty string.",
                }
            )
        if not is_non_empty_str(model.get("variant")):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.variant",
                    "message": "model.variant must be a non-empty string.",
                }
            )
        if not is_sha256_hex(model.get("sourceSha256")):
            errors.append(
                {
                    "code": "INVALID_DIGEST",
                    "path": "$.model.sourceSha256",
                    "message": "model.sourceSha256 must be 64-char lower-case hex.",
                }
            )
        if "sourceText" in model and model["sourceText"] is not None and not isinstance(model["sourceText"], str):
            errors.append(
                {
                    "code": "INVALID_TYPE",
                    "path": "$.model.sourceText",
                    "message": "model.sourceText must be a string or null.",
                }
            )
        if not isinstance(model.get("assumptions"), list) or any(
            not isinstance(a, str) for a in model["assumptions"]
        ):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.assumptions",
                    "message": "model.assumptions must be an array of strings.",
                }
            )
        if model.get("initialState") is not None and not isinstance(model.get("initialState"), dict):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.initialState",
                    "message": "model.initialState must be an object or null.",
                }
            )
        if not isinstance(model.get("finiteDomains"), (dict, list)):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.finiteDomains",
                    "message": "model.finiteDomains must be an object or array.",
                }
            )
        if not isinstance(model.get("invariants"), list):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.model.invariants",
                    "message": "model.invariants must be an array.",
                }
            )

    # Validate engine
    engine = bundle.get("engine")
    if not isinstance(engine, dict):
        errors.append(
            {"code": "INVALID_TYPE", "path": "$.engine", "message": "engine must be an object."}
        )
    else:
        check_allowed_keys(
            engine,
            ["engineId", "compilerVersion", "verifyVersion", "buildId", "wasmSha256", "abi"],
            [
                "vfsSha256",
                "wasmBytes",
                "vfsBytes",
                "flags",
                "dependencyLockDigest",
                "hostImportsCount",
                "target",
                "emit",
                "entry",
                "modulePath",
                "pkgVerifyMounted",
            ],
            "$.engine",
            errors,
        )
        for req_str in ("engineId", "compilerVersion", "buildId", "abi"):
            if not is_non_empty_str(engine.get(req_str)):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": f"$.engine.{req_str}",
                        "message": f"engine.{req_str} must be a non-empty string.",
                    }
                )
        if engine.get("verifyVersion") is not None and not is_non_empty_str(engine.get("verifyVersion")):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.engine.verifyVersion",
                    "message": "engine.verifyVersion must be a non-empty string or null.",
                }
            )
        if not is_sha256_hex(engine.get("wasmSha256")):
            errors.append(
                {
                    "code": "INVALID_DIGEST",
                    "path": "$.engine.wasmSha256",
                    "message": "engine.wasmSha256 must be 64-char lower-case hex.",
                }
            )
        if "vfsSha256" in engine and engine["vfsSha256"] is not None and not is_sha256_hex(engine["vfsSha256"]):
            errors.append(
                {
                    "code": "INVALID_DIGEST",
                    "path": "$.engine.vfsSha256",
                    "message": "engine.vfsSha256 must be 64-char lower-case hex or null.",
                }
            )

    # Validate limits
    limits = bundle.get("limits")
    if not isinstance(limits, dict):
        errors.append(
            {"code": "INVALID_TYPE", "path": "$.limits", "message": "limits must be an object."}
        )
    else:
        check_allowed_keys(
            limits,
            ["maxStates", "maxEdges", "maxDepth", "maxBytes", "wallTimeMs"],
            ["maxSteps", "maxAllocs"],
            "$.limits",
            errors,
        )
        for k in ("maxStates", "maxEdges", "maxDepth", "maxBytes", "wallTimeMs"):
            if not is_non_neg_int(limits.get(k)):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": f"$.limits.{k}",
                        "message": f"limits.{k} must be a non-negative integer.",
                    }
                )
        for k in ("maxSteps", "maxAllocs"):
            if k in limits and not is_nullable_non_neg_int(limits[k]):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": f"$.limits.{k}",
                        "message": f"limits.{k} must be a non-negative integer or null.",
                    }
                )

    # Validate report
    report = bundle.get("report")
    verdict = None
    if not isinstance(report, dict):
        errors.append(
            {"code": "INVALID_TYPE", "path": "$.report", "message": "report must be an object."}
        )
    else:
        check_allowed_keys(
            report,
            [
                "verdict",
                "terminationReason",
                "discoveredStates",
                "examinedEdges",
                "maxStateDepth",
                "rawVerifyDepth",
                "witnessDigest",
            ],
            ["violatedInvariantId", "vmSteps", "diagnostics", "provenance"],
            "$.report",
            errors,
        )
        verdict = report.get("verdict")
        if verdict not in VALID_VERDICTS:
            errors.append(
                {
                    "code": "OUT_OF_DOMAIN",
                    "path": "$.report.verdict",
                    "message": f"Invalid verdict {verdict!r}.",
                }
            )
        if report.get("terminationReason") not in VALID_TERMINATION_REASONS:
            errors.append(
                {
                    "code": "OUT_OF_DOMAIN",
                    "path": "$.report.terminationReason",
                    "message": f"Invalid terminationReason {report.get('terminationReason')!r}.",
                }
            )
        for k in ("discoveredStates", "examinedEdges", "maxStateDepth"):
            if not is_non_neg_int(report.get(k)):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": f"$.report.{k}",
                        "message": f"report.{k} must be a non-negative integer.",
                    }
                )
        if not is_nullable_non_neg_int(report.get("rawVerifyDepth")):
            errors.append(
                {
                    "code": "INVALID_FIELD",
                    "path": "$.report.rawVerifyDepth",
                    "message": "report.rawVerifyDepth must be a non-negative integer or null.",
                }
            )

    # Validate witness & non-false-pass verdict-witness coupling
    witness = bundle.get("witness")
    if verdict == "PASS" and witness is not None:
        errors.append(
            {
                "code": "FABRICATED_PASS_WITNESS",
                "path": "$.witness",
                "message": "Rejected: PASS evidence bundle MUST NOT carry a witness (must be null).",
            }
        )
    elif verdict is not None and verdict != "FAIL" and witness is not None:
        errors.append(
            {
                "code": "UNEXPECTED_WITNESS",
                "path": "$.witness",
                "message": f"Rejected: verdict '{verdict}' MUST have witness === null.",
            }
        )
    elif verdict == "FAIL":
        if not isinstance(witness, dict):
            errors.append(
                {
                    "code": "MISSING_FAIL_WITNESS",
                    "path": "$.witness",
                    "message": "FAIL evidence bundle MUST include a witness object.",
                }
            )
        else:
            check_allowed_keys(
                witness,
                ["violatedInvariantId", "stepCount", "initialState", "actions", "states", "steps"],
                ["provenance"],
                "$.witness",
                errors,
            )
            if not is_non_empty_str(witness.get("violatedInvariantId")):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": "$.witness.violatedInvariantId",
                        "message": "witness.violatedInvariantId must be a non-empty string.",
                    }
                )
            step_count = witness.get("stepCount")
            if not is_non_neg_int(step_count):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": "$.witness.stepCount",
                        "message": "witness.stepCount must be a non-negative integer.",
                    }
                )
            init_state = witness.get("initialState")
            if not isinstance(init_state, dict):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": "$.witness.initialState",
                        "message": "witness.initialState must be an object.",
                    }
                )

            actions = witness.get("actions")
            if not isinstance(actions, list) or any(not is_non_empty_str(a) for a in actions):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": "$.witness.actions",
                        "message": "witness.actions must be an array of non-empty strings.",
                    }
                )
            elif is_non_neg_int(step_count) and len(actions) != int(step_count):
                errors.append(
                    {
                        "code": "STEP_COUNT_MISMATCH",
                        "path": "$.witness.actions",
                        "message": f"witness.actions length ({len(actions)}) !== stepCount ({step_count}).",
                    }
                )

            states = witness.get("states")
            if not isinstance(states, list) or len(states) < 1 or any(
                not isinstance(s, dict) for s in states
            ):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": "$.witness.states",
                        "message": "witness.states must be a non-empty array of state objects.",
                    }
                )
            else:
                if is_non_neg_int(step_count) and len(states) != int(step_count) + 1:
                    errors.append(
                        {
                            "code": "STEP_COUNT_MISMATCH",
                            "path": "$.witness.states",
                            "message": f"witness.states length ({len(states)}) !== stepCount + 1 ({int(step_count) + 1}).",
                        }
                    )
                if isinstance(init_state, dict) and not canonical_values_equal(states[0], init_state):
                    errors.append(
                        {
                            "code": "INITIAL_STATE_MISMATCH",
                            "path": "$.witness.states[0]",
                            "message": "witness.states[0] must match witness.initialState.",
                        }
                    )

            steps = witness.get("steps")
            if not isinstance(steps, list):
                errors.append(
                    {
                        "code": "INVALID_FIELD",
                        "path": "$.witness.steps",
                        "message": "witness.steps must be an array.",
                    }
                )
            else:
                if is_non_neg_int(step_count) and len(steps) != int(step_count):
                    errors.append(
                        {
                            "code": "STEP_COUNT_MISMATCH",
                            "path": "$.witness.steps",
                            "message": f"witness.steps length ({len(steps)}) !== stepCount ({step_count}).",
                        }
                    )
                if isinstance(actions, list) and len(steps) != len(actions):
                    errors.append(
                        {
                            "code": "STEP_COUNT_MISMATCH",
                            "path": "$.witness.steps",
                            "message": f"witness.steps length ({len(steps)}) !== witness.actions length ({len(actions)}).",
                        }
                    )
                for i, step in enumerate(steps):
                    spath = f"$.witness.steps[{i}]"
                    if not isinstance(step, dict):
                        errors.append(
                            {
                                "code": "INVALID_TYPE",
                                "path": spath,
                                "message": "Witness step must be an object.",
                            }
                        )
                        continue
                    check_allowed_keys(
                        step,
                        ["index", "action", "resultingState"],
                        ["args", "fromState", "changedFields", "invariantOk", "violatedInvariantId"],
                        spath,
                        errors,
                    )
                    if isinstance(step.get("index"), bool) or step.get("index") != i + 1:
                        errors.append(
                            {
                                "code": "INVALID_STEP_INDEX",
                                "path": f"{spath}.index",
                                "message": f"Expected 1-based sequential index {i + 1}, got {step.get('index')!r}.",
                            }
                        )
                    if not is_non_empty_str(step.get("action")):
                        errors.append(
                            {
                                "code": "INVALID_FIELD",
                                "path": f"{spath}.action",
                                "message": "step.action must be a non-empty string.",
                            }
                        )
                    elif isinstance(actions, list) and i < len(actions) and actions[i] != step["action"]:
                        errors.append(
                            {
                                "code": "ACTION_MISMATCH",
                                "path": f"{spath}.action",
                                "message": f"step.action '{step['action']}' !== witness.actions[{i}] '{actions[i]}'.",
                            }
                        )
                    if "fromState" in step:
                        if not isinstance(step["fromState"], dict):
                            errors.append(
                                {
                                    "code": "INVALID_FIELD",
                                    "path": f"{spath}.fromState",
                                    "message": "step.fromState must be an object when present.",
                                }
                            )
                        elif isinstance(states, list) and i < len(states) and not canonical_values_equal(
                            step["fromState"], states[i]
                        ):
                            errors.append(
                                {
                                    "code": "STATE_MISMATCH",
                                    "path": f"{spath}.fromState",
                                    "message": f"step.fromState does not match witness.states[{i}].",
                                }
                            )
                    if not isinstance(step.get("resultingState"), dict):
                        errors.append(
                            {
                                "code": "INVALID_FIELD",
                                "path": f"{spath}.resultingState",
                                "message": "step.resultingState must be an object.",
                            }
                        )
                    elif isinstance(states, list) and i + 1 < len(states) and not canonical_values_equal(
                        step["resultingState"], states[i + 1]
                    ):
                        errors.append(
                            {
                                "code": "STATE_MISMATCH",
                                "path": f"{spath}.resultingState",
                                "message": f"step.resultingState does not match witness.states[{i + 1}].",
                            }
                        )

    # Validate digests section
    digests = bundle.get("digests")
    if not isinstance(digests, dict):
        errors.append(
            {"code": "INVALID_TYPE", "path": "$.digests", "message": "digests must be an object."}
        )
    else:
        check_allowed_keys(
            digests,
            ["descriptorDigest", "buildDigest", "witnessDigest", "reportDigest", "bundleDigest"],
            [],
            "$.digests",
            errors,
        )
        for k in ("descriptorDigest", "buildDigest", "reportDigest", "bundleDigest"):
            if not is_sha256_hex(digests.get(k)):
                errors.append(
                    {
                        "code": "INVALID_DIGEST",
                        "path": f"$.digests.{k}",
                        "message": f"digests.{k} must be 64-char lower-case hex.",
                    }
                )
        if verdict == "FAIL":
            if not is_sha256_hex(digests.get("witnessDigest")):
                errors.append(
                    {
                        "code": "INVALID_DIGEST",
                        "path": "$.digests.witnessDigest",
                        "message": "FAIL bundle digests.witnessDigest must be 64-char lower-case hex.",
                    }
                )
            if isinstance(report, dict) and not is_sha256_hex(report.get("witnessDigest")):
                errors.append(
                    {
                        "code": "INVALID_DIGEST",
                        "path": "$.report.witnessDigest",
                        "message": "FAIL bundle report.witnessDigest must be 64-char lower-case hex.",
                    }
                )
        else:
            if digests.get("witnessDigest") is not None:
                errors.append(
                    {
                        "code": "UNEXPECTED_WITNESS_DIGEST",
                        "path": "$.digests.witnessDigest",
                        "message": "Non-FAIL bundle digests.witnessDigest must be null.",
                    }
                )
            if isinstance(report, dict) and report.get("witnessDigest") is not None:
                errors.append(
                    {
                        "code": "UNEXPECTED_WITNESS_DIGEST",
                        "path": "$.report.witnessDigest",
                        "message": "Non-FAIL bundle report.witnessDigest must be null.",
                    }
                )

    if (
        "nonDeterministicObservation" in bundle
        and bundle["nonDeterministicObservation"] is not None
        and not isinstance(bundle["nonDeterministicObservation"], dict)
    ):
        errors.append(
            {
                "code": "INVALID_TYPE",
                "path": "$.nonDeterministicObservation",
                "message": "nonDeterministicObservation must be an object or null if provided.",
            }
        )

    return errors


# ---------------------------------------------------------------------------
# 4. Full Independent Bundle Verification
# ---------------------------------------------------------------------------


def verify_bundle_text(
    json_text: str,
    *,
    source_label: str = "<stdin>",
    max_bytes: int = DEFAULT_MAX_IMPORT_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> Dict[str, Any]:
    try:
        parsed = parse_strict_json(json_text, max_bytes=max_bytes, max_depth=max_depth)
    except StrictJsonError as err:
        return {
            "source": source_label,
            "ok": False,
            "status": "PARSE_REJECTED",
            "code": err.code,
            "message": f"Strict JSON parser rejected input ({err.code}): {err.message}",
            "structuralErrors": [{"code": err.code, "path": "$", "message": err.message}],
            "digestErrors": [],
            "discrepancies": [f"parse:{err.code}"],
        }

    structural_errors = validate_bundle_structure(parsed)
    if structural_errors:
        first = structural_errors[0]
        return {
            "source": source_label,
            "ok": False,
            "status": "SCHEMA_REJECTED",
            "code": first["code"],
            "message": f"Schema validation failed ({first['code']}): {first['message']}",
            "schema": parsed.get("schema") if isinstance(parsed, dict) else None,
            "mode": parsed.get("mode") if isinstance(parsed, dict) else None,
            "structuralErrors": structural_errors,
            "digestErrors": [],
            "discrepancies": [f"schema:{e['code']}@{e['path']}" for e in structural_errors],
        }

    digest_errors: List[Dict[str, str]] = []

    # Verify embedded sourceText SHA-256 if present
    source_text = parsed["model"].get("sourceText")
    if isinstance(source_text, str):
        actual_src_sha = sha256_hex(source_text)
        declared_src_sha = parsed["model"]["sourceSha256"]
        if actual_src_sha != declared_src_sha:
            digest_errors.append(
                {
                    "code": "TAMPERED_SOURCE_DIGEST",
                    "path": "$.model.sourceSha256",
                    "message": (
                        f"Embedded model.sourceText SHA-256 ({actual_src_sha}) "
                        f"does not match model.sourceSha256 ({declared_src_sha})."
                    ),
                }
            )

    recomputed = compute_bundle_digests(parsed)
    declared = parsed["digests"]
    checks = [
        ("$.digests.descriptorDigest", declared["descriptorDigest"], recomputed["descriptorDigest"]),
        ("$.digests.buildDigest", declared["buildDigest"], recomputed["buildDigest"]),
        ("$.digests.witnessDigest", declared["witnessDigest"], recomputed["witnessDigest"]),
        ("$.report.witnessDigest", parsed["report"]["witnessDigest"], recomputed["witnessDigest"]),
        ("$.digests.reportDigest", declared["reportDigest"], recomputed["reportDigest"]),
        ("$.digests.bundleDigest", declared["bundleDigest"], recomputed["bundleDigest"]),
    ]

    for path, dec, rec in checks:
        if dec != rec:
            digest_errors.append(
                {
                    "code": "DIGEST_MISMATCH",
                    "path": path,
                    "message": f"Digest mismatch at {path}: declared={dec!r}, recomputed={rec!r}.",
                }
            )

    canonical_bundle, canonical_sha256 = canonical_hash(parsed)
    canonical_bytes = len(canonical_bundle.encode("utf-8"))

    ok = len(digest_errors) == 0
    return {
        "source": source_label,
        "ok": ok,
        "status": "DIGEST_VERIFIED" if ok else "DIGEST_REJECTED",
        "code": "OK" if ok else digest_errors[0]["code"],
        "message": (
            "All 5 RFC 8785 JCS SHA-256 digests and structural invariants independently verified."
            if ok
            else digest_errors[0]["message"]
        ),
        "schema": parsed["schema"],
        "mode": parsed["mode"],
        "modelId": parsed["model"]["id"],
        "variant": parsed["model"]["variant"],
        "verdict": parsed["report"]["verdict"],
        "terminationReason": parsed["report"]["terminationReason"],
        "hasWitness": parsed["witness"] is not None,
        "declaredDigests": declared,
        "recomputedDigests": recomputed,
        "canonicalBytesLength": canonical_bytes,
        "canonicalSha256": canonical_sha256,
        "structuralErrors": [],
        "digestErrors": digest_errors,
        "discrepancies": [f"digest:{e['code']}@{e['path']}" for e in digest_errors],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Airlock Core independent Python interoperability consumer (stdlib only)."
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Path(s) to al9.evidence-bundle.v1 JSON files, or '-' for stdin.",
    )
    parser.add_argument(
        "--jcs",
        action="store_true",
        help="Canonicalize strict JSON from stdin via RFC 8785 JCS and emit {canonical, sha256}.",
    )
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="Always exit 0 after emitting the structured JSON report (even if bundles fail).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_IMPORT_BYTES,
        help="Maximum UTF-8 byte length for strict JSON input (default: 1048576).",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_JSON_DEPTH,
        help="Maximum JSON nesting depth (default: 64).",
    )
    args = parser.parse_args(argv)

    if args.jcs:
        raw_input = sys.stdin.read()
        try:
            val = parse_strict_json(
                raw_input, max_bytes=args.max_bytes, max_depth=args.max_depth
            )
            canon, digest = canonical_hash(val)
            print(
                json.dumps(
                    {"ok": True, "canonical": canon, "sha256": digest},
                    ensure_ascii=False,
                )
            )
            return 0
        except (StrictJsonError, TypeError) as err:
            code = err.code if isinstance(err, StrictJsonError) else "JCS_ERROR"
            print(
                json.dumps(
                    {"ok": False, "code": code, "message": str(err)},
                    ensure_ascii=False,
                )
            )
            return 1

    targets = args.files if args.files else ["-"]
    results: List[Dict[str, Any]] = []

    for target in targets:
        if target == "-":
            text = sys.stdin.read()
            results.append(
                verify_bundle_text(
                    text,
                    source_label="<stdin>",
                    max_bytes=args.max_bytes,
                    max_depth=args.max_depth,
                )
            )
        else:
            if not os.path.isfile(target):
                results.append(
                    {
                        "source": target,
                        "ok": False,
                        "status": "IO_ERROR",
                        "code": "FILE_NOT_FOUND",
                        "message": f"File not found: {target}",
                        "structuralErrors": [],
                        "digestErrors": [],
                        "discrepancies": ["io:FILE_NOT_FOUND"],
                    }
                )
                continue
            with open(target, "r", encoding="utf-8") as fh:
                text = fh.read()
            results.append(
                verify_bundle_text(
                    text,
                    source_label=target,
                    max_bytes=args.max_bytes,
                    max_depth=args.max_depth,
                )
            )

    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    all_discrepancies = [
        {"source": r["source"], "discrepancies": r["discrepancies"]}
        for r in results
        if r.get("discrepancies")
    ]

    report = {
        "schema": INTEROP_REPORT_SCHEMA,
        "consumer": {
            "language": "python",
            "version": sys.version.split()[0],
            "implementation": "tools/interop/verify_evidence.py",
            "thirdPartyDependencies": [],
        },
        "summary": {
            "totalBundles": len(results),
            "passed": passed,
            "failed": failed,
            "canonicalJcsVerified": passed,
            "dynamicWasmReplaySupported": False,
            "note": (
                "Independent Python consumer verifies strict RFC 8259 JSON, structural & "
                "non-false-pass invariants, RFC 8785 JCS canonicalization, and all 5 SHA-256 "
                "digests. Dynamic WASM transition replay requires a pinned engine runtime."
            ),
        },
        "discrepancies": all_discrepancies,
        "results": results,
    }

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.report_only:
        return 0
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
