"""Subresource Integrity metadata sets.

An integrity attribute is a whitespace separated list of tokens.  Each token is
an algorithm name, a dash and a base64 digest, optionally followed by a query
holding options.  A resource carries one hexadecimal digest per algorithm and
the content type the browser received.

Inspection walks parse, canonical, policy, select, verify and settle.  The
first refusing stage ends the walk and a refused bundle reports no digest.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

ERROR = "invalid integrity bundle"

STAGES = ["parse", "canonical", "policy", "select", "verify", "settle"]

ALGOS = {"sha256": 32, "sha384": 48, "sha512": 64}
ORDER = ("sha512", "sha384", "sha256")
B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_"
HEX = "0123456789abcdefABCDEF"
MIME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789+-."
MAX_TOKENS = 16

PROFILES = {
    "strict": {"algos": ("sha384", "sha256"), "max_tokens": 4, "require_ct": True},
    "balanced": {"algos": ("sha512", "sha384", "sha256"), "max_tokens": 8, "require_ct": False},
    "legacy": {"algos": ("sha256",), "max_tokens": 16, "require_ct": False},
}
DEFAULT_PROFILE = "strict"


def sri_policy(profile=DEFAULT_PROFILE):
    """Return the caps that a bundle inspected under this profile obeys."""
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "algos": tuple(entry["algos"]),
        "max_tokens": entry["max_tokens"],
        "require_ct": entry["require_ct"],
    }


def _pairs(pairs):
    table = {}
    for key, value in pairs:
        if key in table:
            raise ValueError(ERROR)
        table[key] = value
    return table


def _hex_digest(algo, value):
    text = str(value)
    if len(text) != ALGOS[algo] * 2:
        raise ValueError(ERROR)
    if any(ch not in HEX for ch in text):
        raise ValueError(ERROR)
    return text.lower()


def parse_bundle(document):
    """Read the JSON bundle and the integrity attribute it carries."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        raw = json.loads(text, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or tuple(sorted(raw)) != ("integrity", "resource"):
        raise ValueError(ERROR)
    if not isinstance(raw["integrity"], str):
        raise ValueError(ERROR)
    resource = raw["resource"]
    if not isinstance(resource, dict):
        raise ValueError(ERROR)
    if tuple(sorted(resource)) not in (("content_type", "digests"), ("digests",)):
        raise ValueError(ERROR)
    if not isinstance(resource["digests"], dict) or not resource["digests"]:
        raise ValueError(ERROR)
    digests = {}
    for algo, value in resource["digests"].items():
        if algo not in ALGOS or not isinstance(value, str):
            raise ValueError(ERROR)
        digests[algo] = _hex_digest(algo, value)
    content = resource.get("content_type", "")
    if not isinstance(content, str):
        raise ValueError(ERROR)
    if content:
        content = _mime(content)
    tokens = parse_integrity(raw["integrity"])["tokens"]
    return {"tokens": tokens, "resource": {"digests": digests, "content_type": content}}


def _mime(value):
    text = str(value).strip().lower()
    main, separator, sub = text.partition("/")
    if not separator or not main or not sub:
        raise ValueError(ERROR)
    for part in (main, sub):
        if any(ch not in MIME_CHARS for ch in part):
            raise ValueError(ERROR)
    return main + "/" + sub


def parse_integrity(text):
    """Split an integrity attribute into raw tokens."""
    raw = str(text).strip()
    if not raw or len(raw) > 2048:
        raise ValueError(ERROR)
    parts = raw.split()
    if not 1 <= len(parts) <= MAX_TOKENS:
        raise ValueError(ERROR)
    tokens = []
    for part in parts:
        body, _, query = part.partition("?")
        algo, separator, value = body.partition("-")
        if not separator or not value:
            raise ValueError(ERROR)
        options = []
        if query:
            for pair in query.split("&"):
                name, equals, option = pair.partition("=")
                if not equals or name.lower() != "ct" or not option:
                    raise ValueError(ERROR)
                options.append({"name": "ct", "value": option})
        tokens.append({"algo": algo, "digest": value, "options": options})
    return {"tokens": tokens}


def _b64_bytes(value):
    text = str(value).rstrip("=")
    if not text or any(ch not in B64_CHARS for ch in text):
        raise ValueError(ERROR)
    try:
        return base64.b64decode(
            text + "=" * (-len(text) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc


def _canonical_b64(value):
    """Strip padding and re-encode so equal digests have one spelling."""
    data = _b64_bytes(value)
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _hex_to_b64(hexdigest):
    return base64.b64encode(bytes.fromhex(str(hexdigest))).decode("ascii").rstrip("=")


def canonical_tokens(record):
    """Normalise tokens, fold exact repetition and order them."""
    seen = {}
    for token in record["tokens"]:
        algo = str(token["algo"]).lower()
        if algo not in ALGOS:
            raise ValueError(ERROR)
        digest = _canonical_b64(token["digest"])
        if len(_b64_bytes(digest)) != ALGOS[algo]:
            raise ValueError(ERROR)
        options = []
        for option in token["options"]:
            if option["name"] != "ct" or options:
                raise ValueError(ERROR)
            options.append({"name": "ct", "value": _mime(option["value"])})
        key = (algo, digest, tuple(item["value"] for item in options))
        if key in seen:
            continue
        seen[key] = {"algo": algo, "digest": digest, "options": options}
    if not seen:
        raise ValueError(ERROR)
    ordered = sorted(
        seen.values(),
        key=lambda item: (
            -ALGOS[item["algo"]],
            item["digest"],
            tuple(option["value"] for option in item["options"]),
        ),
    )
    return {"tokens": ordered}


def select_algo(tokens, resource, profile=DEFAULT_PROFILE):
    """Pick the strongest algorithm both sides support."""
    caps = sri_policy(profile)
    for algo in ORDER:
        if algo not in caps["algos"]:
            continue
        if algo not in resource["digests"]:
            continue
        if not any(token["algo"] == algo for token in tokens):
            continue
        return algo
    raise ValueError(ERROR)


def verify_digests(tokens, resource, algo, profile=DEFAULT_PROFILE):
    """One token of the chosen algorithm has to match the payload."""
    sri_policy(profile)
    if algo not in ALGOS or algo not in resource["digests"]:
        raise ValueError(ERROR)
    expected = _hex_to_b64(resource["digests"][algo])
    if len(_b64_bytes(expected)) != ALGOS[algo]:
        raise ValueError(ERROR)
    candidates = [token for token in tokens if token["algo"] == algo]
    if not candidates:
        raise ValueError(ERROR)
    content_type = resource.get("content_type", "")
    checked = 0
    for token in candidates:
        if token["options"] and token["options"][0]["value"] != content_type:
            continue
        checked += 1
        if token["digest"] == expected:
            return {
                "algo": algo,
                "digest": token["digest"],
                "checked": checked,
                "content_type": content_type,
            }
    raise ValueError(ERROR)


def integrity_digest(tokens, resource):
    """A stable fingerprint of the canonical metadata and the payload."""
    payload = json.dumps(
        {
            "tokens": [
                {
                    "algo": token["algo"],
                    "digest": token["digest"],
                    "options": [item["value"] for item in token["options"]],
                }
                for token in tokens
            ],
            "resource": {
                "digests": sorted(resource["digests"].items()),
                "content_type": resource.get("content_type", ""),
            },
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def inspect_integrity(document, profile=DEFAULT_PROFILE):
    """Run the six stage walk and report the first refusing stage."""
    caps = sri_policy(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "profile": profile,
        "tokens": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        bundle = parse_bundle(document)
    except ValueError:
        result.update(reason="malformed_integrity", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        record = canonical_tokens(bundle)
    except ValueError:
        result.update(reason="noncanonical_integrity", stages=list(attempted))
        return result
    result["stage"] = "policy"
    attempted.append("policy")
    if len(record["tokens"]) > caps["max_tokens"]:
        result.update(reason="too_many_tokens", stages=list(attempted))
        return result
    for token in record["tokens"]:
        if caps["require_ct"] and not token["options"]:
            result.update(reason="ct_required", stages=list(attempted))
            return result
    result["stage"] = "select"
    attempted.append("select")
    try:
        algo = select_algo(record["tokens"], bundle["resource"], profile)
    except ValueError:
        result.update(reason="no_common_algo", stages=list(attempted))
        return result
    result["stage"] = "verify"
    attempted.append("verify")
    try:
        checked = verify_digests(record["tokens"], bundle["resource"], algo, profile)
    except ValueError:
        result.update(reason="integrity_mismatch", stages=list(attempted))
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="loaded",
        reason="",
        stages=list(attempted),
        algo=algo,
        tokens=record["tokens"],
        resource=bundle["resource"],
        checked=checked,
        digest=integrity_digest(record["tokens"], bundle["resource"]),
    )
    return result