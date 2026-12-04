"""Public smoke tests for Subresource Integrity metadata."""

from __future__ import annotations

import base64
import json

import pytest

from srimulti import (
    STAGES,
    canonical_tokens,
    inspect_integrity,
    integrity_digest,
    parse_bundle,
    parse_integrity,
    select_algo,
    sri_policy,
    verify_digests,
)

SIZES = {"sha256": 32, "sha384": 48, "sha512": 64}
CT = "text/javascript"


def b64_text(algo, seed, pad=True):
    text = base64.b64encode(bytes([seed]) * SIZES[algo]).decode("ascii")
    return text if pad else text.rstrip("=")


def token(algo, seed, ct=None, pad=True):
    body = algo + "-" + b64_text(algo, seed, pad)
    if ct is not None:
        body += "?ct=" + ct
    return body


def hex_digest(algo, seed):
    return (bytes([seed]) * SIZES[algo]).hex()


def resource(digests, content_type=CT):
    return {"digests": digests, "content_type": content_type}


def document(integrity, res):
    return json.dumps({"integrity": integrity, "resource": res}, sort_keys=True)


def test_policy_caps_follow_the_profile() -> None:
    strict = sri_policy()
    assert strict["profile"] == "strict"
    assert strict["algos"] == ("sha384", "sha256")
    assert (strict["max_tokens"], strict["require_ct"]) == (4, True)
    balanced = sri_policy("balanced")
    assert balanced["algos"] == ("sha512", "sha384", "sha256")
    assert balanced["max_tokens"] == 8
    legacy = sri_policy("legacy")
    assert legacy["algos"] == ("sha256",)
    assert legacy["max_tokens"] == 16
    for bad in ("STRICT", "", "mesh"):
        with pytest.raises(ValueError):
            sri_policy(bad)


def test_bundle_shape_and_hex_case_are_canonical() -> None:
    res = resource({"sha256": hex_digest("sha256", 171).upper()})
    parsed = parse_bundle(document(token("sha256", 171), res))
    assert parsed["resource"]["digests"]["sha256"] == hex_digest("sha256", 171)
    assert parsed["resource"]["content_type"] == CT
    assert parsed["tokens"][0]["algo"] == "sha256"
    duplicate = (
        '{"integrity": "sha256-' + b64_text("sha256", 1) + '",'
        ' "integrity": "sha256-' + b64_text("sha256", 2) + '",'
        ' "resource": {"digests": {"sha256": "' + hex_digest("sha256", 1) + '"}}}'
    )
    with pytest.raises(ValueError):
        parse_bundle(duplicate)
    for bad in (
        '{"integrity": "sha256-' + b64_text("sha256", 1) + '"}',
        '{"integrity": "", "resource": {"digests": {"sha256": "' + hex_digest("sha256", 1) + '"}}}',
        document(token("sha256", 1), resource({"sha1": "00" * 20})),
        document(token("sha256", 1), resource({"sha256": "00"})),
        document("sha256abc", resource({"sha256": hex_digest("sha256", 1)})),
        document("sha256-" + b64_text("sha256", 1) + "?ct", resource({"sha256": hex_digest("sha256", 1)})),
    ):
        with pytest.raises(ValueError):
            parse_bundle(bad)


def test_canonical_tokens_normalise_and_fold() -> None:
    padded = parse_integrity(token("sha256", 3, pad=True))
    plain = parse_integrity(token("sha256", 3, pad=False))
    assert canonical_tokens(padded)["tokens"][0]["digest"] == b64_text("sha256", 3, False)
    assert canonical_tokens(padded) == canonical_tokens(plain)
    twice = parse_integrity(token("sha256", 3) + " " + token("sha256", 3))
    assert len(canonical_tokens(twice)["tokens"]) == 1
    mixed = parse_integrity(token("sha256", 4) + " " + token("sha512", 5))
    ordered = canonical_tokens(mixed)["tokens"]
    assert [item["algo"] for item in ordered] == ["sha512", "sha256"]
    for bad in ("sha1-" + b64_text("sha256", 1), "sha256-" + b64_text("sha256", 1, False)[:-4],
                token("sha256", 1, ct="text")):
        with pytest.raises(ValueError):
            canonical_tokens(parse_integrity(bad))
    option = canonical_tokens(parse_integrity(token("sha256", 6, ct="TEXT/JavaScript")))
    assert option["tokens"][0]["options"] == [{"name": "ct", "value": CT}]


def test_selection_prefers_the_strongest_algorithm() -> None:
    res = resource({"sha256": hex_digest("sha256", 1), "sha512": hex_digest("sha512", 7)})
    tokens = canonical_tokens(parse_integrity(token("sha256", 2) + " " + token("sha512", 7)))["tokens"]
    assert select_algo(tokens, res, "balanced") == "sha512"
    assert verify_digests(tokens, res, "sha512", "balanced")["algo"] == "sha512"
    weak = canonical_tokens(parse_integrity(token("sha256", 1)))["tokens"]
    assert select_algo(weak, res, "balanced") == "sha256"
    with pytest.raises(ValueError):
        select_algo(weak, resource({"sha512": hex_digest("sha512", 7)}), "balanced")
    only_big = canonical_tokens(parse_integrity(token("sha512", 7)))["tokens"]
    with pytest.raises(ValueError):
        select_algo(only_big, res, "strict")
    strict_tokens = canonical_tokens(parse_integrity(token("sha384", 9)))["tokens"]
    assert select_algo(strict_tokens, resource({"sha384": hex_digest("sha384", 9)}), "strict") == "sha384"


def test_ct_options_and_digest_are_enforced() -> None:
    good = resource({"sha256": hex_digest("sha256", 1)})
    tokens = canonical_tokens(parse_integrity(token("sha256", 1, ct=CT)))["tokens"]
    assert verify_digests(tokens, good, "sha256", "balanced")["checked"] == 1
    other = resource({"sha256": hex_digest("sha256", 1)}, "text/css")
    with pytest.raises(ValueError):
        verify_digests(tokens, other, "sha256", "balanced")
    wrong = canonical_tokens(parse_integrity(token("sha256", 2, ct=CT)))["tokens"]
    with pytest.raises(ValueError):
        verify_digests(wrong, good, "sha256", "balanced")
    loaded = inspect_integrity(document(token("sha256", 1), good), "balanced")
    assert loaded["state"] == "loaded"
    assert loaded["stages"] == STAGES
    assert loaded["algo"] == "sha256"
    assert loaded["checked"]["digest"] == b64_text("sha256", 1, False)
    assert len(loaded["digest"]) == 64
    plain = canonical_tokens(parse_integrity(token("sha256", 1)))["tokens"]
    assert integrity_digest(plain, good) != integrity_digest(plain, other)
    assert integrity_digest(plain, good) == integrity_digest(plain, good)
    missing = inspect_integrity(document(token("sha256", 1), good))
    assert missing["reason"] == "ct_required"
    assert missing["stage"] == "policy"