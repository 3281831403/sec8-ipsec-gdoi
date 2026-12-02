"""Public smoke tests for GDOI group handling."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from gdoi import (
    acl_match,
    evaluate,
    lifetime_ok,
    normalize_gid,
    parse_group,
    rekey_state,
    verify_signature,
)

KEY = "gdoi-key"
ACL = "tcp:443,udp:53-99,*:8080"


def desc(group="site-a", gid="a1b2c3d4", lifetime=3600, algs="aes-128", acl=ACL, sig=None):
    body = "; ".join([
        "group=" + group,
        "gid=" + gid,
        "lifetime=" + str(lifetime),
        "algs=" + algs,
        "acl=" + acl,
    ])
    if sig is None:
        acl_canon = ",".join(item.strip().lower() for item in acl.split(","))
        raw = "|".join([group, gid, str(lifetime), algs, acl_canon]).encode("ascii")
        sig = hmac.new(KEY.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return body + "; sig=" + sig


CTX = {"key": KEY, "state": "rekeying", "event": "ack", "now": 1000,
       "issued": 100, "packet": "tcp:443"}


def flip_tail(text):
    return text[:-1] + ("0" if text[-1] != "0" else "1")


def test_descriptor_structure_and_limits() -> None:
    group = parse_group(desc(acl=ACL + "; note=1"))
    assert group["lifetime"] == 3600
    assert group["algs"] == "aes-128"
    assert group["acl"][0] == "tcp:443"
    assert len(group["sig"]) == 64
    with pytest.raises(ValueError):
        parse_group(desc() + "; gid=aabbccdd")
    with pytest.raises(ValueError):
        parse_group(desc(group="-site"))
    with pytest.raises(ValueError):
        parse_group(desc(lifetime=59))
    with pytest.raises(ValueError):
        parse_group(desc(acl="tcp:1,tcp:2,tcp:3,tcp:4,tcp:5,tcp:6,tcp:7,tcp:8,tcp:9"))
    with pytest.raises(ValueError):
        parse_group(desc(acl="tcp:443,tcp:443"))


def test_gid_is_lower_case_and_even_length() -> None:
    assert normalize_gid(" A1B2C3D4 ") == "a1b2c3d4"
    assert normalize_gid("00112233445566778899aabbccddeeff") == "00112233445566778899aabbccddeeff"
    for bad in ("a1b2c3d", "a1b2c3d4e5f60718293a4b5c6d7e8f9012", "a1b2c3d4e", "zz112233"):
        with pytest.raises(ValueError):
            normalize_gid(bad)


def test_signature_covers_the_whole_descriptor() -> None:
    group = parse_group(desc())
    assert verify_signature(group, KEY) is True
    assert verify_signature(group, "other") is False
    assert verify_signature(dict(group, sig=group["sig"].upper()), KEY) is True
    assert verify_signature(dict(group, sig=group["sig"][:32] + "0" * 32), KEY) is False
    assert verify_signature(dict(group, sig=""), KEY) is False


def test_lifetime_window_and_acl_matching() -> None:
    assert lifetime_ok(0, 3599, 3600) is True
    assert lifetime_ok(0, 3600, 3600) is False
    assert lifetime_ok(100, 50, 3600) is False
    assert lifetime_ok(0, 0, 3600) is True
    acl = ("tcp:443", "udp:53-99", "*:8080")
    assert acl_match(acl, "tcp:443") is True
    assert acl_match(acl, "udp:53") is True
    assert acl_match(acl, "udp:99") is True
    assert acl_match(acl, "udp:100") is False
    assert acl_match(acl, "udp:8080") is True
    assert acl_match(acl, "udp:9999") is False


def test_rekey_machine_and_full_pipeline() -> None:
    assert rekey_state("joined", "rekey") == "rekeying"
    assert rekey_state("rekeying", "ack") == "joined"
    assert rekey_state("rekeying", "timeout") == "expired"
    with pytest.raises(ValueError):
        rekey_state("expired", "rekey")
    with pytest.raises(ValueError):
        rekey_state("joined", "ack")
    assert evaluate(desc(), CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "gid": "a1b2c3d4",
        "signed": True,
        "state": "joined",
    }
    stale = evaluate(desc(), dict(CTX, issued=0, now=3600))
    assert (stale["stage"], stale["reason"], stale["state"]) == ("lifetime", "stale", "rekeying")
    denied = evaluate(desc(), dict(CTX, packet="udp:443"))
    assert (denied["stage"], denied["reason"], denied["state"]) == ("acl", "denied", "rekeying")
    bad = evaluate(flip_tail(desc()), CTX)
    assert (bad["stage"], bad["reason"], bad["signed"], bad["state"]) == (
        "signature", "bad_signature", False, "rekeying"
    )