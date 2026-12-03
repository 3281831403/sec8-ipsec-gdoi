"""GDOI group descriptor parsing, signature, lifetime, ACL and rekey control.

A descriptor is a semicolon separated ``key=value`` list.  The signature is an
HMAC-SHA256 over ``group|gid|lifetime|algs|acl``.  ``evaluate`` walks parse,
gid, signature, lifetime, acl, rekey and settle in that order, and a stage that
fails leaves both the verdict and the group state untouched.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_ACL = 8
MAX_LIFETIME = 86400
MIN_LIFETIME = 60
ALGS = ("aes-128", "aes-256", "3des")
PROTOS = ("tcp", "udp", "icmp")
STATES = ("joined", "rekeying", "expired")
EVENTS = ("rekey", "ack", "timeout")
TERMINAL = ("expired",)
_NEEDED = ("group", "gid", "lifetime", "algs", "acl")
_GROUP_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("joined", "rekey"): "rekeying",
    ("rekeying", "ack"): "joined",
    ("rekeying", "timeout"): "expired",
}
_NEED_STATE = {"rekey": "joined", "ack": "rekeying", "timeout": "rekeying"}
_ERROR = "invalid gdoi group"


def normalize_gid(gid):
    if not isinstance(gid, str):
        raise ValueError(_ERROR)
    value = gid.strip().lower()
    if not 8 <= len(value) <= 32:
        raise ValueError(_ERROR)
    if len(value) % 2:
        raise ValueError(_ERROR)
    if not set(value) <= _HEX:
        raise ValueError(_ERROR)
    return value


def _digits(text):
    return bool(text) and all(char in "0123456789" for char in text)


def _port_spec(spec):
    if spec == "*":
        return ("*",)
    if "-" in spec:
        low, separator, high = spec.partition("-")
        if not separator or not _digits(low) or not _digits(high):
            raise ValueError(_ERROR)
        start, stop = int(low), int(high)
        if not (0 <= start <= stop <= 65535):
            raise ValueError(_ERROR)
        return ("range", start, stop)
    if not _digits(spec) or not 0 <= int(spec) <= 65535:
        raise ValueError(_ERROR)
    return ("exact", int(spec))


def _entry(text):
    proto, separator, spec = text.partition(":")
    proto = proto.strip().lower()
    spec = spec.strip()
    if not separator or (proto not in PROTOS and proto != "*"):
        raise ValueError(_ERROR)
    return proto, _port_spec(spec)


def parse_group(text):
    """Parse the descriptor; duplicates, ranges and list sizes are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for name in _NEEDED:
        if name not in fields:
            raise ValueError(_ERROR)
    name = fields["group"]
    if not 1 <= len(name) <= 16 or not set(name) <= _GROUP_CHARS:
        raise ValueError(_ERROR)
    if name[0] == "-" or name[-1] == "-":
        raise ValueError(_ERROR)
    if not fields["lifetime"] or not _digits(fields["lifetime"]):
        raise ValueError(_ERROR)
    lifetime = int(fields["lifetime"])
    if not MIN_LIFETIME <= lifetime <= MAX_LIFETIME:
        raise ValueError(_ERROR)
    algs = fields["algs"].lower()
    if algs not in ALGS:
        raise ValueError(_ERROR)
    raw_acl = [item.strip() for item in fields["acl"].split(",")]
    if not 1 <= len(raw_acl) <= MAX_ACL:
        raise ValueError(_ERROR)
    acl = []
    for item in raw_acl:
        _entry(item)
        if item.lower() in acl:
            raise ValueError(_ERROR)
        acl.append(item.lower())
    signature = fields.get("sig", "").lower()
    if signature and (len(signature) != 64 or not set(signature) <= _HEX):
        raise ValueError(_ERROR)
    return {
        "group": name,
        "gid": fields["gid"],
        "lifetime": lifetime,
        "algs": algs,
        "acl": tuple(acl),
        "sig": signature,
        "fields": tuple(sorted(seen)),
    }


def canonical(group):
    """Return the byte string that the signature authenticates."""
    return "|".join(
        (
            group["group"],
            group["gid"],
            str(group["lifetime"]),
            group["algs"],
            ",".join(group["acl"]),
        )
    ).encode("ascii")


def verify_signature(group, key):
    """Return True when sig is the full HMAC-SHA256 of the canonical form."""
    if not isinstance(key, str) or not key:
        raise ValueError(_ERROR)
    signature = group.get("sig")
    if not isinstance(signature, str):
        return False
    signature = signature.lower()
    if len(signature) != 64 or not set(signature) <= _HEX:
        return False
    expected = hmac.new(key.encode("utf-8"), canonical(group), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def lifetime_ok(issued, now, lifetime):
    """Return True while now sits inside the half open validity window."""
    for value in (issued, now, lifetime):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if lifetime <= 0:
        raise ValueError(_ERROR)
    if issued > now:
        return False
    return now - issued < lifetime


def _covers(spec, number):
    if spec == ("*",):
        return True
    if spec[0] == "exact":
        return spec[1] == number
    return spec[1] <= number <= spec[2]


def acl_match(acl, packet):
    """Return True on the first entry that covers the packet."""
    if not isinstance(packet, str):
        raise ValueError(_ERROR)
    proto, separator, port = packet.partition(":")
    proto = proto.strip().lower()
    if not separator or proto not in PROTOS or not _digits(port.strip()):
        raise ValueError(_ERROR)
    number = int(port.strip())
    if not 0 <= number <= 65535:
        raise ValueError(_ERROR)
    for item in acl:
        rule_proto, spec = _entry(item)
        if rule_proto not in (proto, "*"):
            continue
        if _covers(spec, number):
            return True
    return False


def rekey_state(state, event):
    """Return the successor state; expired is terminal and never moves."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the seven ordered stages and return one atomic result."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "gid": None,
        "signed": False,
        "state": None,
    }
    try:
        group = parse_group(text)
        state = ctx["state"]
        event = ctx["event"]
        now = ctx["now"]
        packet = ctx["packet"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "gid"
    result["reason"] = "bad_gid"
    try:
        gid = normalize_gid(group["gid"])
    except ValueError:
        return result
    result["gid"] = gid
    result["stage"] = "signature"
    result["reason"] = "unsigned"
    try:
        signed = verify_signature(group, ctx["key"])
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        result["reason"] = "bad_signature"
        return result
    result["signed"] = True
    result["stage"] = "lifetime"
    result["reason"] = "stale"
    try:
        fresh = lifetime_ok(ctx["issued"], now, group["lifetime"])
    except (ValueError, KeyError, TypeError):
        return result
    if not fresh:
        return result
    result["stage"] = "acl"
    result["reason"] = "denied"
    try:
        allowed = acl_match(group["acl"], packet)
    except (ValueError, KeyError, TypeError):
        result["reason"] = "bad_packet"
        return result
    if not allowed:
        return result
    result["stage"] = "rekey"
    result["reason"] = "event_mismatch"
    if _NEED_STATE[event] != state:
        return result
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = rekey_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result