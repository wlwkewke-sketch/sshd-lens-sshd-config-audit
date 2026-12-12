"""Real OpenSSH algorithm names, grouped by category.

Names below are the identifiers OpenSSH accepts for the corresponding
``sshd_config`` directives (``ssh -Q <category>`` lists the same set for a
given build).  Weak entries are graded by severity: HIGH means the
algorithm is broken or within reach of published attacks, MEDIUM means
deprecated or materially weakened.
"""

from __future__ import annotations

# category -> keyword(s) that carry it in sshd_config.
# Compression is deliberately absent: in sshd_config it takes yes/no/delayed,
# while "none"/"zlib@openssh.com" are names seen in live enumeration output.
CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "kex": ("kexalgorithms",),
    "ciphers": ("ciphers",),
    "macs": ("macs",),
    "hostkey": ("hostkeyalgorithms", "casignaturealgorithms"),
    "pubkey": ("pubkeyacceptedalgorithms", "hostbasedacceptedalgorithms"),
}
KEYWORD_CATEGORY = {
    keyword: category for category, keywords in CATEGORY_KEYWORDS.items() for keyword in keywords
}

# Strong / acceptable names per category.
STRONG: dict[str, frozenset[str]] = {
    "kex": frozenset(
        {
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "gss-group14-sha256-",
            "gss-group16-sha512-",
            "gss-group18-sha512-",
            "gss-curve25519-sha256-",
            "gss-nistp256-sha256-",
            "gss-nistp384-sha384-",
            "gss-nistp521-sha512-",
        }
    ),
    "ciphers": frozenset(
        {
            "chacha20-poly1305@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-ctr",
            "aes192-ctr",
            "aes256-ctr",
        }
    ),
    "macs": frozenset(
        {
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "umac-128@openssh.com",
        }
    ),
    "hostkey": frozenset(
        {
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            "rsa-sha2-256",
            "rsa-sha2-512",
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        }
    ),
    "pubkey": frozenset(),
    "compression": frozenset({"none", "zlib@openssh.com", "zlib"}),
}
STRONG["pubkey"] = STRONG["hostkey"]

# Weak names per category: name -> severity ("high" or "medium").
WEAK: dict[str, dict[str, str]] = {
    "kex": {
        "diffie-hellman-group1-sha1": "high",
        "diffie-hellman-group14-sha1": "medium",
        "diffie-hellman-group-exchange-sha1": "medium",
        "gss-group1-sha1-": "high",
        "gss-group14-sha1-": "medium",
    },
    "ciphers": {
        "arcfour": "high",
        "arcfour128": "high",
        "arcfour256": "high",
        "3des-cbc": "high",
        "aes128-cbc": "medium",
        "aes192-cbc": "medium",
        "aes256-cbc": "medium",
        "blowfish-cbc": "medium",
        "cast128-cbc": "medium",
    },
    "macs": {
        "hmac-md5": "high",
        "hmac-md5-96": "high",
        "hmac-md5-etm@openssh.com": "high",
        "hmac-sha1": "medium",
        "hmac-sha1-96": "medium",
        "hmac-sha1-etm@openssh.com": "medium",
        "hmac-ripemd160@openssh.com": "medium",
        "hmac-ripemd160-etm@openssh.com": "medium",
        "umac-64@openssh.com": "medium",
        "umac-64-etm@openssh.com": "medium",
    },
    "hostkey": {
        "ssh-rsa": "medium",
        "ssh-rsa-cert-v01@openssh.com": "medium",
        "ssh-dss": "high",
        "ssh-dss-cert-v01@openssh.com": "high",
    },
    "pubkey": {},
    "compression": {},
}
WEAK["pubkey"] = dict(WEAK["hostkey"])

KNOWN: dict[str, frozenset[str]] = {
    category: STRONG[category] | frozenset(WEAK[category]) for category in STRONG
}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def max_severity(left: str, right: str) -> str:
    return left if _SEVERITY_RANK[left] >= _SEVERITY_RANK[right] else right


def weak_by_pattern(category: str, name: str) -> str | None:
    """Grade an unlisted name from structural parts of the name itself.

    SSH algorithm names are hyphen-structured, so component checks are
    anchored: ``-sha1`` as a trailing component, a ``-cbc`` suffix, a
    64-bit UMAC tag, and so on.  This catches spelling variants of the
    same weak family without substring guessing on free text.
    """
    lowered = name.lower()
    parts = lowered.split("-")
    if category == "kex":
        if "sha1" in parts or lowered.endswith("-sha1"):
            return "medium"
        if "group1" in parts:
            return "high"
    elif category == "ciphers":
        if lowered.endswith("-cbc"):
            return "medium"
    elif category == "macs":
        core = lowered.split("@", 1)[0]
        core_parts = core.split("-")
        if "md5" in core_parts:
            return "high"
        if "sha1" in core_parts or "ripemd160" in core_parts:
            return "medium"
        if core.startswith("umac-64"):
            return "medium"
    return None


def classify(category: str, name: str) -> tuple[str, str | None]:
    """Return (kind, severity): kind is strong, weak, or unknown.

    Algorithm names are case-sensitive in the SSH protocol and in
    sshd_config, so the tables are matched exactly.  The structural
    pattern check still grades weak families (``-cbc``, ``-sha1``) whose
    spelling differs only in case.
    """
    exact = name.strip()
    if exact in WEAK.get(category, {}):
        return "weak", WEAK[category][exact]
    if exact in STRONG.get(category, set()):
        return "strong", None
    pattern = weak_by_pattern(category, exact)
    if pattern is not None:
        return "weak", pattern
    if exact in KNOWN.get(category, set()):
        return "strong", None
    # A name known in another category is still wrong here; it is reported
    # as unknown for this directive, which is how sshd rejects it.
    return "unknown", None


def parse_algorithm_list(value: str) -> tuple[str, list[str], list[str]]:
    """Split an OpenSSH algorithm list value.

    Returns (mode, entries, problems).  Mode is ``plain``, ``append``
    (leading ``+``), ``remove`` (leading ``-``), or ``prepend`` (leading
    ``^``) per sshd_config(5).  Problems collects structural defects such
    as empty entries from a trailing comma.
    """
    text = value.strip()
    mode = "plain"
    if text[:1] in ("+", "-", "^"):
        mode = {"+": "append", "-": "remove", "^": "prepend"}[text[0]]
        text = text[1:].strip()
    entries: list[str] = []
    problems: list[str] = []
    if not text:
        return mode, entries, ["algorithm list is empty"]
    for raw in text.split(","):
        entry = raw.strip()
        if not entry:
            problems.append("empty entry (check for a trailing or doubled comma)")
            continue
        entries.append(entry)
    return mode, entries, problems


def normalize_category(raw: str) -> str | None:
    """Map a policy/external category spelling to a canonical category."""
    key = "".join(ch for ch in raw.lower() if ch.isalnum())
    aliases = {
        "key": "hostkey",
        "kex": "kex",
        "kexalgorithms": "kex",
        "keyexchange": "kex",
        "keyexchangealgorithms": "kex",
        "ciphers": "ciphers",
        "cipher": "ciphers",
        "enc": "ciphers",
        "encryption": "ciphers",
        "encryptionalgorithms": "ciphers",
        "encalgorithms": "ciphers",
        "macs": "macs",
        "mac": "macs",
        "macalgorithms": "macs",
        "hostkey": "hostkey",
        "hostkeyalgorithms": "hostkey",
        "serverhostkey": "hostkey",
        "serverhostkeyalgorithms": "hostkey",
        "hostkeyalgo": "hostkey",
        "pubkey": "pubkey",
        "pubkeyacceptedalgorithms": "pubkey",
        "pubkeyacceptedkeytypes": "pubkey",
        "hostbasedacceptedalgorithms": "pubkey",
        "compression": "compression",
        "compressionalgorithms": "compression",
    }
    return aliases.get(key)
