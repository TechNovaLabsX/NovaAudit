"""NovaAudit: offline, read-only audit of explicitly selected local evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

LIMIT = 8 * 1024 * 1024
RULES = {
    "debug": (False, "Disable debug mode for production."),
    "require_mfa": (True, "Require multifactor authentication."),
    "audit_logging": (True, "Enable audit logging."),
    "public_access": (False, "Disable public access unless it is required."),
}
LEVELS = {"debug", "info", "warning", "error", "critical"}

def local_bytes(path, limit=LIMIT):
    """Read only an explicitly named, regular, nonsymlink local file."""
    candidate = Path(path)
    if candidate.is_symlink():
        raise ValueError("Symbolic links are not accepted.")
    fd = os.open(candidate, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) |
                 getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("Select a regular file within the size limit.")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("The input exceeded the size limit.")
        return data
    finally:
        os.close(fd)

def config_audit(path):
    obj = json.loads(local_bytes(path))
    if not isinstance(obj, dict):
        raise ValueError("The configuration must be a JSON object.")
    result = []
    for setting, (expected, recommendation) in RULES.items():
        actual = obj.get(setting)
        result.append(dict(setting=setting, state=("unknown" if type(actual) is not bool else (
            "pass" if actual == expected else "review")), recommendation=recommendation))
    return dict(module="config", checks=result)

def integrity_audit(path, expected=None):
    if expected is not None:
        if len(expected) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected):
            raise ValueError("The expected SHA-256 must be 64 hexadecimal digits.")
    actual = hashlib.sha256(local_bytes(path)).hexdigest()
    return dict(module="integrity", sha256=actual,
                matches=None if expected is None else actual == expected.lower())

def log_audit(path):
    counts = {key: 0 for key in sorted(LEVELS | {"other"})}
    invalid = total = 0
    for line in local_bytes(path).splitlines():
        if not line.strip():
            continue
        total += 1
        try:
            entry = json.loads(line)
        except (ValueError, UnicodeError):
            invalid += 1
            continue
        if not isinstance(entry, dict):
            invalid += 1
            continue
        level = entry.get("severity")
        key = level.lower() if isinstance(level, str) else "other"
        counts[key if key in LEVELS else "other"] += 1
    return dict(module="logs", total=total, invalid=invalid, counts=counts)

def response_headers(path):
    """Inspect a locally saved response-header snapshot; no network requests."""
    obj = json.loads(local_bytes(path, 256 * 1024))
    if not isinstance(obj, dict) or set(obj) - {"https", "headers"} or type(obj.get("https")) is not bool:
        raise ValueError("Provide a JSON object with https and headers fields.")
    raw = obj.get("headers")
    if not isinstance(raw, dict) or len(raw) > 100:
        raise ValueError("Provide a headers object with up to 100 fields.")
    headers = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not name or len(name) > 100 or not all(
            c.isascii() and (c.isalnum() or c == "-") for c in name
        ) or not isinstance(value, str) or len(value) > 8192 or any(c in value for c in "\r\n"):
            raise ValueError("Header names and values must be short strings with no line breaks.")
        key = name.lower()
        if key in headers:
            raise ValueError("Header names must not repeat with different case.")
        headers[key] = value.strip()
    csp = headers.get("content-security-policy", "")
    directives = {}
    for part in csp.split(";"):
        terms = part.lower().split()
        if terms:
            directives.setdefault(terms[0], terms[1:])
    referrer = headers.get("referrer-policy", "").lower()
    hsts = headers.get("strict-transport-security", "").lower()
    age = next((s.strip()[8:] for s in hsts.split(";") if s.strip().startswith("max-age=")), "")
    hsts_good = age.isascii() and age.isdecimal() and len(age) < 16 and int(age) > 0
    ancestors = directives.get("frame-ancestors", [])
    xframe = headers.get("x-frame-options", "").upper()
    checks = [
        ("HTTPS snapshot", obj["https"], "Verify that users reach the site over HTTPS."),
        ("Content Security Policy", bool(csp and ("default-src" in directives or "script-src" in directives)),
         "Set an enforced CSP that covers script sources. Test compatibility in staging."),
        ("Frame restrictions", (bool(ancestors) and all(x in {"'self'", "'none'"} for x in ancestors)) if "frame-ancestors" in directives else xframe in {"DENY","SAMEORIGIN"},
         "Review framing requirements and set frame-ancestors or a compatible X-Frame-Options policy."),
        ("Content type sniffing", headers.get("x-content-type-options","").lower()=="nosniff",
         "Set X-Content-Type-Options to nosniff and serve accurate media types."),
        ("Referrer privacy", referrer in {"no-referrer","same-origin","strict-origin","strict-origin-when-cross-origin"},
         "Select an appropriate Referrer-Policy for the page."),
        ("Browser features", bool(headers.get("permissions-policy")),
         "Review which browser features are needed and restrict unused features."),
        ("HTTPS persistence", hsts_good if obj["https"] else None,
         "Review HSTS only after HTTPS is reliably configured; apply a valid max-age."),
    ]
    return {"module":"headers","assessment":"Configuration signals from one snapshot; not a vulnerability test.",
            "checks":[{"check":name,"state":"not_applicable" if ok is None else "pass" if ok else "review",
                       "recommendation":tip} for name,ok,tip in checks]}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    groups = p.add_subparsers(dest="module", required=True)
    for name in ("integrity", "config", "logs", "headers"):
        g = groups.add_parser(name)
        g.add_argument("file")
        if name == "integrity":
            g.add_argument("--expect-sha256")
    args = p.parse_args(argv)
    try:
        if args.module == "integrity":
            result = integrity_audit(args.file, args.expect_sha256)
        elif args.module == "config":
            result = config_audit(args.file)
        elif args.module == "headers":
            result = response_headers(args.file)
        else:
            result = log_audit(args.file)
    except (OSError, ValueError, UnicodeError) as error:
        if isinstance(error, (json.JSONDecodeError, UnicodeError)):
            message = "The input is not valid JSON in this module."
        elif isinstance(error, OSError):
            message = "The selected file could not be read."
        else:
            message = str(error)
        print("Error: " + message, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 1 if result.get("matches") is False else 0

if __name__ == "__main__":
    raise SystemExit(main())
