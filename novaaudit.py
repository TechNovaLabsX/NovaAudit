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

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    groups = p.add_subparsers(dest="module", required=True)
    for name in ("integrity", "config", "logs"):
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
