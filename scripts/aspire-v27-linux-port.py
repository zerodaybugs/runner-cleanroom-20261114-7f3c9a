#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

EXPECTED_INPUT_RUN_SHA256 = "d9d6e8fc6408a5d905f0deec63f026c6b3851db958fc2a9c5a9c2d970b404fc9"
EXPECTED_OUTPUT_RUN_SHA256 = "df1b860f9bf491f1595ea5cf5279c146b019af8b5699c7e947321a0cae7f99c8"
EXPECTED_BROWSER_SHA256 = "a5553a24a95f9bd1b4f340e5acdcd6ee8d63588d875700ce0024ed659005351e"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def replace_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise SystemExit(f"{label} marker count={count}")
    return source.replace(old, new, 1)


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit(f"usage: {sys.argv[0]} RUN_SH BROWSER_JS RECEIPT_JSON")

    run_path = pathlib.Path(sys.argv[1])
    browser_path = pathlib.Path(sys.argv[2])
    receipt_path = pathlib.Path(sys.argv[3])

    before = run_path.read_bytes()
    before_sha = sha256(before)
    browser_sha = sha256(browser_path.read_bytes())
    if before_sha != EXPECTED_INPUT_RUN_SHA256:
        raise SystemExit(f"unexpected v22 run input SHA-256: {before_sha}")
    if browser_sha != EXPECTED_BROWSER_SHA256:
        raise SystemExit(f"unexpected browser SHA-256: {browser_sha}")

    source = before.decode("utf-8")
    source = replace_once(
        source,
        "  sw_vers 2>/dev/null || true",
        "  uname -a\n  cat /etc/os-release 2>/dev/null || true",
        "console OS metadata",
    )
    source = replace_once(
        source,
        'sw_vers > "$EVIDENCE/sw_vers.txt"',
        '{ uname -a; cat /etc/os-release 2>/dev/null || true; } > "$EVIDENCE/os-release.txt"',
        "evidence OS metadata",
    )

    old_trust = '''run_timeout_logged 60 "$EVIDENCE/devcert-system-trust.log" sudo security add-trusted-cert \\
  -d -r trustRoot -k /Library/Keychains/System.keychain "$DEV_CERT_PEM"
run_timeout_logged 60 "$EVIDENCE/devcert-check-trust.log" dotnet dev-certs https --check --trust
run_timeout_logged 60 "$EVIDENCE/devcert-security-verify.log" security verify-cert -c "$DEV_CERT_PEM" -p ssl -s localhost'''
    new_trust = '''NSS_DB="${HOME}/.pki/nssdb"
CERT_NICK="Aspire-Residual-Localhost"
mkdir -p "$NSS_DB"
if [[ ! -f "$NSS_DB/cert9.db" ]]; then
  run_timeout_logged 60 "$EVIDENCE/devcert-nss-init.log" certutil -N -d "sql:$NSS_DB" --empty-password
fi
certutil -D -d "sql:$NSS_DB" -n "$CERT_NICK" >/dev/null 2>&1 || true
run_timeout_logged 60 "$EVIDENCE/devcert-nss-import.log" certutil -A -d "sql:$NSS_DB" -n "$CERT_NICK" -t "C,," -i "$DEV_CERT_PEM"
run_timeout_logged 60 "$EVIDENCE/devcert-nss-list.log" certutil -L -d "sql:$NSS_DB" -n "$CERT_NICK"
run_timeout_logged 60 "$EVIDENCE/devcert-openssl-verify.log" openssl verify -CAfile "$DEV_CERT_PEM" "$DEV_CERT_PEM"'''
    source = replace_once(source, old_trust, new_trust, "certificate trust block")

    source = replace_once(
        source,
        '''    stat -f 'MODE=%Lp UID=%u GID=%g BYTES=%z' "$pidlog" > "$out/victim-pid-log-stat.txt"''',
        '''    stat --printf='MODE=%a UID=%u GID=%g BYTES=%s\\n' "$pidlog" > "$out/victim-pid-log-stat.txt"''',
        "victim proof stat",
    )

    forbidden = [
        "sw_vers",
        "security add-trusted-cert",
        "/Library/Keychains/System.keychain",
        "security verify-cert",
        "stat -f",
        "dotnet dev-certs https --check --trust",
        "--ignore-certificate-errors",
        "ignoreHTTPSErrors: true",
        "curl -k",
        "--insecure",
    ]
    remaining = [marker for marker in forbidden if marker in source]
    if remaining:
        raise SystemExit(f"forbidden platform or trust bypass markers remain: {remaining}")

    required = [
        'certutil -A -d "sql:$NSS_DB"',
        'curl --cacert "$DEV_CERT_PEM"',
        "ASPIRE_CONTAINER_RUNTIME=docker",
        'matrix_profile="${ZDB_MATRIX_PROFILE:-full}"',
        "dashboardPortDiscoveredFromReferrer",
        "captured_dashboard_port",
    ]
    missing = [marker for marker in required if marker not in source]
    if missing:
        raise SystemExit(f"required security-contract markers missing: {missing}")

    run_path.write_text(source, encoding="utf-8")
    after = run_path.read_bytes()
    after_sha = sha256(after)
    if after_sha != EXPECTED_OUTPUT_RUN_SHA256:
        raise SystemExit(f"unexpected Linux-port output SHA-256: {after_sha}")

    receipt = {
        "schema": "aspire-v27-linux-port-receipt-v1",
        "inputRunSha256": before_sha,
        "outputRunSha256": after_sha,
        "browserSha256": browser_sha,
        "scope": "platform-only port; exploit logic, lane selection, source-to-sink assertions, natural fix, and stock revert semantics unchanged",
        "changes": [
            "replace macOS version collection with uname and os-release",
            "replace macOS System.keychain import with the current user's Chromium NSS certificate database",
            "replace BSD stat formatting with GNU stat formatting",
            "preserve exact-CA curl readiness and forbid browser TLS bypass",
        ],
        "certificateTrust": {
            "store": "${HOME}/.pki/nssdb",
            "tool": "certutil",
            "browserBypass": False,
        },
    }
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
