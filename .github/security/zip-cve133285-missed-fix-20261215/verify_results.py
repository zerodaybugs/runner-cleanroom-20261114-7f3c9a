#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

VECTOR_SHA256 = "ee8626d8297f7d2b72f50d3ae63153b29cb9a8a378666d144ea49620c475ab43"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def check(condition: bool, name: str, checks: dict[str, bool]) -> None:
    checks[name] = bool(condition)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--os", required=True)
    parser.add_argument("--quota", action="store_true")
    args = parser.parse_args()

    root = Path(args.root)
    net10 = load(root / "net10" / "result.json")
    net11 = load(root / "net11" / "result.json")
    checks: dict[str, bool] = {}

    for label, row, runtime, file_version in (
        ("net10", net10, "10.0.16", "10.0.1626"),
        ("net11", net11, "11.0.1", "11.0.126"),
    ):
        check(row["schema"] == "msrc.dotnet.cve-2026-133285.patched-release-missed-fix.v1", f"{label}_schema", checks)
        check(runtime in row["runtime"], f"{label}_runtime", checks)
        check(file_version in (row["compressionAssembly"].get("fileVersion") or ""), f"{label}_compression_file_version", checks)
        check(file_version in (row["zipFileAssembly"].get("fileVersion") or ""), f"{label}_zipfile_file_version", checks)
        check(row["candidateVector"]["Sha256"] == VECTOR_SHA256, f"{label}_vector_sha", checks)
        check(row["candidateVector"]["Bytes"] == 415, f"{label}_vector_bytes", checks)
        check(row["candidateVector"]["ActualTotal"] == 87, f"{label}_actual_payload", checks)
        check(row["candidateVector"]["Entries"][0]["centralLength"] == 66_060_288, f"{label}_declared_length", checks)
        check(row["controlRead"]["ok"] is True and row["controlRead"]["copied"] == 87, f"{label}_control_read", checks)
        check(row["controlExtract"]["ok"] is True, f"{label}_control_extract", checks)

        # Both versions are publicly listed as patched for CVE-2026-133285. The
        # current shipped binaries nevertheless accept the exact truncated stored
        # entry, return only the 87 actual bytes, and report successful extraction.
        check(row["candidateRead"]["ok"] is True, f"{label}_patched_release_accepts_truncated_entry", checks)
        check(row["candidateRead"].get("copied") == 87, f"{label}_patched_release_returns_short_content", checks)
        check(row["candidateExtract"]["ok"] is True, f"{label}_patched_release_reports_extract_success", checks)
        outputs = row["candidateExtract"].get("outputs", [])
        check(len(outputs) == 3 and all(item["logicalBytes"] == 29 for item in outputs), f"{label}_patched_release_short_outputs", checks)

    # The .NET 11 ZipFile helper additionally consumes the forged declared length
    # as a preallocation hint. The .NET 10 release is a useful same-vector control
    # for that separate allocation regression, not a control for the CVE semantic.
    if args.os.startswith("ubuntu"):
        check((net10["candidateExtract"].get("allocatedBytes") or 0) < 1024 * 1024, "linux_net10_no_large_preallocation", checks)
        check((net11["candidateExtract"].get("allocatedBytes") or 0) >= 60 * 1024 * 1024, "linux_net11_large_preallocation", checks)

    if args.quota:
        q10 = load(root / "net10-quota" / "result.json")["quota"]
        q11 = load(root / "net11-quota" / "result.json")["quota"]
        check(q10["extractOk"] is True, "quota_net10_extracts_short_content", checks)
        check(q10["allocatedAfterExtract"] < 1024 * 1024, "quota_net10_no_large_physical_allocation", checks)
        check(q10["protectedWriteOk"] is True, "quota_net10_protected_write_survives", checks)
        check(q11["extractOk"] is True, "quota_net11_extracts_short_content", checks)
        check(q11["allocatedAfterExtract"] >= 60 * 1024 * 1024, "quota_net11_physical_preallocation", checks)
        check(q11["protectedWriteOk"] is False, "quota_net11_protected_write_denied", checks)
        check("No space left on device" in (q11.get("protectedWriteException") or ""), "quota_net11_enospc", checks)

    failed = sorted(name for name, value in checks.items() if not value)
    summary = {
        "schema": "msrc.dotnet.cve-2026-133285.patched-release-missed-fix.summary.v2",
        "os": args.os,
        "checks": checks,
        "checkCount": len(checks),
        "failed": failed,
        "result": "PASS" if not failed else "FAIL",
        "net10ResultSha256": hashlib.sha256((root / "net10" / "result.json").read_bytes()).hexdigest(),
        "net11ResultSha256": hashlib.sha256((root / "net11" / "result.json").read_bytes()).hexdigest(),
    }
    (root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
