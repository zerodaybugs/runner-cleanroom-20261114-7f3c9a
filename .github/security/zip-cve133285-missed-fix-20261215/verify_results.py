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

    check(net10["candidateRead"]["ok"] is False, "net10_candidate_read_rejected", checks)
    check(net10["candidateRead"].get("exceptionType") == "System.IO.InvalidDataException", "net10_candidate_read_exception", checks)
    check(net10["candidateExtract"]["ok"] is False, "net10_candidate_extract_rejected", checks)
    check(net10["candidateExtract"].get("exceptionType") == "System.IO.InvalidDataException", "net10_candidate_extract_exception", checks)

    check(net11["candidateRead"]["ok"] is True, "net11_candidate_read_accepted", checks)
    check(net11["candidateRead"].get("copied") == 87, "net11_candidate_read_actual_bytes", checks)
    check(net11["candidateExtract"]["ok"] is True, "net11_candidate_extract_accepted", checks)
    net11_outputs = net11["candidateExtract"].get("outputs", [])
    check(len(net11_outputs) == 3 and all(item["logicalBytes"] == 29 for item in net11_outputs), "net11_candidate_outputs", checks)

    if args.quota:
        q10 = load(root / "net10-quota" / "result.json")["quota"]
        q11 = load(root / "net11-quota" / "result.json")["quota"]
        check(q10["extractOk"] is False, "quota_net10_extract_rejected", checks)
        check(q10["protectedWriteOk"] is True, "quota_net10_protected_write_survives", checks)
        check(q11["extractOk"] is True, "quota_net11_extract_accepted", checks)
        check(q11["allocatedAfterExtract"] >= 60 * 1024 * 1024, "quota_net11_physical_allocation", checks)
        check(q11["protectedWriteOk"] is False, "quota_net11_protected_write_denied", checks)

    failed = sorted(name for name, value in checks.items() if not value)
    summary = {
        "schema": "msrc.dotnet.cve-2026-133285.patched-release-missed-fix.summary.v1",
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
