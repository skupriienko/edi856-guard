"""Command-line interface for EDI 856 ASN Guard."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import uvicorn

from edi_856_asn_guard.advice_parser import parse_advice
from edi_856_asn_guard.api import create_app, verify_license_token
from edi_856_asn_guard.asn_validator import to_sarif, validate_856
from edi_856_asn_guard.gs1 import compute_gs1_check_digit
from edi_856_asn_guard.models import RetailerProfile, TransactionType
from edi_856_asn_guard.storage import GuardStorage
from edi_856_asn_guard.three_way_match import run_three_way_match
from edi_856_asn_guard.x12_parser import detect_transaction_type


def _collect_files(paths: list[str]) -> list[Path]:
    collected: list[Path] = []
    for p_str in paths:
        p = Path(p_str)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file():
                    collected.append(child)
        elif p.is_file():
            collected.append(p)
    return collected


def _cmd_check(args: argparse.Namespace) -> int:
    files = _collect_files(args.paths)
    if not files:
        print("No input files found.", file=sys.stderr)
        return 2

    retailer = RetailerProfile(args.retailer)
    storage = GuardStorage(args.db)

    by_type: dict[TransactionType, list[tuple[Path, str]]] = {}
    for fpath in files:
        text = fpath.read_text(encoding="utf-8")
        tx_type = detect_transaction_type(text)
        by_type.setdefault(tx_type, []).append((fpath, text))

    # If multiple files include 850 + 856 (+ optional 810), run 3-way match automatically
    if len(files) > 1 and TransactionType.X12_850 in by_type and TransactionType.X12_856 in by_type:
        po_text = by_type[TransactionType.X12_850][0][1]
        asn_text = by_type[TransactionType.X12_856][0][1]
        inv_text = by_type[TransactionType.X12_810][0][1] if TransactionType.X12_810 in by_type else None
        match_rep = run_three_way_match(po_text, asn_text, inv_text, retailer=retailer)
        if args.json:
            print(match_rep.model_dump_json(indent=2))
        else:
            status = "PASS" if match_rep.passed else "FAIL"
            print(f"[3-WAY MATCH] {status} | PO={match_rep.po_number} | Findings={len(match_rep.findings)}")
            for f in match_rep.findings:
                print(f"  - [{f.severity}] {f.code}: {f.message} -> {f.remediation}")
        return 0 if match_rep.passed else 1

    all_passed = True
    for fpath in files:
        text = fpath.read_text(encoding="utf-8")
        tx_type = detect_transaction_type(text)
        if tx_type in (TransactionType.X12_824, TransactionType.X12_997):
            adv = parse_advice(text)
            if adv.status == "REJECTED":
                all_passed = False
            if args.json:
                print(adv.model_dump_json(indent=2))
            else:
                print(f"[{tx_type.value}] {fpath.name}: {adv.status}")
                for item in adv.items:
                    print(f"  - {item.plain_english} | Fix: {item.remediation}")
        else:
            rep = validate_856(text, retailer=retailer, storage=storage)
            if not rep.passed:
                all_passed = False
            if args.sarif:
                print(json.dumps(to_sarif(rep, target_uri=str(fpath)), indent=2))
            elif args.json:
                print(rep.model_dump_json(indent=2))
            else:
                status = "PASS" if rep.passed else "FAIL"
                print(
                    f"[856] {fpath.name}: {status} | HL={rep.hl_count} | "
                    f"Risk Prevented=${rep.estimated_chargeback_prevented_usd:.2f}"
                )
                for f in rep.findings:
                    print(f"  - [{f.severity}] {f.code}: {f.message} -> {f.remediation}")

    return 0 if all_passed else 1


def _cmd_match(args: argparse.Namespace) -> int:
    po_text = Path(args.po_850).read_text(encoding="utf-8")
    asn_text = Path(args.asn_856).read_text(encoding="utf-8")
    inv_text = Path(args.inv_810).read_text(encoding="utf-8") if args.inv_810 else None
    rep = run_three_way_match(po_text, asn_text, inv_text, retailer=RetailerProfile(args.retailer))
    if args.json:
        print(rep.model_dump_json(indent=2))
    else:
        print(f"3-Way Match: {'PASS' if rep.passed else 'FAIL'} | PO={rep.po_number}")
        for f in rep.findings:
            print(f"  - [{f.severity}] {f.code}: {f.message}")
    return 0 if rep.passed else 1


def _cmd_advice(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8")
    rep = parse_advice(text)
    if args.json:
        print(rep.model_dump_json(indent=2))
    else:
        print(f"Advice ({rep.transaction_type.value}): {rep.status}")
        for item in rep.items:
            print(f"  - {item.plain_english} | Risk: {item.chargeback_risk} | Fix: {item.remediation}")
    return 0 if rep.status != "REJECTED" else 1


def _cmd_verify_license(args: argparse.Namespace) -> int:
    status = verify_license_token(args.token)
    if args.json:
        print(status.model_dump_json(indent=2))
    else:
        print(f"Tier: {status.tier} | Valid: {status.valid} | {status.message}")
    return 0 if status.valid else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    s18 = "00614141000000999" + str(compute_gs1_check_digit("00614141000000999"))
    u12 = "03600029145" + str(compute_gs1_check_digit("03600029145"))
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~"
    tx = [
        "ST*856*0001~",
        "BSN*00*BENCH01*20261127*1200*0001~",
        "HL*1**S*1~",
        "TD1*CTN*10****G*100*LB~",
        "TD5*B*2*SCAC*M~",
        "REF*BM*BOL1~",
        "DTM*011*20261127~",
        "N1*SF*ORIGIN*92*1~",
        "N1*ST*DEST*92*2~",
        "HL*2*1*O*1~",
        "PRF*PO1~",
        "HL*3*2*P*1~",
        f"MAN*GM*00{s18}~",
        "HL*4*3*I*0~",
        f"LIN*1*UP*{u12}~",
        "SN1*1*24*EA~",
        "CTT*4~",
    ]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    sample = isa + "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"

    iterations = args.iterations
    start = time.perf_counter()
    for _ in range(iterations):
        validate_856(sample, retailer=RetailerProfile.WALMART_SQEP, storage=None)
    elapsed = time.perf_counter() - start
    per_sec = iterations / elapsed if elapsed > 0 else 0.0
    print(f"Validated {iterations} 856 ASNs in {elapsed:.3f}s ({per_sec:.1f} ASNs/sec)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="edi-856-guard", description="EDI 856 ASN Guard CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Auto-detect and validate X12 files (or 3-way match).")
    p_check.add_argument("paths", nargs="+")
    p_check.add_argument("--retailer", default="generic", choices=[r.value for r in RetailerProfile])
    p_check.add_argument("--json", action="store_true")
    p_check.add_argument("--sarif", action="store_true")
    p_check.add_argument("--db", default="edi_asn_guard.db")

    p_match = sub.add_parser("match", help="Run 3-way match across 850, 856, and optional 810.")
    p_match.add_argument("po_850")
    p_match.add_argument("asn_856")
    p_match.add_argument("inv_810", nargs="?")
    p_match.add_argument("--retailer", default="generic", choices=[r.value for r in RetailerProfile])
    p_match.add_argument("--json", action="store_true")

    p_adv = sub.add_parser("advice", help="Parse 824 Application Advice or 997 Functional Ack.")
    p_adv.add_argument("file")
    p_adv.add_argument("--json", action="store_true")

    p_srv = sub.add_parser("serve", help="Start Web UI & REST/MCP server.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--db", default="edi_asn_guard.db")

    p_lic = sub.add_parser("verify-license", help="Verify Seed/Commercial license status.")
    p_lic.add_argument("--token", default=None)
    p_lic.add_argument("--json", action="store_true")

    p_bench = sub.add_parser("benchmark", help="Run ASN validation throughput benchmark.")
    p_bench.add_argument("--iterations", type=int, default=500)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "match":
        return _cmd_match(args)
    if args.command == "advice":
        return _cmd_advice(args)
    if args.command == "serve":
        app = create_app(db_path=args.db)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    if args.command == "verify-license":
        return _cmd_verify_license(args)
    if args.command == "benchmark":
        return _cmd_benchmark(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
