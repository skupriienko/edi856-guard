from __future__ import annotations

import re
from pathlib import Path

from edi_856_asn_guard.asn_validator import validate_856
from edi_856_asn_guard.gs1 import compute_gs1_check_digit, validate_sscc18
from edi_856_asn_guard.storage import GuardStorage

REPO_ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_TOKENS = [
    "domain:business",
    "TOKQOR",
    "tokqor",
    "Portfolio Rank",
    "Prototype #",
    "MCDA",
    "Swarm Run",
    "Trojan-Horse",
    "Founder Stack",
    "BWI",
    "Ideality",
    "Code Nodes",
]

CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")


def test_public_repo_purity_english_only_and_zero_leakage() -> None:
    self_path = Path(__file__).resolve()
    scan_dirs = ["src", "tests", "docs", "scripts", "rust"]
    root_files = ["README.md", "pyproject.toml", "LICENSE", "LICENSE-COMMERCIAL.md"]

    files_to_scan: list[Path] = []
    for name in root_files:
        p = REPO_ROOT / name
        if p.exists():
            files_to_scan.append(p)
    for d in scan_dirs:
        dp = REPO_ROOT / d
        if dp.exists():
            for p in dp.rglob("*"):
                if p.is_file() and p.suffix in {".py", ".md", ".toml", ".rs", ".txt", ".json"}:
                    if "target" in p.parts or "__pycache__" in p.parts:
                        continue
                    files_to_scan.append(p)

    for file_path in files_to_scan:
        if file_path.resolve() == self_path:
            continue
        text = file_path.read_text(encoding="utf-8")
        assert not CYRILLIC_RE.search(text), f"Cyrillic character found in {file_path}"
        for token in FORBIDDEN_TOKENS:
            assert token not in text, f"Forbidden token {token!r} found in {file_path}"


def test_edge_cases_empty_input_and_intra_asn_duplicate_sscc(tmp_path: Path) -> None:
    storage = GuardStorage(tmp_path / "edge.db")
    r_empty = validate_856("", storage=storage)
    assert not r_empty.passed

    ok_18, _, _ = validate_sscc18("12345")
    assert not ok_18

    s18 = "00614141000000333" + str(compute_gs1_check_digit("00614141000000333"))
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~"
    tx = [
        "ST*856*0001~",
        "BSN*00*SHIP300*20261127*1200*0001~",
        "HL*1**S*1~",
        "HL*2*1*O*1~",
        "PRF*PO300~",
        "HL*3*2*P*0~",
        f"MAN*GM*00{s18}~",
        "HL*4*2*P*0~",
        f"MAN*GM*00{s18}~",
        "CTT*4~",
    ]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    doc = isa + "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"
    r_dup = validate_856(doc, storage=storage)
    assert not r_dup.passed
    assert any(f.code == "SSCC18_DUPLICATE_INTRA_ASN" for f in r_dup.findings)
