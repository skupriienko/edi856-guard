from __future__ import annotations

from pathlib import Path

from edi_856_asn_guard.asn_validator import to_sarif, validate_856
from edi_856_asn_guard.gs1 import compute_gs1_check_digit
from edi_856_asn_guard.models import RetailerProfile
from edi_856_asn_guard.storage import GuardStorage


def _sscc(base17: str) -> str:
    return base17 + str(compute_gs1_check_digit(base17))


def _upc(base11: str) -> str:
    return base11 + str(compute_gs1_check_digit(base11))


def _build_valid_856(sscc18: str | None = None, bsn05: str = "0001") -> str:
    s18 = sscc18 or _sscc("00614141000000001")
    u12 = _upc("03600029145")
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~"
    assert len(isa) == 106
    if bsn05 == "0001":
        hl_body = [
            "HL*1**S*1~",
            "TD1*CTN*10****G*125.5*LB~",
            "TD5*B*2*SCAC*M~",
            "REF*BM*BOL998877~",
            "DTM*011*20261127~",
            "DTM*017*20261130~",
            "N1*SF*ACME WAREHOUSE*92*WH01~",
            "N1*ST*WALMART DC 6012*92*6012~",
            "HL*2*1*O*1~",
            "PRF*PO123456~",
            "HL*3*2*P*1~",
            f"MAN*GM*00{s18}~",
            "HL*4*3*I*0~",
            f"LIN*1*UP*{u12}~",
            "SN1*1*24*EA~",
            "CTT*4~",
        ]
    else:
        hl_body = [
            "HL*1**S*1~",
            "TD1*CTN*10****G*125.5*LB~",
            "TD5*B*2*SCAC*M~",
            "REF*BM*BOL998877~",
            "DTM*011*20261127~",
            "DTM*017*20261130~",
            "N1*SF*ACME WAREHOUSE*92*WH01~",
            "N1*ST*WALMART DC 6012*92*6012~",
            "HL*2*1*O*1~",
            "PRF*PO123456~",
            "HL*3*2*I*1~",
            f"LIN*1*UP*{u12}~",
            "SN1*1*24*EA~",
            "HL*4*3*P*0~",
            f"MAN*GM*00{s18}~",
            "CTT*4~",
        ]
    tx = ["ST*856*0001~", f"BSN*00*SHIP9001*20261127*1200*{bsn05}~", *hl_body]
    se_count = len(tx) + 1
    tx.append(f"SE*{se_count}*0001~")
    return isa + "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~" + "IEA*1*000000001~"


def test_valid_856_pick_and_pack_and_standard_carton_pack(tmp_path: Path) -> None:
    storage = GuardStorage(tmp_path / "guard.db")
    doc_0001 = _build_valid_856(sscc18=_sscc("00614141000000001"), bsn05="0001")
    report1 = validate_856(doc_0001, retailer=RetailerProfile.WALMART_SQEP, storage=storage)
    assert report1.passed, [f.message for f in report1.findings]
    assert report1.hl_count == 4

    doc_0002 = _build_valid_856(sscc18=_sscc("00614141000000002"), bsn05="0002")
    report2 = validate_856(doc_0002, retailer=RetailerProfile.TARGET, storage=storage)
    assert report2.passed, [f.message for f in report2.findings]


def test_856_hl_hierarchy_cycle_orphan_ctt_and_bsn_errors(tmp_path: Path) -> None:
    storage = GuardStorage(tmp_path / "guard.db")
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~"
    tx = [
        "ST*856*0001~",
        "BSN*00*TBD*20260230*2599*0001~",  # invalid BSN02=TBD, invalid date 0230, invalid time 2599
        "HL*1**O*1~",  # root must be S
        "HL*3*99*P*0~",  # non-sequential HL01=3, orphan parent 99
        "DTM*011*20261130~",
        "DTM*017*20261127~",  # shipped after delivery
        "CTT*9~",  # CTT01 != 2
    ]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    doc = isa + "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"
    report = validate_856(doc, retailer=RetailerProfile.WALMART_SQEP, storage=storage)
    assert not report.passed
    codes = {f.code for f in report.findings}
    assert "BSN_PLACEHOLDER_SHIPMENT_ID" in codes
    assert "BSN_INVALID_DATE" in codes
    assert "BSN_INVALID_TIME" in codes
    assert "HL_ROOT_LEVEL" in codes
    assert "HL_NON_SEQUENTIAL" in codes
    assert "HL_ORPHAN_PARENT" in codes
    assert "DTM_SHIPPED_AFTER_DELIVERY" in codes
    assert "CTT_HL_COUNT_MISMATCH" in codes
    assert report.estimated_chargeback_prevented_usd > 0


def test_856_90_day_sscc18_duplicate_across_shipments(tmp_path: Path) -> None:
    storage = GuardStorage(tmp_path / "guard.db")
    s18 = _sscc("00614141000000077")
    doc1 = _build_valid_856(sscc18=s18)
    r1 = validate_856(doc1, storage=storage)
    assert r1.passed

    # Same SSCC-18 in a different shipment ID
    doc2 = doc1.replace("SHIP9001", "SHIP9002")
    r2 = validate_856(doc2, storage=storage)
    assert not r2.passed
    assert any(f.code == "SSCC18_DUPLICATE_90_DAY" for f in r2.findings)


def test_856_sarif_export(tmp_path: Path) -> None:
    storage = GuardStorage(tmp_path / "guard.db")
    doc = _build_valid_856(sscc18=_sscc("00614141000000088")).replace("CTT*4~", "CTT*99~")
    report = validate_856(doc, storage=storage)
    sarif = to_sarif(report, target_uri="sample.edi")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1
