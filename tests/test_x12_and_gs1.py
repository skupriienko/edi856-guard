from __future__ import annotations

from edi_856_asn_guard.gs1 import (
    compute_gs1_check_digit,
    normalize_sscc18,
    validate_gtin_by_qualifier,
    validate_sscc18,
    verify_gs1_check_digit,
)
from edi_856_asn_guard.models import TransactionType
from edi_856_asn_guard.x12_parser import detect_transaction_type, parse_x12_envelope


def _make_isa(
    elem_sep: str = "*",
    comp_sep: str = ">",
    seg_term: str = "~",
    ctrl: str = "000000001",
) -> str:
    fields = [
        "ISA",
        "00",
        "          ",
        "00",
        "          ",
        "ZZ",
        "SENDERID       ",
        "ZZ",
        "RECEIVERID     ",
        "261127",
        "1200",
        "U",
        "00401",
        ctrl,
        "0",
        "P",
        comp_sep,
    ]
    isa = elem_sep.join(fields) + seg_term
    assert len(isa) == 106
    return isa


def test_x12_envelope_valid_004010_and_newlines() -> None:
    isa = _make_isa()
    doc = (
        isa + "\r\n"
        "GS*SH*SENDERID*RECEIVERID*20261127*1200*1*X*004010~\n"
        "ST*856*0001~\n"
        "BSN*00*SHIP100*20261127*1200*0001~\n"
        "SE*3*0001~\n"
        "GE*1*1~\n"
        "IEA*1*000000001~\n"
    )
    envelope, findings = parse_x12_envelope(doc)
    assert findings == []
    assert envelope.element_separator == "*"
    assert envelope.component_separator == ">"
    assert envelope.segment_terminator == "~"
    assert len(envelope.groups) == 1
    assert len(envelope.groups[0].transactions) == 1
    assert detect_transaction_type(doc) == TransactionType.X12_856


def test_x12_envelope_isa_length_and_control_mismatch() -> None:
    bad_isa = "ISA*00*          *00*          *ZZ*SHORT*ZZ*REC*261127*1200*U*00401*000000001*0*P*>~"
    envelope, findings = parse_x12_envelope(bad_isa)
    assert any(f.code == "X12_ISA_LENGTH" for f in findings)

    isa = _make_isa(ctrl="000000001")
    doc = (
        isa
        + "GS*SH*SENDERID*RECEIVERID*20261127*1200*10*X*004010~"
        + "ST*856*0001~"
        + "BSN*00*SHIP100*20261127*1200*0001~"
        + "SE*99*0002~"
        + "GE*2*99~"
        + "IEA*2*000000009~"
    )
    _, findings2 = parse_x12_envelope(doc)
    codes = {f.code for f in findings2}
    assert "X12_SE_COUNT_MISMATCH" in codes
    assert "X12_ST_SE_CONTROL_MISMATCH" in codes
    assert "X12_GE_COUNT_MISMATCH" in codes
    assert "X12_GS_GE_CONTROL_MISMATCH" in codes
    assert "X12_IEA_COUNT_MISMATCH" in codes
    assert "X12_ISA_IEA_CONTROL_MISMATCH" in codes


def test_gs1_mod10_sscc18_and_gtin_family() -> None:
    # Known valid SSCC-18: 000614141123456789? Let's compute exact check digit
    payload_17 = "00614141123456789"
    cd = compute_gs1_check_digit(payload_17)
    sscc18 = payload_17 + str(cd)
    assert len(sscc18) == 18
    assert verify_gs1_check_digit(sscc18, (18,))
    assert normalize_sscc18("00" + sscc18) == sscc18
    ok, norm, _ = validate_sscc18("00" + sscc18)
    assert ok and norm == sscc18

    # Corrupt check digit
    bad_sscc18 = payload_17 + str((cd + 1) % 10)
    ok_bad, _, msg = validate_sscc18(bad_sscc18)
    assert not ok_bad
    assert "check digit" in msg.lower()

    # GTIN-8, GTIN-12 (UPC-12), GTIN-13 (EAN-13), GTIN-14
    for base in ("1234567", "03600029145", "400638133393", "1001234567890"):
        gtin = base + str(compute_gs1_check_digit(base))
        assert verify_gs1_check_digit(gtin)

    ok_up, _ = validate_gtin_by_qualifier("UP", "03600029145" + str(compute_gs1_check_digit("03600029145")))
    assert ok_up
    ok_en, _ = validate_gtin_by_qualifier("EN", "400638133393" + str(compute_gs1_check_digit("400638133393")))
    assert ok_en
    ok_bad_up, _ = validate_gtin_by_qualifier("UP", "036000291450")
    assert not ok_bad_up
