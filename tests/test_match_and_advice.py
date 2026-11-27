from __future__ import annotations

from edi_856_asn_guard.advice_parser import parse_advice
from edi_856_asn_guard.gs1 import compute_gs1_check_digit
from edi_856_asn_guard.models import RetailerProfile
from edi_856_asn_guard.three_way_match import run_three_way_match


def _upc(base11: str) -> str:
    return base11 + str(compute_gs1_check_digit(base11))


def _sscc(base17: str) -> str:
    return base17 + str(compute_gs1_check_digit(base17))


def _wrap_x12(gs_func: str, st_code: str, body: list[str]) -> str:
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*RETAILER       *261127*1200*U*00401*000000001*0*P*>~"
    tx = [f"ST*{st_code}*0001~", *body]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    return isa + f"GS*{gs_func}*VENDOR01*RETAILER*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"


def test_three_way_match_pass_and_mismatch() -> None:
    u12 = _upc("03600029145")
    s18 = _sscc("00614141000000111")

    po_850 = _wrap_x12(
        "PO",
        "850",
        [
            "BEG*00*SA*PO123456**20261120~",
            f"PO1*1*24*EA*10.50*PE*UP*{u12}~",
            "CTT*1~",
        ],
    )
    asn_856 = _wrap_x12(
        "SH",
        "856",
        [
            "BSN*00*SHIP100*20261127*1200*0001~",
            "HL*1**S*1~",
            "HL*2*1*O*1~",
            "PRF*PO123456~",
            "HL*3*2*P*1~",
            f"MAN*GM*00{s18}~",
            "HL*4*3*I*0~",
            f"LIN*1*UP*{u12}~",
            "SN1*1*24*EA~",
            "CTT*4~",
        ],
    )
    inv_810 = _wrap_x12(
        "IN",
        "810",
        [
            "BIG*20261127*INV900*20261120*PO123456~",
            f"IT1*1*24*EA*10.50*PE*UP*{u12}~",
            "TDS*25200~",
        ],
    )

    ok_report = run_three_way_match(po_850, asn_856, inv_810, retailer=RetailerProfile.WALMART_SQEP)
    assert ok_report.passed, [f.message for f in ok_report.findings]

    # Introduce PO mismatch, over-shipment, price mismatch, and TDS mismatch
    bad_asn = asn_856.replace("SN1*1*24*EA~", "SN1*1*30*EA~")
    bad_inv = inv_810.replace("PO123456", "PO999999").replace("10.50", "12.00").replace("TDS*25200~", "TDS*99999~")
    bad_report = run_three_way_match(po_850, bad_asn, bad_inv, retailer=RetailerProfile.WALMART_SQEP)
    assert not bad_report.passed
    codes = {f.code for f in bad_report.findings}
    assert "MATCH_PO_MISMATCH" in codes
    assert "MATCH_ASN_OVER_SHIP" in codes
    assert "MATCH_PRICE_MISMATCH" in codes
    assert "INV_TDS_TOTAL_MISMATCH" in codes


def test_824_and_997_advice_parser() -> None:
    doc_824 = _wrap_x12(
        "AG",
        "824",
        [
            "BGN*11*ADV001*20261127~",
            "OTI*TR*SI*SHIP100*********856~",
            "TED*848*INVALID SSCC CHECK DIGIT*HL*3*MAN*02~",
            "NTE*GEN*Verify GS1 Modulo-10 check digit on MAN02~",
        ],
    )
    r824 = parse_advice(doc_824)
    assert r824.transaction_type.value == "824"
    assert r824.status == "REJECTED"
    assert len(r824.items) >= 1
    assert "MAN" in r824.items[0].remediation

    doc_997 = _wrap_x12(
        "FA",
        "997",
        [
            "AK1*SH*1~",
            "AK2*856*0001~",
            "AK5*R*5~",
            "AK9*R*1*1*0~",
        ],
    )
    r997 = parse_advice(doc_997)
    assert r997.transaction_type.value == "997"
    assert r997.status == "REJECTED"
    assert len(r997.items) >= 1
