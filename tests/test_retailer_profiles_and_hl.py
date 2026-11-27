from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    from fastapi.testclient import TestClient

from edi_856_asn_guard.api import create_app
from edi_856_asn_guard.asn_validator import validate_856
from edi_856_asn_guard.cli import main as cli_main
from edi_856_asn_guard.gs1 import compute_gs1_check_digit, validate_gtin_by_qualifier
from edi_856_asn_guard.models import RetailerProfile, Severity
from edi_856_asn_guard.storage import GuardStorage
from edi_856_asn_guard.x12_parser import parse_x12_envelope


def _wrap(body: list[str], st_code: str = "856", gs_func: str = "SH", version: str = "005010") -> str:
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*RETAILER       *261127*1200*^*00501*000000001*0*P*:~"
    tx = [f"ST*{st_code}*0001~", *body]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    return (
        isa + f"GS*{gs_func}*VENDOR01*RETAILER*20261127*1200*1*X*{version}~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"
    )


def _sscc(base17: str) -> str:
    return base17 + str(compute_gs1_check_digit(base17))


def _upc(base11: str) -> str:
    return base11 + str(compute_gs1_check_digit(base11))


def test_005010_envelope_parses_cleanly() -> None:
    doc = _wrap(["BSN*00*SHIP5010*20261127*1200*0001~"], version="005010")
    env, findings = parse_x12_envelope(doc)
    assert findings == []
    assert env.component_separator == ":"


def test_bsn01_bsn02_0000_and_bsn05_invalid_codes(tmp_path: Path) -> None:
    doc = _wrap(["BSN*99*0000*20261127*120000*9999~", "HL*1**S*0~", "CTT*1~"])
    r = validate_856(doc, storage=GuardStorage(tmp_path / "b.db"))
    codes = {f.code for f in r.findings}
    assert "BSN_INVALID_PURPOSE" in codes
    assert "BSN_PLACEHOLDER_SHIPMENT_ID" in codes
    assert "BSN_INVALID_STRUCTURE_CODE" in codes


def test_hl_0001_tare_level_s_o_t_p_i_valid(tmp_path: Path) -> None:
    s18 = _sscc("00614141000000401")
    u12 = _upc("03600029145")
    doc = _wrap(
        [
            "BSN*00*SHIPTARE*20261127*1200*0001~",
            "HL*1**S*1~",
            "TD1*PLT*1****G*500*LB~",
            "TD5*B*2*SCAC*M~",
            "REF*BM*BOL1~",
            "DTM*011*20261127~",
            "N1*SF*ORIGIN*92*1~",
            "N1*ST*DEST*92*2~",
            "HL*2*1*O*1~",
            "PRF*PO1~",
            "HL*3*2*T*1~",
            "HL*4*3*P*1~",
            f"MAN*GM*00{s18}~",
            "HL*5*4*I*0~",
            f"LIN*1*UP*{u12}~",
            "SN1*1*5*CA~",
            "CTT*5~",
        ]
    )
    r = validate_856(doc, retailer=RetailerProfile.WALMART_SQEP, storage=GuardStorage(tmp_path / "t.db"))
    assert r.passed, [f.message for f in r.findings]


def test_hl_invalid_parent_transition_0001_and_0002(tmp_path: Path) -> None:
    storage = GuardStorage(tmp_path / "h.db")
    doc1 = _wrap(
        [
            "BSN*00*SHIPBAD1*20261127*1200*0001~",
            "HL*1**S*1~",
            "HL*2*1*P*0~",  # S -> P invalid in 0001
            "CTT*2~",
        ]
    )
    r1 = validate_856(doc1, storage=storage)
    assert any(f.code == "HL_INVALID_HIERARCHY" for f in r1.findings)

    doc2 = _wrap(
        [
            "BSN*00*SHIPBAD2*20261127*1200*0002~",
            "HL*1**S*1~",
            "HL*2*1*O*1~",
            "HL*3*2*P*0~",  # O -> P invalid in 0002 (must be O -> I -> P)
            "CTT*3~",
        ]
    )
    r2 = validate_856(doc2, storage=storage)
    assert any(f.code == "HL_INVALID_HIERARCHY" for f in r2.findings)


def test_hl04_child_code_mismatch(tmp_path: Path) -> None:
    doc = _wrap(
        [
            "BSN*00*SHIPHL04*20261127*1200*0001~",
            "HL*1**S*0~",  # has child 2, should be 1
            "HL*2*1*O*1~",  # leaf, should be 0
            "PRF*PO1~",
            "CTT*2~",
        ]
    )
    r = validate_856(doc, storage=GuardStorage(tmp_path / "hl04.db"))
    assert any(f.code == "HL_CHILD_CODE_MISMATCH" for f in r.findings)


def test_td1_sn1_lin_and_man_validation(tmp_path: Path) -> None:
    doc = _wrap(
        [
            "BSN*00*SHIPSEGS*20261127*1200*0001~",
            "HL*1**S*1~",
            "TD1*CTN*0****G*0*LB~",  # zero lading count & zero weight
            "HL*2*1*O*1~",
            "PRF*PO1~",
            "HL*3*2*P*1~",
            "MAN*XX*12345~",  # invalid MAN01 and MAN02
            "HL*4*3*I*0~",
            "LIN*1*EN*4006381333930*UK*10012345678900~",  # bad check digits
            "SN1*1*0*EA~",  # zero qty
            "CTT*4~",
        ]
    )
    r = validate_856(doc, storage=GuardStorage(tmp_path / "segs.db"))
    codes = {f.code for f in r.findings}
    assert "TD1_INVALID_LADING_COUNT" in codes
    assert "TD1_INVALID_WEIGHT" in codes
    assert "MAN_INVALID_QUALIFIER" in codes
    assert "MAN_INVALID_SSCC18" in codes
    assert "LIN_INVALID_GTIN" in codes
    assert "SN1_INVALID_QUANTITY" in codes


def test_gtin_qualifiers_ean13_gtin14_and_non_gtin_skus() -> None:
    ok_vn, _ = validate_gtin_by_qualifier("VN", "VENDOR-SKU-99")
    assert ok_vn
    ok_bp, _ = validate_gtin_by_qualifier("BP", "BUYER-PART-1")
    assert ok_bp
    ok_sk, _ = validate_gtin_by_qualifier("SK", "SKU-123")
    assert ok_sk
    bad_gt, _ = validate_gtin_by_qualifier("GT", "123")
    assert not bad_gt


@pytest.mark.parametrize(
    "profile",
    [
        RetailerProfile.WALMART_SQEP,
        RetailerProfile.TARGET,
        RetailerProfile.KROGER,
        RetailerProfile.HOMEDEPOT,
        RetailerProfile.GENERIC,
    ],
)
def test_retailer_profiles_missing_mandatory_segments(tmp_path: Path, profile: RetailerProfile) -> None:
    doc = _wrap(
        [
            "BSN*00*SHIPPROF*20261127*1200*0001~",
            "HL*1**S*1~",
            "HL*2*1*O*0~",
            "PRF*PO1~",
            "CTT*2~",
        ]
    )
    r = validate_856(doc, retailer=profile, storage=GuardStorage(tmp_path / f"{profile.value}.db"))
    if profile != RetailerProfile.GENERIC:
        assert any(f.severity == Severity.ERROR for f in r.findings)


def test_api_match_advice_license_verify_and_mcp_call(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api2.db")
    client = TestClient(app)

    r_lic = client.get("/v1/license/verify")
    assert r_lic.status_code == 200
    assert r_lic.json()["tier"] == "seed"

    doc_997 = _wrap(["AK1*SH*1~", "AK2*856*0001~", "AK5*A~", "AK9*A*1*1*1~"], st_code="997", gs_func="FA")
    r_adv = client.post("/v1/advice/parse", json={"edi_text": doc_997})
    assert r_adv.status_code == 200
    assert r_adv.json()["status"] == "ACCEPTED"

    r_mcp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "parse_advice", "arguments": {"edi_text": doc_997}},
        },
    )
    assert r_mcp.status_code == 200
    assert "ACCEPTED" in r_mcp.json()["result"]["content"][0]["text"]


def test_cli_advice_and_verify_license(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    doc_997 = _wrap(["AK1*SH*1~", "AK2*856*0001~", "AK5*R*5~", "AK9*R*1*1*0~"], st_code="997", gs_func="FA")
    f997 = tmp_path / "ack.997"
    f997.write_text(doc_997, encoding="utf-8")
    rc = cli_main(["advice", str(f997), "--json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "REJECTED"

    rc_lic = cli_main(["verify-license", "--json"])
    assert rc_lic == 0
    lic_data = json.loads(capsys.readouterr().out)
    assert lic_data["valid"] is True
