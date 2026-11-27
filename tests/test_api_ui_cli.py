from __future__ import annotations

import hashlib
import hmac
import json
import warnings
from pathlib import Path

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    from fastapi.testclient import TestClient

from edi_856_asn_guard.api import create_app, sign_offline_license_token
from edi_856_asn_guard.cli import main as cli_main
from edi_856_asn_guard.gs1 import compute_gs1_check_digit


def _valid_856() -> str:
    s18 = "00614141000000222" + str(compute_gs1_check_digit("00614141000000222"))
    u12 = "03600029145" + str(compute_gs1_check_digit("03600029145"))
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~"
    tx = [
        "ST*856*0001~",
        "BSN*00*SHIP200*20261127*1200*0001~",
        "HL*1**S*1~",
        "TD1*CTN*5****G*50.0*LB~",
        "TD5*B*2*SCAC*M~",
        "REF*BM*BOL100~",
        "DTM*011*20261127~",
        "DTM*017*20261130~",
        "N1*SF*ORIGIN*92*01~",
        "N1*ST*DEST*92*02~",
        "HL*2*1*O*1~",
        "PRF*PO200~",
        "HL*3*2*P*1~",
        f"MAN*GM*00{s18}~",
        "HL*4*3*I*0~",
        f"LIN*1*UP*{u12}~",
        "SN1*1*10*EA~",
        "CTT*4~",
    ]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    return isa + "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"


def test_web_ui_and_strict_csp_headers(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api.db")
    client = TestClient(app)

    res_html = client.get("/")
    assert res_html.status_code == 200
    csp = res_html.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert res_html.headers.get("x-content-type-options") == "nosniff"
    assert "<script>" not in res_html.text.lower()
    assert 'style="' not in res_html.text.lower()
    assert "<header" in res_html.text and "<main" in res_html.text and "<footer" in res_html.text

    res_css = client.get("/ui.css")
    assert res_css.status_code == 200

    res_js = client.get("/ui.js")
    assert res_js.status_code == 200
    assert "innerHTML" not in res_js.text
    assert "outerHTML" not in res_js.text


def test_api_validate_license_webhook_and_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EDI_GUARD_ENFORCE_LICENSE", "1")
    monkeypatch.setenv("EDI_GUARD_LICENSE_SECRET", "test-secret-key")
    monkeypatch.setenv("EDI_GUARD_PADDLE_SECRET", "paddle-secret-key")

    app = create_app(db_path=tmp_path / "api_lic.db")
    client = TestClient(app)

    # Without license header -> 402
    r_unauth = client.post("/v1/validate/856", json={"edi_text": _valid_856(), "retailer": "walmart_sqep"})
    assert r_unauth.status_code == 402

    # With valid offline token -> 200
    token = sign_offline_license_token("acme-corp", "2099-12-31", "test-secret-key")
    r_auth = client.post(
        "/v1/validate/856",
        json={"edi_text": _valid_856(), "retailer": "walmart_sqep"},
        headers={"X-Edi-Guard-License": token},
    )
    assert r_auth.status_code == 200
    assert r_auth.json()["passed"] is True

    # Paddle webhook HMAC-SHA256
    payload = json.dumps({"event_type": "subscription.activated", "data": {"customer_id": "cus_123"}}).encode()
    sig = hmac.new(b"paddle-secret-key", payload, hashlib.sha256).hexdigest()
    r_hook = client.post(
        "/v1/webhooks/mor",
        content=payload,
        headers={"Paddle-Signature": f"ts=1700000000;h1={sig}", "Content-Type": "application/json"},
    )
    assert r_hook.status_code == 200

    # MCP JSON-RPC 2.0
    r_mcp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert r_mcp.status_code == 200
    tools = r_mcp.json()["result"]["tools"]
    assert any(t["name"] == "validate_856" for t in tools)


def test_cli_check_and_sarif(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    edi_file = tmp_path / "sample856.edi"
    edi_file.write_text(_valid_856(), encoding="utf-8")
    exit_code = cli_main(
        ["check", str(edi_file), "--retailer", "walmart_sqep", "--sarif", "--db", str(tmp_path / "cli.db")]
    )
    assert exit_code == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["version"] == "2.1.0"
