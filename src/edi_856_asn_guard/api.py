"""FastAPI server, strict CSP middleware, commercial license gate, Paddle webhook, and MCP JSON-RPC 2.0."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from edi_856_asn_guard.advice_parser import parse_advice
from edi_856_asn_guard.asn_validator import validate_856
from edi_856_asn_guard.models import AdviceReport, LicenseStatus, RetailerProfile, ThreeWayMatchReport, ValidationReport
from edi_856_asn_guard.storage import GuardStorage
from edi_856_asn_guard.three_way_match import run_three_way_match
from edi_856_asn_guard.ui import UI_CSS, UI_HTML, UI_JS

CSP_POLICY = (
    "default-src 'self'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def sign_offline_license_token(customer: str, expires_at: str, secret: str) -> str:
    """Create a signed offline license token (`edi_guard_offline_<b64>.<hmac>`)."""
    payload = json.dumps({"customer": customer, "expires_at": expires_at}, separators=(",", ":")).encode()
    b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    sig = hmac.new(secret.encode(), b64.encode(), hashlib.sha256).hexdigest()
    return f"edi_guard_offline_{b64}.{sig}"


def verify_license_token(token: str | None) -> LicenseStatus:
    """Verify commercial license token when `EDI_GUARD_ENFORCE_LICENSE=1`."""
    enforced = os.environ.get("EDI_GUARD_ENFORCE_LICENSE", "0") == "1"
    if not enforced:
        return LicenseStatus(
            valid=True,
            enforced=False,
            tier="seed",
            customer="seed-user",
            message="Seed Tier (< 200 employees, Apache-2.0) active.",
        )

    if not token or not token.startswith("edi_guard_offline_"):
        return LicenseStatus(
            valid=False,
            enforced=True,
            tier="commercial",
            customer="",
            message="Missing or invalid X-Edi-Guard-License token.",
        )

    body = token.removeprefix("edi_guard_offline_")
    if "." not in body:
        return LicenseStatus(
            valid=False,
            enforced=True,
            tier="commercial",
            customer="",
            message="Malformed offline license token.",
        )
    b64, sig = body.split(".", 1)
    secret = os.environ.get("EDI_GUARD_LICENSE_SECRET", "dev-secret-change-me")
    expected_sig = hmac.new(secret.encode(), b64.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return LicenseStatus(
            valid=False,
            enforced=True,
            tier="commercial",
            customer="",
            message="Invalid license signature.",
        )

    padded = b64 + "=" * (-len(b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded).decode())
        customer = str(payload.get("customer", ""))
        expires_at = str(payload.get("expires_at", ""))
        exp_dt = datetime.strptime(expires_at, "%Y-%m-%d").replace(tzinfo=UTC)
        if exp_dt < datetime.now(UTC):
            return LicenseStatus(
                valid=False,
                enforced=True,
                tier="commercial",
                customer=customer,
                expires_at=expires_at,
                message="Commercial license expired.",
            )
        return LicenseStatus(
            valid=True,
            enforced=True,
            tier="commercial",
            customer=customer,
            expires_at=expires_at,
            message="Commercial Production Tier active.",
        )
    except Exception:
        return LicenseStatus(
            valid=False,
            enforced=True,
            tier="commercial",
            customer="",
            message="Unable to decode license payload.",
        )


class Validate856Request(BaseModel):
    edi_text: str
    retailer: RetailerProfile = RetailerProfile.GENERIC


class ThreeWayMatchRequest(BaseModel):
    po_850_text: str
    asn_856_text: str
    inv_810_text: str | None = None
    retailer: RetailerProfile = RetailerProfile.GENERIC


class AdviceParseRequest(BaseModel):
    edi_text: str


def _require_license(x_edi_guard_license: str | None) -> None:
    status = verify_license_token(x_edi_guard_license)
    if status.enforced and not status.valid:
        raise HTTPException(status_code=402, detail=status.message)


def create_app(db_path: str | Path = "edi_asn_guard.db") -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="EDI 856 ASN Guard", version="1.0.0")
    storage = GuardStorage(db_path)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/", response_class=HTMLResponse)
    def get_ui_html() -> HTMLResponse:
        return HTMLResponse(content=UI_HTML)

    @app.get("/ui.css")
    def get_ui_css() -> Response:
        return Response(content=UI_CSS, media_type="text/css")

    @app.get("/ui.js")
    def get_ui_js() -> Response:
        return Response(content=UI_JS, media_type="application/javascript")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "1.0.0"}

    @app.post("/v1/validate/856", response_model=ValidationReport)
    def api_validate_856(
        req: Validate856Request,
        x_edi_guard_license: str | None = Header(default=None),
    ) -> ValidationReport:
        _require_license(x_edi_guard_license)
        return validate_856(req.edi_text, retailer=req.retailer, storage=storage)

    @app.post("/v1/match", response_model=ThreeWayMatchReport)
    def api_three_way_match(
        req: ThreeWayMatchRequest,
        x_edi_guard_license: str | None = Header(default=None),
    ) -> ThreeWayMatchReport:
        _require_license(x_edi_guard_license)
        return run_three_way_match(
            req.po_850_text,
            req.asn_856_text,
            req.inv_810_text,
            retailer=req.retailer,
        )

    @app.post("/v1/advice/parse", response_model=AdviceReport)
    def api_parse_advice(
        req: AdviceParseRequest,
        x_edi_guard_license: str | None = Header(default=None),
    ) -> AdviceReport:
        _require_license(x_edi_guard_license)
        return parse_advice(req.edi_text)

    @app.get("/v1/license/verify", response_model=LicenseStatus)
    @app.post("/v1/license/verify", response_model=LicenseStatus)
    def api_verify_license(x_edi_guard_license: str | None = Header(default=None)) -> LicenseStatus:
        return verify_license_token(x_edi_guard_license)

    @app.post("/v1/webhooks/mor")
    async def api_paddle_webhook(
        request: Request,
        paddle_signature: str | None = Header(default=None),
    ) -> dict[str, str]:
        body = await request.body()
        secret = os.environ.get("EDI_GUARD_PADDLE_SECRET", "")
        if not secret or not paddle_signature:
            raise HTTPException(status_code=401, detail="Missing Paddle signature or secret.")
        parts = dict(item.split("=", 1) for item in paddle_signature.split(";") if "=" in item)
        h1 = parts.get("h1", "")
        expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(h1, expected):
            raise HTTPException(status_code=401, detail="Invalid Paddle HMAC-SHA256 signature.")
        parsed = json.loads(body.decode())
        event_type = str(parsed.get("event_type", "unknown"))
        storage.record_webhook_event(event_type, body.decode())
        return {"status": "accepted", "event_type": event_type}

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> dict[str, Any]:
        payload = await request.json()
        rpc_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "edi-856-asn-guard", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "tools": [
                        {"name": "validate_856", "description": "Validate ASC X12 856 Ship Notice/Manifest."},
                        {"name": "three_way_match", "description": "Match 850 PO, 856 ASN, and 810 Invoice."},
                        {"name": "parse_advice", "description": "Parse 824/997 rejection advice."},
                    ]
                },
            }
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "validate_856":
                r = validate_856(
                    str(args.get("edi_text", "")),
                    retailer=RetailerProfile(args.get("retailer", "generic")),
                    storage=storage,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"content": [{"type": "text", "text": r.model_dump_json()}]},
                }
            if name == "three_way_match":
                r_m = run_three_way_match(
                    str(args.get("po_850_text", "")),
                    str(args.get("asn_856_text", "")),
                    args.get("inv_810_text"),
                    retailer=RetailerProfile(args.get("retailer", "generic")),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"content": [{"type": "text", "text": r_m.model_dump_json()}]},
                }
            if name == "parse_advice":
                r_a = parse_advice(str(args.get("edi_text", "")))
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"content": [{"type": "text", "text": r_a.model_dump_json()}]},
                }
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool {name!r}"}}

        return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown method {method!r}"}}

    return app
