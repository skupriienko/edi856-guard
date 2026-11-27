"""3-Way Match engine across ASC X12 850 PO, 856 ASN, and optional 810 Invoice."""

from __future__ import annotations

from dataclasses import dataclass

from edi_856_asn_guard.models import Finding, RetailerProfile, Severity, ThreeWayMatchReport
from edi_856_asn_guard.x12_parser import parse_x12_envelope


@dataclass
class _LineItem:
    line_num: str
    qty: float
    uom: str
    price: float | None
    item_id: str


def _extract_item_id(elements: list[str], start_idx: int) -> str:
    """Extract first non-empty item ID from qualifier/value pairs starting at 1-based start_idx."""
    idx = start_idx
    while idx + 1 <= len(elements):
        qual = elements[idx - 1].strip()
        val = elements[idx].strip()
        if qual and val:
            return f"{qual}:{val}"
        idx += 2
    return ""


def _parse_850(raw_850: str) -> tuple[str, dict[str, _LineItem]]:
    env, _ = parse_x12_envelope(raw_850)
    po_num = ""
    lines: dict[str, _LineItem] = {}
    for seg in env.segments:
        if seg.segment_id == "BEG":
            po_num = seg.get(3).strip()
        elif seg.segment_id == "PO1":
            line_num = seg.get(1).strip() or str(len(lines) + 1)
            qty = float(seg.get(2).strip() or 0.0)
            uom = seg.get(3).strip()
            price_raw = seg.get(4).strip()
            price = float(price_raw) if price_raw else None
            item_id = _extract_item_id(seg.elements, 6)
            key = item_id or line_num
            lines[key] = _LineItem(line_num=line_num, qty=qty, uom=uom, price=price, item_id=item_id)
    return po_num, lines


def _parse_856_lines(raw_856: str) -> tuple[str, dict[str, _LineItem]]:
    env, _ = parse_x12_envelope(raw_856)
    po_num = ""
    lines: dict[str, _LineItem] = {}
    last_item_id = ""
    for seg in env.segments:
        if seg.segment_id == "PRF" and not po_num:
            po_num = seg.get(1).strip()
        elif seg.segment_id == "LIN":
            last_item_id = _extract_item_id(seg.elements, 2)
        elif seg.segment_id == "SN1":
            line_num = seg.get(1).strip() or str(len(lines) + 1)
            qty = float(seg.get(2).strip() or 0.0)
            uom = seg.get(3).strip()
            key = last_item_id or line_num
            if key in lines:
                lines[key].qty += qty
            else:
                lines[key] = _LineItem(line_num=line_num, qty=qty, uom=uom, price=None, item_id=last_item_id)
            last_item_id = ""
    return po_num, lines


def _parse_810(raw_810: str) -> tuple[str, dict[str, _LineItem], int | None]:
    env, _ = parse_x12_envelope(raw_810)
    po_num = ""
    lines: dict[str, _LineItem] = {}
    tds01_cents: int | None = None
    for seg in env.segments:
        if seg.segment_id == "BIG":
            po_num = seg.get(4).strip()
        elif seg.segment_id == "IT1":
            line_num = seg.get(1).strip() or str(len(lines) + 1)
            qty = float(seg.get(2).strip() or 0.0)
            uom = seg.get(3).strip()
            price_raw = seg.get(4).strip()
            price = float(price_raw) if price_raw else None
            item_id = _extract_item_id(seg.elements, 6)
            key = item_id or line_num
            lines[key] = _LineItem(line_num=line_num, qty=qty, uom=uom, price=price, item_id=item_id)
        elif seg.segment_id == "TDS":
            raw_tds = seg.get(1).strip()
            if raw_tds.lstrip("-").isdigit():
                tds01_cents = int(raw_tds)
    return po_num, lines, tds01_cents


def run_three_way_match(
    po_850_text: str,
    asn_856_text: str,
    inv_810_text: str | None = None,
    retailer: RetailerProfile = RetailerProfile.GENERIC,
) -> ThreeWayMatchReport:
    """Compare 850 PO, 856 ASN, and optional 810 Invoice for quantity, price, UOM, and PO mismatches."""
    findings: list[Finding] = []
    po_num_850, lines_850 = _parse_850(po_850_text)
    po_num_856, lines_856 = _parse_856_lines(asn_856_text)

    if po_num_850 and po_num_856 and po_num_850 != po_num_856:
        findings.append(
            Finding(
                code="MATCH_PO_MISMATCH",
                severity=Severity.ERROR,
                segment_id="PRF",
                element_id="PRF01",
                message=f"856 PRF01 ({po_num_856!r}) does not match 850 BEG03 ({po_num_850!r}).",
                remediation=f"Update PRF01 in 856 to {po_num_850!r}.",
                chargeback_risk_usd=350.0,
                standard_ref="3-Way Match PO#",
            )
        )

    for key, po_line in lines_850.items():
        asn_line = lines_856.get(key)
        if asn_line is None:
            findings.append(
                Finding(
                    code="MATCH_ASN_MISSING_LINE",
                    severity=Severity.WARNING,
                    segment_id="LIN",
                    message=f"Item {key} from 850 PO is missing from 856 ASN.",
                    remediation="Confirm short-shipped item or add missing LIN/SN1 in 856.",
                    chargeback_risk_usd=150.0,
                    standard_ref="3-Way Match Line Coverage",
                )
            )
            continue
        if asn_line.qty > po_line.qty:
            findings.append(
                Finding(
                    code="MATCH_ASN_OVER_SHIP",
                    severity=Severity.ERROR,
                    segment_id="SN1",
                    element_id="SN102",
                    message=f"Over-shipment on {key}: 856 SN102={asn_line.qty} > 850 PO102={po_line.qty}.",
                    remediation=f"Reduce SN102 to <= {po_line.qty} or amend PO.",
                    chargeback_risk_usd=300.0,
                    standard_ref="3-Way Match Qty",
                )
            )
        elif asn_line.qty < po_line.qty:
            findings.append(
                Finding(
                    code="MATCH_ASN_UNDER_SHIP",
                    severity=Severity.WARNING,
                    segment_id="SN1",
                    element_id="SN102",
                    message=f"Under-shipment on {key}: 856 SN102={asn_line.qty} < 850 PO102={po_line.qty}.",
                    remediation="Verify partial shipment / OTIF compliance.",
                    chargeback_risk_usd=150.0,
                    standard_ref="3-Way Match OTIF",
                )
            )
        if po_line.uom and asn_line.uom and po_line.uom != asn_line.uom:
            findings.append(
                Finding(
                    code="MATCH_UOM_MISMATCH",
                    severity=Severity.ERROR,
                    segment_id="SN1",
                    element_id="SN103",
                    message=f"UOM mismatch on {key}: 856 SN103={asn_line.uom!r} vs 850 PO103={po_line.uom!r}.",
                    remediation=f"Align SN103 UOM to {po_line.uom!r}.",
                    chargeback_risk_usd=200.0,
                    standard_ref="3-Way Match UOM",
                )
            )

    if inv_810_text is not None:
        po_num_810, lines_810, tds01_cents = _parse_810(inv_810_text)
        if po_num_850 and po_num_810 and po_num_850 != po_num_810:
            findings.append(
                Finding(
                    code="MATCH_PO_MISMATCH",
                    severity=Severity.ERROR,
                    segment_id="BIG",
                    element_id="BIG04",
                    message=f"810 BIG04 ({po_num_810!r}) does not match 850 BEG03 ({po_num_850!r}).",
                    remediation=f"Update BIG04 in 810 to {po_num_850!r}.",
                    chargeback_risk_usd=350.0,
                    standard_ref="3-Way Match PO#",
                )
            )

        computed_cents = 0
        for key, inv_line in lines_810.items():
            if inv_line.price is not None:
                computed_cents += round(inv_line.qty * inv_line.price * 100)
            asn_line = lines_856.get(key)
            if asn_line is not None and inv_line.qty != asn_line.qty:
                findings.append(
                    Finding(
                        code="MATCH_ASN_INV_QTY_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="IT1",
                        element_id="IT102",
                        message=f"Invoice qty mismatch on {key}: 810 IT102={inv_line.qty} vs 856 SN102={asn_line.qty}.",
                        remediation=f"Set IT102 to match shipped quantity {asn_line.qty}.",
                        chargeback_risk_usd=300.0,
                        standard_ref="3-Way Match ASN vs Invoice",
                    )
                )
            matched_po_line = lines_850.get(key)
            if (
                matched_po_line is not None
                and matched_po_line.price is not None
                and inv_line.price is not None
                and abs(matched_po_line.price - inv_line.price) > 0.001
            ):
                findings.append(
                    Finding(
                        code="MATCH_PRICE_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="IT1",
                        element_id="IT104",
                        message=(
                            f"Price mismatch on {key}: 810 IT104={inv_line.price:.2f} "
                            f"vs 850 PO104={matched_po_line.price:.2f}."
                        ),
                        remediation=f"Align 810 IT104 unit price to {matched_po_line.price:.2f}.",
                        chargeback_risk_usd=250.0,
                        standard_ref="3-Way Match Price",
                    )
                )

        if tds01_cents is not None and tds01_cents != computed_cents:
            findings.append(
                Finding(
                    code="INV_TDS_TOTAL_MISMATCH",
                    severity=Severity.ERROR,
                    segment_id="TDS",
                    element_id="TDS01",
                    message=f"810 TDS01 ({tds01_cents} cents) != sum(IT102 * IT104) ({computed_cents} cents).",
                    remediation=f"Update TDS01 to {computed_cents} (implied 2 decimal places).",
                    chargeback_risk_usd=250.0,
                    standard_ref="ASC X12 810 TDS01",
                )
            )

    passed = not any(f.severity == Severity.ERROR for f in findings)
    risk = round(sum(f.chargeback_risk_usd for f in findings if f.severity == Severity.ERROR), 2)
    return ThreeWayMatchReport(
        passed=passed,
        retailer=retailer,
        po_number=po_num_850 or po_num_856,
        estimated_chargeback_prevented_usd=risk,
        findings=findings,
        summary={
            "po_lines": len(lines_850),
            "asn_lines": len(lines_856),
            "error_count": sum(1 for f in findings if f.severity == Severity.ERROR),
        },
    )
