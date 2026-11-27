"""ASC X12 824 Application Advice and 997 Functional Acknowledgment parser."""

from __future__ import annotations

from edi_856_asn_guard.models import AdviceItem, AdviceReport, Finding, Severity, TransactionType
from edi_856_asn_guard.x12_parser import detect_transaction_type, parse_x12_envelope

OTI_STATUS_MAP: dict[str, tuple[str, str]] = {
    "AA": ("ACCEPTED", "Low - Transaction accepted without errors."),
    "TA": ("ACCEPTED", "Low - Transaction accepted."),
    "TR": ("REJECTED", "High ($250-$500+) - Transaction rejected; ASN will not be received at DC."),
    "TE": ("ACCEPTED_WITH_ERRORS", "Medium ($150-$300) - Transaction accepted with non-fatal errors."),
    "RE": ("REJECTED", "High ($250-$500+) - Transaction rejected due to syntax/business-rule errors."),
}

AK5_STATUS_MAP: dict[str, tuple[str, str]] = {
    "A": ("ACCEPTED", "Low - Functional transaction accepted."),
    "E": ("ACCEPTED_WITH_ERRORS", "Medium - Accepted but syntax errors noted."),
    "R": ("REJECTED", "High ($250+) - Functional transaction rejected by translator."),
}


def parse_advice(raw_text: str) -> AdviceReport:
    """Parse an ASC X12 824 or 997 into plain-English chargeback risk and remediation."""
    tx_type = detect_transaction_type(raw_text)
    env, env_findings = parse_x12_envelope(raw_text)
    items: list[AdviceItem] = []
    findings: list[Finding] = list(env_findings)

    if tx_type == TransactionType.X12_824:
        current_oti: AdviceItem | None = None
        for seg in env.segments:
            if seg.segment_id == "OTI":
                code = seg.get(1).strip()
                ref_qual = seg.get(2).strip()
                ref_id = seg.get(3).strip()
                status_label, risk = OTI_STATUS_MAP.get(code, ("UNKNOWN", "Medium - Unknown OTI01 status."))
                current_oti = AdviceItem(
                    status_code=code,
                    reference_id=f"{ref_qual}:{ref_id}" if ref_qual else ref_id,
                    plain_english=f"824 Application Advice status {code} ({status_label}) for {ref_id or 'document'}.",
                    chargeback_risk=risk,
                    remediation="Inspect accompanying TED/NTE segments and retransmit corrected 856.",
                )
                items.append(current_oti)
            elif seg.segment_id == "TED":
                ted01 = seg.get(1).strip()
                ted02 = seg.get(2).strip()
                seg_ref = seg.get(3).strip()
                pos = seg.get(4).strip()
                elem_ref = seg.get(5).strip()
                elem_pos = seg.get(6).strip()
                loc = f"{seg_ref}#{pos} {elem_ref}{elem_pos}".strip()
                fix = f"Fix {loc or 'flagged segment'}: {ted02 or f'Error code {ted01}'}."
                if current_oti is not None:
                    current_oti.error_code = ted01
                    current_oti.segment_ref = loc
                    current_oti.remediation = fix
                else:
                    items.append(
                        AdviceItem(
                            status_code="TED",
                            error_code=ted01,
                            segment_ref=loc,
                            plain_english=ted02 or f"Technical error {ted01}",
                            chargeback_risk="High ($250+)",
                            remediation=fix,
                        )
                    )
            elif seg.segment_id == "NTE" and current_oti is not None:
                note = seg.get(2).strip()
                if note:
                    current_oti.remediation = f"{current_oti.remediation} Note: {note}"
    elif tx_type == TransactionType.X12_997:
        func_id = ""
        for seg in env.segments:
            if seg.segment_id == "AK1":
                func_id = seg.get(1).strip()
            elif seg.segment_id == "AK2":
                st_code = seg.get(1).strip()
                st_ctrl = seg.get(2).strip()
                items.append(
                    AdviceItem(
                        status_code="PENDING",
                        reference_id=f"{func_id}/{st_code}:{st_ctrl}",
                        plain_english=f"997 Functional Ack for {st_code} control #{st_ctrl}.",
                        chargeback_risk="Low",
                        remediation="No action required if AK5=A.",
                    )
                )
            elif seg.segment_id == "AK5":
                ak501 = seg.get(1).strip()
                ak502 = seg.get(2).strip()
                status_label, risk = AK5_STATUS_MAP.get(ak501, ("UNKNOWN", "Medium"))
                target = items[-1] if items else None
                msg = f"997 AK5={ak501} ({status_label})" + (f", syntax error code {ak502}" if ak502 else "")
                fix = "Correct X12 envelope/segment syntax and retransmit." if ak501 != "A" else "Accepted cleanly."
                if target is not None:
                    target.status_code = ak501
                    target.error_code = ak502
                    target.plain_english = msg
                    target.chargeback_risk = risk
                    target.remediation = fix
                else:
                    items.append(
                        AdviceItem(
                            status_code=ak501,
                            error_code=ak502,
                            plain_english=msg,
                            chargeback_risk=risk,
                            remediation=fix,
                        )
                    )
            elif seg.segment_id == "AK9" and not items:
                ak901 = seg.get(1).strip()
                status_label, risk = AK5_STATUS_MAP.get(ak901, ("UNKNOWN", "Medium"))
                items.append(
                    AdviceItem(
                        status_code=ak901,
                        plain_english=f"997 Group Ack AK9={ak901} ({status_label}).",
                        chargeback_risk=risk,
                        remediation="Review group syntax if rejected.",
                    )
                )
    else:
        findings.append(
            Finding(
                code="ADVICE_UNSUPPORTED_TYPE",
                severity=Severity.ERROR,
                segment_id="ST",
                message=f"Expected 824 or 997 transaction, got {tx_type.value}.",
                remediation="Pass an ASC X12 824 or 997 file.",
                standard_ref="ASC X12 824/997",
            )
        )

    overall = "ACCEPTED"
    for item in items:
        if item.status_code in {"TR", "RE", "R"}:
            overall = "REJECTED"
            break
        if item.status_code in {"TE", "E"}:
            overall = "ACCEPTED_WITH_ERRORS"

    return AdviceReport(
        transaction_type=tx_type,
        status=overall,
        items=items,
        findings=findings,
    )
