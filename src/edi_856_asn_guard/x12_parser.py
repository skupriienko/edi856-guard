"""ASC X12 (004010 / 005010) envelope parser and structural verifier."""

from __future__ import annotations

from edi_856_asn_guard.models import (
    Finding,
    Severity,
    TransactionType,
    X12Envelope,
    X12FunctionalGroup,
    X12Segment,
    X12Transaction,
)


def _find_isa_header_end(text: str) -> int:
    """Return index right after the 106-char ISA header if present."""
    if len(text) < 106:
        return -1
    return 106


def parse_x12_envelope(raw_text: str) -> tuple[X12Envelope, list[Finding]]:
    """Parse an ASC X12 interchange and validate ISA/IEA, GS/GE, and ST/SE envelopes."""
    findings: list[Finding] = []
    text = raw_text.lstrip("\ufeff \t\r\n")
    if not text.startswith("ISA"):
        findings.append(
            Finding(
                code="X12_MISSING_ISA",
                severity=Severity.ERROR,
                segment_id="ISA",
                segment_position=0,
                message="Document does not start with an ISA interchange header.",
                remediation="Ensure the EDI payload begins with a fixed 106-character ISA segment.",
                chargeback_risk_usd=250.0,
                standard_ref="ASC X12.6 ISA",
            )
        )
        return X12Envelope(), findings

    if len(text) < 106:
        findings.append(
            Finding(
                code="X12_ISA_LENGTH",
                severity=Severity.ERROR,
                segment_id="ISA",
                segment_position=1,
                message=f"ISA header is shorter than 106 characters (got {len(text)}).",
                remediation="Pad all fixed-length ISA01..ISA16 elements so ISA is exactly 106 characters.",
                chargeback_risk_usd=250.0,
                standard_ref="ASC X12.6 ISA (106 chars)",
            )
        )
        return X12Envelope(), findings

    elem_sep = text[3]
    comp_sep = text[104]
    seg_term = text[105]
    isa_raw = text[:105]
    isa_parts = isa_raw.split(elem_sep)

    if len(isa_parts) != 17:
        # Locate actual first segment terminator to verify if ISA was malformed/short
        findings.append(
            Finding(
                code="X12_ISA_LENGTH",
                severity=Severity.ERROR,
                segment_id="ISA",
                segment_position=1,
                message=f"ISA header must contain 16 elements (ISA01..ISA16) in 106 chars; found {len(isa_parts) - 1}.",
                remediation="Fix ISA field padding so ISA01..ISA16 align to the fixed 106-character layout.",
                chargeback_risk_usd=250.0,
                standard_ref="ASC X12.6 ISA",
            )
        )
        return (
            X12Envelope(element_separator=elem_sep, component_separator=comp_sep, segment_terminator=seg_term),
            findings,
        )

    isa_ctrl = isa_parts[13].strip()
    isa_ver = isa_parts[12].strip()

    # Split remaining segments by segment terminator, ignoring optional CR/LF after terminators
    raw_segments = text.split(seg_term)
    segments: list[X12Segment] = []
    for idx, seg_str in enumerate(raw_segments, start=1):
        cleaned = seg_str.strip("\r\n")
        if not cleaned:
            continue
        parts = cleaned.split(elem_sep)
        seg_id = parts[0].strip()
        segments.append(
            X12Segment(
                segment_id=seg_id,
                elements=parts[1:],
                position=idx,
                raw=cleaned,
            )
        )

    envelope = X12Envelope(
        element_separator=elem_sep,
        component_separator=comp_sep,
        segment_terminator=seg_term,
        interchange_control_number=isa_ctrl,
        version_id=isa_ver,
        segments=segments,
    )

    groups: list[X12FunctionalGroup] = []
    current_group: X12FunctionalGroup | None = None
    current_tx: X12Transaction | None = None
    st_start_pos = 0
    iea_seen = False

    for idx, seg in enumerate(segments):
        sid = seg.segment_id
        if sid == "ISA":
            continue
        if sid == "GS":
            current_group = X12FunctionalGroup(
                functional_id=seg.get(1),
                control_number=seg.get(6).strip(),
                version=seg.get(8).strip(),
                transactions=[],
            )
        elif sid == "ST":
            st_start_pos = idx
            current_tx = X12Transaction(
                transaction_code=seg.get(1).strip(),
                control_number=seg.get(2).strip(),
                segments=[seg],
            )
        elif sid == "SE":
            if current_tx is None:
                findings.append(
                    Finding(
                        code="X12_ORPHAN_SE",
                        severity=Severity.ERROR,
                        segment_id="SE",
                        segment_position=seg.position,
                        message="SE segment encountered without matching ST segment.",
                        remediation="Ensure every SE trailer is paired with a preceding ST header.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12.6 SE",
                    )
                )
                continue
            current_tx.segments.append(seg)
            expected_count = idx - st_start_pos + 1
            se01_raw = seg.get(1).strip()
            se02 = seg.get(2).strip()
            if not se01_raw.isdigit() or int(se01_raw) != expected_count:
                findings.append(
                    Finding(
                        code="X12_SE_COUNT_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="SE",
                        segment_position=seg.position,
                        element_id="SE01",
                        message=(
                            f"SE01 segment count is {se01_raw!r}, expected {expected_count} (inclusive of ST and SE)."
                        ),
                        remediation=f"Update SE01 to {expected_count}.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12.6 SE01",
                    )
                )
            if se02 != current_tx.control_number:
                findings.append(
                    Finding(
                        code="X12_ST_SE_CONTROL_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="SE",
                        segment_position=seg.position,
                        element_id="SE02",
                        message=f"SE02 ({se02!r}) does not match ST02 ({current_tx.control_number!r}).",
                        remediation=f"Set SE02 to {current_tx.control_number!r}.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12.6 ST02/SE02",
                    )
                )
            if current_group is not None:
                current_group.transactions.append(current_tx)
            current_tx = None
        elif sid == "GE":
            if current_group is None:
                findings.append(
                    Finding(
                        code="X12_ORPHAN_GE",
                        severity=Severity.ERROR,
                        segment_id="GE",
                        segment_position=seg.position,
                        message="GE segment encountered without matching GS segment.",
                        remediation="Ensure every GE trailer is paired with a preceding GS header.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12.6 GE",
                    )
                )
                continue
            ge01_raw = seg.get(1).strip()
            ge02 = seg.get(2).strip()
            tx_count = len(current_group.transactions)
            if not ge01_raw.isdigit() or int(ge01_raw) != tx_count:
                findings.append(
                    Finding(
                        code="X12_GE_COUNT_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="GE",
                        segment_position=seg.position,
                        element_id="GE01",
                        message=f"GE01 transaction count is {ge01_raw!r}, expected {tx_count}.",
                        remediation=f"Update GE01 to {tx_count}.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12.6 GE01",
                    )
                )
            if ge02 != current_group.control_number:
                findings.append(
                    Finding(
                        code="X12_GS_GE_CONTROL_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="GE",
                        segment_position=seg.position,
                        element_id="GE02",
                        message=f"GE02 ({ge02!r}) does not match GS06 ({current_group.control_number!r}).",
                        remediation=f"Set GE02 to {current_group.control_number!r}.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12.6 GS06/GE02",
                    )
                )
            groups.append(current_group)
            current_group = None
        elif sid == "IEA":
            iea_seen = True
            iea01_raw = seg.get(1).strip()
            iea02 = seg.get(2).strip()
            gs_count = len(groups)
            if not iea01_raw.isdigit() or int(iea01_raw) != gs_count:
                findings.append(
                    Finding(
                        code="X12_IEA_COUNT_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="IEA",
                        segment_position=seg.position,
                        element_id="IEA01",
                        message=f"IEA01 group count is {iea01_raw!r}, expected {gs_count}.",
                        remediation=f"Update IEA01 to {gs_count}.",
                        chargeback_risk_usd=250.0,
                        standard_ref="ASC X12.6 IEA01",
                    )
                )
            if iea02 != isa_ctrl:
                findings.append(
                    Finding(
                        code="X12_ISA_IEA_CONTROL_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="IEA",
                        segment_position=seg.position,
                        element_id="IEA02",
                        message=f"IEA02 ({iea02!r}) does not match ISA13 ({isa_ctrl!r}).",
                        remediation=f"Set IEA02 to {isa_ctrl!r}.",
                        chargeback_risk_usd=250.0,
                        standard_ref="ASC X12.6 ISA13/IEA02",
                    )
                )
        else:
            if current_tx is not None:
                current_tx.segments.append(seg)

    if not iea_seen:
        findings.append(
            Finding(
                code="X12_MISSING_IEA",
                severity=Severity.ERROR,
                segment_id="IEA",
                segment_position=len(segments),
                message="Missing IEA interchange trailer segment.",
                remediation=f"Append IEA*{len(groups)}*{isa_ctrl}{seg_term}.",
                chargeback_risk_usd=250.0,
                standard_ref="ASC X12.6 IEA",
            )
        )

    envelope.groups = groups
    return envelope, findings


def detect_transaction_type(raw_text: str) -> TransactionType:
    """Detect the primary ASC X12 transaction set code from ST01."""
    env, _ = parse_x12_envelope(raw_text)
    for group in env.groups:
        for tx in group.transactions:
            code = tx.transaction_code
            if code == "850":
                return TransactionType.X12_850
            if code == "856":
                return TransactionType.X12_856
            if code == "810":
                return TransactionType.X12_810
            if code == "824":
                return TransactionType.X12_824
            if code == "997":
                return TransactionType.X12_997
    for seg in env.segments:
        if seg.segment_id == "ST":
            code = seg.get(1).strip()
            for member in TransactionType:
                if member.value == code:
                    return member
    return TransactionType.UNKNOWN
