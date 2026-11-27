"""ASC X12 856 Ship Notice/Manifest validator and SARIF v2.1.0 exporter."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from edi_856_asn_guard.gs1 import validate_gtin_by_qualifier, validate_sscc18
from edi_856_asn_guard.models import (
    Finding,
    RetailerProfile,
    Severity,
    TransactionType,
    ValidationReport,
    X12Segment,
)
from edi_856_asn_guard.storage import GuardStorage
from edi_856_asn_guard.x12_parser import parse_x12_envelope

ALLOWED_BSN01 = {"00", "05", "07"}
ALLOWED_BSN05 = {"0001", "0002"}
PLACEHOLDER_SHIPMENT_IDS = {"", "TBD", "0000", "N/A", "NONE", "TEST"}
ALLOWED_LIN_QUALIFIERS = {"UP", "EN", "UK", "GT", "VN", "BP", "SK"}

VALID_TRANSITIONS: dict[str, dict[str, set[str]]] = {
    "0001": {
        "S": {"O"},
        "O": {"T", "P"},
        "T": {"P"},
        "P": {"I"},
        "I": set(),
    },
    "0002": {
        "S": {"O"},
        "O": {"I"},
        "I": {"P"},
        "P": set(),
    },
}

RETAILER_CHARGEBACK_MULTIPLIER: dict[RetailerProfile, float] = {
    RetailerProfile.WALMART_SQEP: 1.5,
    RetailerProfile.TARGET: 1.35,
    RetailerProfile.KROGER: 1.25,
    RetailerProfile.HOMEDEPOT: 1.25,
    RetailerProfile.GENERIC: 1.0,
}


def _parse_ccyymmdd(value: str) -> datetime | None:
    if len(value) != 8 or not value.isdigit():
        return None
    try:
        return datetime.strptime(value, "%Y%m%d")
    except ValueError:
        return None


def _is_valid_hhmm_or_hhmmss(value: str) -> bool:
    if len(value) not in (4, 6) or not value.isdigit():
        return False
    hh = int(value[0:2])
    mm = int(value[2:4])
    ss = int(value[4:6]) if len(value) == 6 else 0
    return 0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59


def _validate_bsn(seg: X12Segment, findings: list[Finding]) -> tuple[str, str]:
    bsn01 = seg.get(1).strip()
    bsn02 = seg.get(2).strip()
    bsn03 = seg.get(3).strip()
    bsn04 = seg.get(4).strip()
    bsn05 = seg.get(5).strip() or "0001"

    if bsn01 not in ALLOWED_BSN01:
        findings.append(
            Finding(
                code="BSN_INVALID_PURPOSE",
                severity=Severity.ERROR,
                segment_id="BSN",
                segment_position=seg.position,
                element_id="BSN01",
                message=f"BSN01 transaction set purpose code {bsn01!r} must be one of 00, 05, 07.",
                remediation="Set BSN01 to '00' (Original), '05' (Replace), or '07' (Duplicate).",
                chargeback_risk_usd=250.0,
                standard_ref="ASC X12 856 BSN01",
            )
        )
    if bsn02.upper() in PLACEHOLDER_SHIPMENT_IDS:
        findings.append(
            Finding(
                code="BSN_PLACEHOLDER_SHIPMENT_ID",
                severity=Severity.ERROR,
                segment_id="BSN",
                segment_position=seg.position,
                element_id="BSN02",
                message=f"BSN02 Shipment ID {bsn02!r} is empty or a placeholder.",
                remediation="Provide a unique, non-placeholder Shipment Identification Number in BSN02.",
                chargeback_risk_usd=300.0,
                standard_ref="ASC X12 856 BSN02",
            )
        )
    if _parse_ccyymmdd(bsn03) is None:
        findings.append(
            Finding(
                code="BSN_INVALID_DATE",
                severity=Severity.ERROR,
                segment_id="BSN",
                segment_position=seg.position,
                element_id="BSN03",
                message=f"BSN03 date {bsn03!r} is not a valid CCYYMMDD calendar date.",
                remediation="Format BSN03 as a valid 8-digit CCYYMMDD date.",
                chargeback_risk_usd=200.0,
                standard_ref="ASC X12 856 BSN03",
            )
        )
    if not _is_valid_hhmm_or_hhmmss(bsn04):
        findings.append(
            Finding(
                code="BSN_INVALID_TIME",
                severity=Severity.ERROR,
                segment_id="BSN",
                segment_position=seg.position,
                element_id="BSN04",
                message=f"BSN04 time {bsn04!r} is not a valid HHMM or HHMMSS time.",
                remediation="Format BSN04 as valid 24-hour HHMM or HHMMSS.",
                chargeback_risk_usd=150.0,
                standard_ref="ASC X12 856 BSN04",
            )
        )
    if bsn05 not in ALLOWED_BSN05:
        findings.append(
            Finding(
                code="BSN_INVALID_STRUCTURE_CODE",
                severity=Severity.ERROR,
                segment_id="BSN",
                segment_position=seg.position,
                element_id="BSN05",
                message=f"BSN05 hierarchical structure code {bsn05!r} must be '0001' or '0002'.",
                remediation="Set BSN05 to '0001' (Pick-and-Pack) or '0002' (Standard CartonPack).",
                chargeback_risk_usd=300.0,
                standard_ref="ASC X12 856 BSN05",
            )
        )
        bsn05 = "0001"
    return bsn02, bsn05


def _validate_hl_tree(
    hl_segments: list[X12Segment],
    bsn05: str,
    findings: list[Finding],
) -> None:
    if not hl_segments:
        findings.append(
            Finding(
                code="HL_MISSING",
                severity=Severity.ERROR,
                segment_id="HL",
                segment_position=0,
                message="No HL hierarchical level segments found in 856 transaction.",
                remediation="Include at least a Shipment (S) root HL segment.",
                chargeback_risk_usd=400.0,
                standard_ref="ASC X12 856 HL",
            )
        )
        return

    declared: dict[str, tuple[str, str, X12Segment]] = {}
    children_count: dict[str, int] = {}
    transitions = VALID_TRANSITIONS.get(bsn05, VALID_TRANSITIONS["0001"])

    for expected_idx, seg in enumerate(hl_segments, start=1):
        hl01 = seg.get(1).strip()
        hl02 = seg.get(2).strip()
        hl03 = seg.get(3).strip()

        if hl01 != str(expected_idx):
            findings.append(
                Finding(
                    code="HL_NON_SEQUENTIAL",
                    severity=Severity.ERROR,
                    segment_id="HL",
                    segment_position=seg.position,
                    element_id="HL01",
                    message=f"HL01 ID is {hl01!r}, expected sequential {expected_idx}.",
                    remediation=f"Renumber HL01 sequentially starting at 1 (expected {expected_idx}).",
                    chargeback_risk_usd=350.0,
                    standard_ref="ASC X12 856 HL01",
                )
            )

        if expected_idx == 1:
            if hl02 != "":
                findings.append(
                    Finding(
                        code="HL_ROOT_HAS_PARENT",
                        severity=Severity.ERROR,
                        segment_id="HL",
                        segment_position=seg.position,
                        element_id="HL02",
                        message=f"Root HL01='1' must have empty HL02, got {hl02!r}.",
                        remediation="Leave HL02 empty on the root Shipment (S) HL segment.",
                        chargeback_risk_usd=350.0,
                        standard_ref="ASC X12 856 HL02",
                    )
                )
            if hl03 != "S":
                findings.append(
                    Finding(
                        code="HL_ROOT_LEVEL",
                        severity=Severity.ERROR,
                        segment_id="HL",
                        segment_position=seg.position,
                        element_id="HL03",
                        message=f"Root HL03 must be 'S' (Shipment), got {hl03!r}.",
                        remediation="Set HL03='S' on HL*1.",
                        chargeback_risk_usd=400.0,
                        standard_ref="ASC X12 856 HL03",
                    )
                )
        else:
            if not hl02 or hl02 not in declared:
                findings.append(
                    Finding(
                        code="HL_ORPHAN_PARENT",
                        severity=Severity.ERROR,
                        segment_id="HL",
                        segment_position=seg.position,
                        element_id="HL02",
                        message=f"HL01={hl01!r} references undeclared or missing parent HL02={hl02!r}.",
                        remediation="Ensure HL02 references an already-declared parent HL01.",
                        chargeback_risk_usd=400.0,
                        standard_ref="ASC X12 856 HL02",
                    )
                )
            else:
                parent_level = declared[hl02][0]
                allowed_children = transitions.get(parent_level, set())
                if hl03 not in allowed_children:
                    findings.append(
                        Finding(
                            code="HL_INVALID_HIERARCHY",
                            severity=Severity.ERROR,
                            segment_id="HL",
                            segment_position=seg.position,
                            element_id="HL03",
                            message=(
                                f"Invalid HL hierarchy for BSN05={bsn05}: "
                                f"parent {hl02} ({parent_level}) -> child {hl01} ({hl03})."
                            ),
                            remediation=(
                                f"Follow BSN05={bsn05} hierarchy ('0001': S->O->[T->]P->I; '0002': S->O->I->P)."
                            ),
                            chargeback_risk_usd=450.0,
                            standard_ref=f"ASC X12 856 BSN05={bsn05}",
                        )
                    )
                children_count[hl02] = children_count.get(hl02, 0) + 1

        if hl01 in declared:
            findings.append(
                Finding(
                    code="HL_DUPLICATE_ID",
                    severity=Severity.ERROR,
                    segment_id="HL",
                    segment_position=seg.position,
                    element_id="HL01",
                    message=f"Duplicate HL01 ID {hl01!r} creates a structural cycle/collision.",
                    remediation="Assign a unique sequential integer to every HL01.",
                    chargeback_risk_usd=400.0,
                    standard_ref="ASC X12 856 HL01",
                )
            )
        declared[hl01] = (hl03, hl02, seg)
        children_count.setdefault(hl01, 0)

    # Cycle detection via ancestor walk
    for node_id, (_, parent_id, seg) in declared.items():
        visited: set[str] = {node_id}
        curr = parent_id
        while curr and curr in declared:
            if curr in visited:
                findings.append(
                    Finding(
                        code="HL_CYCLE_DETECTED",
                        severity=Severity.ERROR,
                        segment_id="HL",
                        segment_position=seg.position,
                        element_id="HL02",
                        message=f"Cycle detected in HL tree involving HL01={node_id!r}.",
                        remediation="Break the parent cycle so HL forms a strict tree rooted at HL*1.",
                        chargeback_risk_usd=500.0,
                        standard_ref="ASC X12 856 HL",
                    )
                )
                break
            visited.add(curr)
            curr = declared[curr][1]

    # HL04 child code verification when present
    for node_id, (_, _, seg) in declared.items():
        hl04 = seg.get(4).strip()
        if hl04:
            expected_hl04 = "1" if children_count.get(node_id, 0) > 0 else "0"
            if hl04 != expected_hl04:
                findings.append(
                    Finding(
                        code="HL_CHILD_CODE_MISMATCH",
                        severity=Severity.ERROR,
                        segment_id="HL",
                        segment_position=seg.position,
                        element_id="HL04",
                        message=f"HL01={node_id} has HL04={hl04!r}, expected {expected_hl04!r}.",
                        remediation=f"Set HL04 to {expected_hl04!r} on HL*{node_id}.",
                        chargeback_risk_usd=150.0,
                        standard_ref="ASC X12 856 HL04",
                    )
                )


def _validate_retailer_rules(
    segments: list[X12Segment],
    retailer: RetailerProfile,
    findings: list[Finding],
) -> None:
    if retailer == RetailerProfile.GENERIC:
        return

    seg_ids = {s.segment_id for s in segments}
    n1_quals = {s.get(1).strip() for s in segments if s.segment_id == "N1"}
    ref_quals = {s.get(1).strip() for s in segments if s.segment_id == "REF"}
    man_quals = {s.get(1).strip() for s in segments if s.segment_id == "MAN"}

    if "TD1" not in seg_ids:
        findings.append(
            Finding(
                code="RETAILER_MISSING_TD1",
                severity=Severity.ERROR,
                segment_id="TD1",
                message=f"Retailer profile {retailer.value} requires TD1 carrier details (lading/weight).",
                remediation="Add TD1*CTN*<qty>****G*<weight>*LB at Shipment (S) level.",
                chargeback_risk_usd=250.0,
                standard_ref=f"{retailer.value} ASN Spec",
            )
        )
    if "TD5" not in seg_ids:
        findings.append(
            Finding(
                code="RETAILER_MISSING_TD5",
                severity=Severity.ERROR,
                segment_id="TD5",
                message=f"Retailer profile {retailer.value} requires TD5 carrier routing (SCAC).",
                remediation="Add TD5*B*2*<SCAC>*M at Shipment (S) level.",
                chargeback_risk_usd=250.0,
                standard_ref=f"{retailer.value} ASN Spec",
            )
        )
    if "ST" not in n1_quals:
        findings.append(
            Finding(
                code="RETAILER_MISSING_N1_ST",
                severity=Severity.ERROR,
                segment_id="N1",
                message=f"Retailer profile {retailer.value} requires N1*ST (Ship To) location.",
                remediation="Add N1*ST*<DC Name>*92*<DC Code> at Shipment (S) level.",
                chargeback_risk_usd=300.0,
                standard_ref=f"{retailer.value} ASN Spec",
            )
        )
    if retailer == RetailerProfile.WALMART_SQEP:
        if "SF" not in n1_quals:
            findings.append(
                Finding(
                    code="WALMART_MISSING_N1_SF",
                    severity=Severity.ERROR,
                    segment_id="N1",
                    message="Walmart SQEP requires N1*SF (Ship From) location.",
                    remediation="Add N1*SF*<Origin Name>*92*<Origin Code>.",
                    chargeback_risk_usd=300.0,
                    standard_ref="Walmart SQEP Phase 2/3",
                )
            )
        if not ({"BM", "CN"} & ref_quals):
            findings.append(
                Finding(
                    code="WALMART_MISSING_REF_BM_CN",
                    severity=Severity.ERROR,
                    segment_id="REF",
                    message="Walmart SQEP requires REF*BM (Bill of Lading) or REF*CN (PRO/Tracking).",
                    remediation="Add REF*BM*<BOL> or REF*CN*<Tracking> at Shipment (S) level.",
                    chargeback_risk_usd=250.0,
                    standard_ref="Walmart SQEP",
                )
            )
        if "GM" not in man_quals:
            findings.append(
                Finding(
                    code="WALMART_MISSING_MAN_GM",
                    severity=Severity.ERROR,
                    segment_id="MAN",
                    message="Walmart SQEP requires MAN*GM with GS1-128 SSCC-18 serial container marks.",
                    remediation="Include MAN*GM*00<18-digit-SSCC> on Pack (P) HL levels.",
                    chargeback_risk_usd=500.0,
                    standard_ref="Walmart SQEP",
                )
            )


def validate_856(
    raw_text: str,
    retailer: RetailerProfile = RetailerProfile.GENERIC,
    storage: GuardStorage | None = None,
) -> ValidationReport:
    """Validate an ASC X12 856 Ship Notice/Manifest against X12, GS1, and retailer rules."""
    envelope, findings = parse_x12_envelope(raw_text)
    segments = envelope.segments

    shipment_id = ""
    bsn05 = "0001"
    hl_segments: list[X12Segment] = []
    sscc18_list: list[str] = []
    seen_sscc_intra: set[str] = set()
    dtm_011: datetime | None = None
    dtm_017: datetime | None = None
    ctt_count: int | None = None

    bsn_segments = [s for s in segments if s.segment_id == "BSN"]
    if not bsn_segments:
        if segments:
            findings.append(
                Finding(
                    code="BSN_MISSING",
                    severity=Severity.ERROR,
                    segment_id="BSN",
                    message="Missing BSN Beginning Segment for Ship Notice.",
                    remediation="Add BSN*00*<ShipmentID>*<CCYYMMDD>*<HHMM>*0001 after ST*856.",
                    chargeback_risk_usd=350.0,
                    standard_ref="ASC X12 856 BSN",
                )
            )
    else:
        shipment_id, bsn05 = _validate_bsn(bsn_segments[0], findings)

    for seg in segments:
        sid = seg.segment_id
        if sid == "HL":
            hl_segments.append(seg)
        elif sid == "TD1":
            td102 = seg.get(2).strip()
            td107 = seg.get(7).strip()
            if td102:
                try:
                    if float(td102) <= 0:
                        raise ValueError
                except ValueError:
                    findings.append(
                        Finding(
                            code="TD1_INVALID_LADING_COUNT",
                            severity=Severity.ERROR,
                            segment_id="TD1",
                            segment_position=seg.position,
                            element_id="TD102",
                            message=f"TD102 lading quantity {td102!r} must be > 0.",
                            remediation="Set TD102 to a positive integer carton/pallet count.",
                            chargeback_risk_usd=150.0,
                            standard_ref="ASC X12 856 TD102",
                        )
                    )
            if td107:
                try:
                    if float(td107) <= 0:
                        raise ValueError
                except ValueError:
                    findings.append(
                        Finding(
                            code="TD1_INVALID_WEIGHT",
                            severity=Severity.ERROR,
                            segment_id="TD1",
                            segment_position=seg.position,
                            element_id="TD107",
                            message=f"TD107 gross weight {td107!r} must be > 0.",
                            remediation="Provide a positive shipment gross weight in TD107.",
                            chargeback_risk_usd=150.0,
                            standard_ref="ASC X12 856 TD107",
                        )
                    )
        elif sid == "DTM":
            qual = seg.get(1).strip()
            dt = _parse_ccyymmdd(seg.get(2).strip())
            if qual == "011" and dt is not None:
                dtm_011 = dt
            elif qual == "017" and dt is not None:
                dtm_017 = dt
        elif sid == "LIN":
            # Alternating pairs: LIN02/03, LIN04/05, LIN06/07...
            idx = 2
            while idx + 1 <= len(seg.elements):
                qual = seg.get(idx).strip()
                val = seg.get(idx + 1).strip()
                if qual:
                    if qual not in ALLOWED_LIN_QUALIFIERS:
                        findings.append(
                            Finding(
                                code="LIN_UNKNOWN_QUALIFIER",
                                severity=Severity.WARNING,
                                segment_id="LIN",
                                segment_position=seg.position,
                                element_id=f"LIN{idx:02d}",
                                message=f"Uncommon LIN qualifier {qual!r}.",
                                remediation="Use standard qualifiers UP, EN, UK, GT, VN, BP, or SK.",
                                chargeback_risk_usd=50.0,
                                standard_ref="ASC X12 856 LIN",
                            )
                        )
                    else:
                        ok_gtin, gtin_msg = validate_gtin_by_qualifier(qual, val)
                        if not ok_gtin:
                            findings.append(
                                Finding(
                                    code="LIN_INVALID_GTIN",
                                    severity=Severity.ERROR,
                                    segment_id="LIN",
                                    segment_position=seg.position,
                                    element_id=f"LIN{idx + 1:02d}",
                                    message=gtin_msg,
                                    remediation="Fix the item GTIN/UPC/EAN check digit or length.",
                                    chargeback_risk_usd=250.0,
                                    standard_ref="GS1 GenSpec / X12 LIN",
                                )
                            )
                idx += 2
        elif sid == "SN1":
            sn102 = seg.get(2).strip()
            sn103 = seg.get(3).strip()
            try:
                if float(sn102) <= 0:
                    raise ValueError
            except ValueError:
                findings.append(
                    Finding(
                        code="SN1_INVALID_QUANTITY",
                        severity=Severity.ERROR,
                        segment_id="SN1",
                        segment_position=seg.position,
                        element_id="SN102",
                        message=f"SN102 shipped quantity {sn102!r} must be > 0.",
                        remediation="Provide a positive numeric quantity in SN102.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12 856 SN102",
                    )
                )
            if not sn103:
                findings.append(
                    Finding(
                        code="SN1_MISSING_UOM",
                        severity=Severity.ERROR,
                        segment_id="SN1",
                        segment_position=seg.position,
                        element_id="SN103",
                        message="SN103 Unit of Measure is missing.",
                        remediation="Specify UOM in SN103 (e.g. EA, CA, PK).",
                        chargeback_risk_usd=150.0,
                        standard_ref="ASC X12 856 SN103",
                    )
                )
        elif sid == "MAN":
            man01 = seg.get(1).strip()
            man02 = seg.get(2).strip()
            if man01 not in {"GM", "UC"}:
                findings.append(
                    Finding(
                        code="MAN_INVALID_QUALIFIER",
                        severity=Severity.ERROR,
                        segment_id="MAN",
                        segment_position=seg.position,
                        element_id="MAN01",
                        message=f"MAN01 qualifier {man01!r} must be 'GM' or 'UC'.",
                        remediation="Set MAN01 to 'GM' (GS1-128 SSCC-18) or 'UC' (UPC Shipping Container).",
                        chargeback_risk_usd=300.0,
                        standard_ref="ASC X12 856 MAN01",
                    )
                )
            ok_sscc, norm_sscc, sscc_msg = validate_sscc18(man02)
            if not ok_sscc:
                findings.append(
                    Finding(
                        code="MAN_INVALID_SSCC18",
                        severity=Severity.ERROR,
                        segment_id="MAN",
                        segment_position=seg.position,
                        element_id="MAN02",
                        message=sscc_msg,
                        remediation=(
                            "Provide an 18-digit SSCC-18 (or 20-digit '00'+SSCC-18) with valid GS1 Mod-10 digit."
                        ),
                        chargeback_risk_usd=500.0,
                        standard_ref="GS1 GenSpec SSCC-18",
                    )
                )
            elif norm_sscc is not None:
                if norm_sscc in seen_sscc_intra:
                    findings.append(
                        Finding(
                            code="SSCC18_DUPLICATE_INTRA_ASN",
                            severity=Severity.ERROR,
                            segment_id="MAN",
                            segment_position=seg.position,
                            element_id="MAN02",
                            message=f"Duplicate SSCC-18 {norm_sscc} within the same 856 ASN.",
                            remediation="Assign a globally unique SSCC-18 serial number to each carton/pallet.",
                            chargeback_risk_usd=500.0,
                            standard_ref="GS1 SSCC-18 Uniqueness",
                        )
                    )
                seen_sscc_intra.add(norm_sscc)
                sscc18_list.append(norm_sscc)
        elif sid == "CTT":
            ctt01 = seg.get(1).strip()
            if ctt01.isdigit():
                ctt_count = int(ctt01)
            else:
                findings.append(
                    Finding(
                        code="CTT_INVALID_COUNT",
                        severity=Severity.ERROR,
                        segment_id="CTT",
                        segment_position=seg.position,
                        element_id="CTT01",
                        message=f"CTT01 count {ctt01!r} is not a valid integer.",
                        remediation="Set CTT01 to the exact count of HL segments in the transaction.",
                        chargeback_risk_usd=200.0,
                        standard_ref="ASC X12 856 CTT01",
                    )
                )

    if dtm_011 is not None and dtm_017 is not None and dtm_011 > dtm_017:
        findings.append(
            Finding(
                code="DTM_SHIPPED_AFTER_DELIVERY",
                severity=Severity.ERROR,
                segment_id="DTM",
                element_id="DTM02",
                message=f"DTM*011 Shipped date ({dtm_011:%Y%m%d}) is after DTM*017 Est. Delivery ({dtm_017:%Y%m%d}).",
                remediation="Ensure DTM*011 (Shipped) is on or before DTM*017 (Estimated Delivery).",
                chargeback_risk_usd=150.0,
                standard_ref="ASC X12 856 DTM",
            )
        )

    if segments:
        _validate_hl_tree(hl_segments, bsn05, findings)

    if ctt_count is not None and ctt_count != len(hl_segments):
        findings.append(
            Finding(
                code="CTT_HL_COUNT_MISMATCH",
                severity=Severity.ERROR,
                segment_id="CTT",
                element_id="CTT01",
                message=f"CTT01={ctt_count} does not equal total HL segment count ({len(hl_segments)}).",
                remediation=f"Update CTT01 to {len(hl_segments)}.",
                chargeback_risk_usd=250.0,
                standard_ref="ASC X12 856 CTT01",
            )
        )

    if segments:
        _validate_retailer_rules(segments, retailer, findings)

    if storage is not None and sscc18_list and shipment_id:
        prior_dups = storage.check_and_record_sscc18(sscc18_list, shipment_id=shipment_id, window_days=90)
        for dup_sscc, prior_ship in prior_dups:
            findings.append(
                Finding(
                    code="SSCC18_DUPLICATE_90_DAY",
                    severity=Severity.ERROR,
                    segment_id="MAN",
                    element_id="MAN02",
                    message=(
                        f"SSCC-18 {dup_sscc} was already used in shipment {prior_ship!r} within the last 90 days."
                    ),
                    remediation="Generate a fresh SSCC-18 serial number not reused within 90 days.",
                    chargeback_risk_usd=500.0,
                    standard_ref="GS1 90-Day SSCC-18 Uniqueness",
                )
            )

    mult = RETAILER_CHARGEBACK_MULTIPLIER.get(retailer, 1.0)
    raw_risk = sum(f.chargeback_risk_usd for f in findings if f.severity == Severity.ERROR)
    estimated_risk = round(raw_risk * mult, 2)
    passed = not any(f.severity == Severity.ERROR for f in findings)

    return ValidationReport(
        passed=passed,
        transaction_type=TransactionType.X12_856,
        retailer=retailer,
        shipment_id=shipment_id,
        hl_count=len(hl_segments),
        sscc18_list=sscc18_list,
        estimated_chargeback_prevented_usd=estimated_risk,
        findings=findings,
        summary={
            "error_count": sum(1 for f in findings if f.severity == Severity.ERROR),
            "warning_count": sum(1 for f in findings if f.severity == Severity.WARNING),
            "hl_count": len(hl_segments),
            "sscc18_count": len(sscc18_list),
        },
    )


def to_sarif(report: ValidationReport, target_uri: str = "input.edi") -> dict[str, Any]:
    """Export a ValidationReport as SARIF v2.1.0 JSON."""
    results: list[dict[str, Any]] = []
    for f in report.findings:
        level = "error" if f.severity == Severity.ERROR else "warning"
        results.append(
            {
                "ruleId": f.code,
                "level": level,
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                            "region": {"startLine": max(1, f.segment_position)},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "edi-856-asn-guard",
                        "version": "1.0.0",
                    }
                },
                "results": results,
            }
        ],
    }
