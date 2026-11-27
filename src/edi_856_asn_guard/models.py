"""Core data models for EDI 856 ASN Guard."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Validation finding severity."""

    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"


class RetailerProfile(StrEnum):
    """Supported retailer compliance profiles."""

    WALMART_SQEP = "walmart_sqep"
    TARGET = "target"
    KROGER = "kroger"
    HOMEDEPOT = "homedepot"
    GENERIC = "generic"


class TransactionType(StrEnum):
    """Supported ASC X12 transaction set types."""

    X12_850 = "850"
    X12_856 = "856"
    X12_810 = "810"
    X12_824 = "824"
    X12_997 = "997"
    UNKNOWN = "UNKNOWN"


class Finding(BaseModel):
    """Single validation or matching finding with remediation guidance."""

    code: str
    severity: Severity
    segment_id: str
    segment_position: int = 0
    element_id: str = ""
    message: str
    remediation: str
    chargeback_risk_usd: float = 0.0
    standard_ref: str = ""


class X12Segment(BaseModel):
    """Parsed ASC X12 segment."""

    segment_id: str
    elements: list[str]
    position: int
    raw: str

    def get(self, index: int, default: str = "") -> str:
        """Return 1-based element value (e.g. index=1 returns element 01)."""
        if 1 <= index <= len(self.elements):
            return self.elements[index - 1]
        return default


class X12Transaction(BaseModel):
    """Parsed ST/SE transaction set."""

    transaction_code: str
    control_number: str
    segments: list[X12Segment]


class X12FunctionalGroup(BaseModel):
    """Parsed GS/GE functional group."""

    functional_id: str
    control_number: str
    version: str
    transactions: list[X12Transaction]


class X12Envelope(BaseModel):
    """Parsed ISA/IEA interchange envelope."""

    element_separator: str = "*"
    component_separator: str = ">"
    segment_terminator: str = "~"
    interchange_control_number: str = ""
    version_id: str = ""
    groups: list[X12FunctionalGroup] = Field(default_factory=list)
    segments: list[X12Segment] = Field(default_factory=list)


class ValidationReport(BaseModel):
    """Result of validating an ASC X12 856 Ship Notice/Manifest."""

    passed: bool
    transaction_type: TransactionType = TransactionType.X12_856
    retailer: RetailerProfile = RetailerProfile.GENERIC
    shipment_id: str = ""
    hl_count: int = 0
    sscc18_list: list[str] = Field(default_factory=list)
    estimated_chargeback_prevented_usd: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)


class ThreeWayMatchReport(BaseModel):
    """Result of 3-way matching across 850 PO, 856 ASN, and optional 810 Invoice."""

    passed: bool
    retailer: RetailerProfile = RetailerProfile.GENERIC
    po_number: str = ""
    estimated_chargeback_prevented_usd: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)


class AdviceItem(BaseModel):
    """Single parsed 824 or 997 rejection/acceptance item."""

    status_code: str
    reference_id: str = ""
    error_code: str = ""
    segment_ref: str = ""
    plain_english: str
    chargeback_risk: str
    remediation: str


class AdviceReport(BaseModel):
    """Parsed 824 Application Advice or 997 Functional Acknowledgment."""

    transaction_type: TransactionType
    status: str
    items: list[AdviceItem] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class LicenseStatus(BaseModel):
    """Commercial license verification status."""

    valid: bool
    enforced: bool
    tier: str
    customer: str = "seed-user"
    expires_at: str = ""
    message: str = ""
