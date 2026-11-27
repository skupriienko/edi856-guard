"""GS1 General Specifications (Release 24+) Modulo-10 check digit and identifier verification."""

from __future__ import annotations

GS1_GTIN_LENGTHS: dict[str, int] = {
    "UP": 12,  # UPC-12 / GTIN-12
    "EN": 13,  # EAN-13 / GTIN-13
    "UK": 14,  # GTIN-14
    "GT": 14,  # GTIN-14
}


def compute_gs1_check_digit(payload: str) -> int:
    """Compute GS1 Modulo-10 check digit from payload digits (excluding the check digit).

    Multiply payload digits right-to-left by alternating 3, 1, 3, 1, ...
    (rightmost payload digit receives weight 3).
    """
    if not payload or not payload.isdigit():
        raise ValueError(f"GS1 payload must be non-empty digits, got {payload!r}")
    total = 0
    for offset, ch in enumerate(reversed(payload)):
        weight = 3 if offset % 2 == 0 else 1
        total += int(ch) * weight
    return (10 - (total % 10)) % 10


def verify_gs1_check_digit(code: str, expected_lengths: tuple[int, ...] = (8, 12, 13, 14, 18)) -> bool:
    """Verify a complete GS1 code (including trailing check digit)."""
    if not code.isdigit() or len(code) not in expected_lengths:
        return False
    expected = compute_gs1_check_digit(code[:-1])
    return int(code[-1]) == expected


def normalize_sscc18(value: str) -> str | None:
    """Normalize an SSCC-18 value, stripping leading '00' AI prefix if 20 digits."""
    cleaned = value.strip()
    if not cleaned.isdigit():
        return None
    if len(cleaned) == 20 and cleaned.startswith("00"):
        return cleaned[2:]
    if len(cleaned) == 18:
        return cleaned
    return None


def validate_sscc18(value: str) -> tuple[bool, str | None, str]:
    """Validate an SSCC-18 (18 digits or 20 digits with '00' AI prefix)."""
    norm = normalize_sscc18(value)
    if norm is None:
        return (
            False,
            None,
            f"Invalid SSCC-18 format {value!r}: expected 18 digits or 20 digits starting with '00'.",
        )
    expected = compute_gs1_check_digit(norm[:-1])
    actual = int(norm[-1])
    if actual != expected:
        return (
            False,
            norm,
            f"Invalid GS1 Modulo-10 check digit on SSCC-18 {norm}: got {actual}, expected {expected}.",
        )
    return True, norm, ""


def validate_gtin_by_qualifier(qualifier: str, value: str) -> tuple[bool, str]:
    """Validate LIN/PO1/IT1 item identifier against GS1 rules when qualifier is GTIN-based."""
    qual = qualifier.strip().upper()
    val = value.strip()
    if qual not in GS1_GTIN_LENGTHS:
        # VN, BP, SK, etc. are non-GTIN vendor/buyer/SKU identifiers
        return (bool(val), "" if val else f"Empty item identifier for qualifier {qual}.")
    expected_len = GS1_GTIN_LENGTHS[qual]
    if not val.isdigit() or len(val) != expected_len:
        return (
            False,
            f"Qualifier {qual} requires a {expected_len}-digit numeric GTIN, got {val!r} (length {len(val)}).",
        )
    expected_cd = compute_gs1_check_digit(val[:-1])
    actual_cd = int(val[-1])
    if actual_cd != expected_cd:
        return (
            False,
            f"Invalid GS1 Modulo-10 check digit for {qual} {val}: got {actual_cd}, expected {expected_cd}.",
        )
    return True, ""
