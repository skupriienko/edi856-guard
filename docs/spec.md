# `edi856-guard` Specification (v1.0.1)

## Overview

Prevent costly retail chargebacks from broken ASC X12 856 ASNs. Enforces GS1 Mod-10 SSCC-18/GTIN check digits, 3-way PO/ASN/Invoice matching, and 824/997 advice parsing.

## Problem Statement

Big-box retailers levy automatic per-pallet chargebacks when an ASC X12 856 Advance Ship Notice has an invalid SSCC-18 check digit, HL hierarchy mismatch, or PO quantity drift. Catching defects only after 824/997 rejection is already too late.

## Public Python API (`edi856_guard`)

- `AdviceReport`
- `Finding`
- `GuardStorage`
- `LicenseStatus`
- `RetailerProfile`
- `Severity`
- `ThreeWayMatchReport`
- `TransactionType`
- `ValidationReport`
- `__version__`
- `compute_gs1_check_digit`
- `detect_transaction_type`
- `normalize_sscc18`
- `parse_advice`
- `parse_x12_envelope`
- `run_three_way_match`
- `to_sarif`
- `validate_856`
- `validate_gtin_by_qualifier`
- `validate_sscc18`
- `verify_gs1_check_digit`

## CLI Interface

Primary entrypoint: `edi856-guard`

Subcommands:

- `check`
- `match`
- `advice`
- `serve`
- `verify-license`
- `benchmark`

Exit codes:
- `0`: Validation passed or informational command succeeded.
- `1`: Validation failed (errors detected) or invalid arguments.

## Rust Acceleration

Includes a Pure Safe Rust (`#![forbid(unsafe_code)]`) crate under `rust/` with deterministic Python fallback.

## Security & Determinism

- Zero `#![forbid(unsafe_code)]` violations across Python and Rust sources.
- Zero hardcoded credentials or secret tokens.
- Offline-first deterministic validation by default.
