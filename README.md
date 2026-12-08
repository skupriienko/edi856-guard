# `edi856-guard`

![Version](https://img.shields.io/badge/version-1.0.1-blue)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**ASC X12 856 ASN & GS1 SSCC-18 Guard** — Prevent costly retail chargebacks from broken ASC X12 856 ASNs. Enforces GS1 Mod-10 SSCC-18/GTIN check digits, 3-way PO/ASN/Invoice matching, and 824/997 advice parsing.

## Why This Exists

Big-box retailers levy automatic per-pallet chargebacks when an ASC X12 856 Advance Ship Notice has an invalid SSCC-18 check digit, HL hierarchy mismatch, or PO quantity drift. Catching defects only after 824/997 rejection is already too late.

## Quickstart & Verified Examples

Install editable or from source in Python 3.11+:

```bash
pip install -e .
edi856-guard verify-license --json
python examples/quickstart.py
```

Key capabilities:

- **Zero Runtime Python Dependencies:** Runs on Python `>=3.11` standard library.
- **Deterministic Validation:** Repeatable pass/fail outputs suited for CI/CD gates and pre-flight audits.
- **Pure Safe Rust Acceleration:** Uses `#![forbid(unsafe_code)]` Rust core with automatic Python fallback.

## Technical Architecture & Specialist Reference

See [docs/spec.md](docs/spec.md) for the full technical specification, schema rules, and exit codes.

- `src/edi856_guard/__init__.py`: Public Python API (21 exported symbols).
- `src/edi856_guard/cli.py`: CLI entrypoint supporting `check, match, advice, serve, verify-license, benchmark` subcommands.
- `rust/`: Pure Safe Rust (`#![forbid(unsafe_code)]`) crate for hot-path checks.
- `examples/quickstart.py`: Runnable end-to-end verification script.
- `tests/`: Unit, integration, property, and mutation/fuzz test suites.

## When NOT to Use

- **Not an AS2/VAN Transport:** Validates and matches X12 payloads locally; it does not transmit EDI envelopes over AS2, SFTP, or VANs.
- **Not a Full ERP/WMS:** Replaces manual pre-flight ASN checks rather than managing warehouse inventory or invoicing.
- **Not a Custom Mapping Studio:** Enforces deterministic X12 856, GS1 check-digit, and 3-way match rules.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/