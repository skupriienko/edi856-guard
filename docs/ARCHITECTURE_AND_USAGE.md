# Architecture & Usage Guide

## 1. CS / OS / Protocol Fundamentals
ASC X12 is a positional delimiter-driven interchange format where the fixed 106-byte `ISA` header defines the element separator (`[3]`), component separator (`[104]`), and segment terminator (`[105]`). Downstream `HL` loops encode a rooted tree over flat sequential records using `(HL01, HL02, HL03)` parent-child pointers. GS1 identifiers (`SSCC-18`, `GTIN-8/12/13/14`) embed a Modulo-10 Luhn-variant check digit computed right-to-left with alternating weights `3, 1, 3, 1`.

## 2. Threat Model / Failure Mode
- **Silent Truncation / Delimiter Desync:** Malformed `ISA` headers shift every downstream segment boundary, causing retailer EDI translators to drop shipments.
- **Orphan / Cyclic `HL` Loops:** ERP/WMS export bugs emit out-of-order `HL01` IDs or `HL02` cycles that trigger automatic DC receiving holds and SQEP chargebacks.
- **90-Day SSCC-18 Collisions:** Reusing an `SSCC-18` serial container code within a retailer's 90-day receiving window causes scan collisions at the distribution center.
- **XSS / CSP Bypass in Web UI:** Untrusted EDI payloads echoed into DOM via `innerHTML` can execute scripts; strict CSP (`default-src 'self'`, zero inline scripts/styles) and `.textContent`-only rendering eliminate DOM XSS.

## 3. Engineering Trade-off & Design Choice
- **Dual Python + Rust Core:** Python (`FastAPI`, `Pydantic v2`, `SQLite WAL`) provides rapid integration, CLI, REST, MCP JSON-RPC 2.0, and SARIF v2.1.0 output; a zero-dependency Rust 2021 crate (`edi-856-asn-guard-core`) provides memory-safe tokenization, GS1 Mod-10 verification, and `HL` cycle detection for high-throughput embedding.
- **SQLite WAL for 90-Day SSCC-18 Tracking:** Chosen over external Redis/Postgres to keep the Seed Tier zero-infrastructure and single-binary/single-file deployable while supporting concurrent readers and writers.

## 4. Language Runtime & Stdlib Implementation
- **Python 3.12+ / 3.14:** Uses `enum.StrEnum`, `hmac.compare_digest` with `hashlib.sha256` for Paddle webhook and offline license verification, and `contextlib.closing(sqlite3.connect(...))` with `PRAGMA journal_mode=WAL` to guarantee deterministic file-descriptor closure under `-W error`.
- **Zero `shell=True`:** All CLI and benchmark paths run in-process without shell invocation.

## 5. SDK / Package Use Cases & Edge Cases
- **Pre-Flight CI/CD Gate:** `edi-856-guard check ./outbox --retailer walmart_sqep --sarif` blocks non-compliant ASNs before VAN/AS2 transmission.
- **Air-Gapped Warehouse Mode:** `X-Edi-Guard-License: edi_guard_offline_<b64>.<sig>` verifies offline without outbound internet access.
- **Edge Cases Handled:** Empty payloads, `20`-digit `00`+SSCC-18 AI prefixes, optional `\r`/`\n` after segment terminators, `0001` (`S->O->[T->]P->I`) vs `0002` (`S->O->I->P`) hierarchies, and intra-ASN vs 90-day cross-shipment SSCC-18 duplicates.
