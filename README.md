# EDI 856 ASN Guard

Zero-deviation **ASC X12 856 Ship Notice/Manifest** pre-flight validator, **GS1 General Specifications (Release 24+)** Modulo-10 `SSCC-18` / `GTIN` verifier, **3-Way Match** (`850` PO <-> `856` ASN <-> `810` Invoice) engine, and **824/997** rejection translator.

## Key Capabilities
- **ASC X12 Envelope (`004010` / `005010`):** Fixed 106-character `ISA` parsing, `ISA13 == IEA02`, `IEA01 == GS` count, `GS06 == GE02`, `GE01 == ST` count, `ST02 == SE02`, and `SE01` exact segment count.
- **856 Hierarchical Tree (`HL`) & Segment Validation:** `BSN01..05` (`0001` Pick-and-Pack `S->O->[T->]P->I` and `0002` Standard CartonPack `S->O->I->P`), sequential `HL01`, zero orphans/cycles, `HL04` child code, `CTT01 == HL` count, `TD1`, `TD5`, `REF`, `DTM`, `N1`, `PRF`, `LIN`, `SN1`, `MAN`.
- **GS1 Modulo-10 & 90-Day SSCC-18 Uniqueness:** Exact right-to-left `3, 1, 3, 1` check digit verification for `SSCC-18`, `GTIN-8`, `GTIN-12`, `GTIN-13`, `GTIN-14`, plus SQLite WAL 90-day cross-shipment duplicate detection.
- **3-Way Match & Retailer Profiles:** `walmart_sqep`, `target`, `kroger`, `homedepot`, `generic`.
- **824 / 997 Advice Parser:** Translates `OTI`/`TED`/`NTE` and `AK1`/`AK2`/`AK5`/`AK9` into plain-English chargeback risk and exact segment fixes.
- **Zero-Build Strict-CSP Web UI, REST API, SARIF v2.1.0, MCP JSON-RPC 2.0, and Rust 2021 Core.**

## Quick Start

```bash
# Validate one or more EDI files (auto-detects 850/856/810/824/997)
edi-856-guard check shipment.856 --retailer walmart_sqep

# Run 3-way match across PO, ASN, and Invoice
edi-856-guard match po.850 asn.856 inv.810 --retailer walmart_sqep

# Export SARIF v2.1.0 for CI/CD
edi-856-guard check shipment.856 --sarif

# Start Web UI & API server
edi-856-guard serve --host 127.0.0.1 --port 8080
```

## Licensing
- **Seed Tier (Free, Apache-2.0):** Organizations with `< 200` employees (`EDI_GUARD_ENFORCE_LICENSE=0` default).
- **Commercial Production Tier ($179.00/mo):** See [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) (`EDI_GUARD_ENFORCE_LICENSE=1`, `X-Edi-Guard-License` header, Paddle `HMAC-SHA256` webhooks, and offline signed tokens).
