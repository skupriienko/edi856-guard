# Commercial License & Service Level Agreement (Common Paper SLA v1.0)

This Commercial License governs enterprise deployments of **EDI 856 ASN Guard** (`edi-856-asn-guard`) beyond the free Seed Tier.

## 1. Tiers & Pricing
- **Seed Tier (Free / Apache-2.0):** Free for organizations with **< 200 employees** (`EDI_GUARD_ENFORCE_LICENSE=0` default). Includes full local CLI, X12 856/850/810/824/997 validation, GS1 Modulo-10 verification, and SQLite WAL 90-day SSCC-18 uniqueness tracking.
- **Commercial Production Tier ($179.00/mo):** Required for organizations with >= 200 employees or managed multi-tenant API deployments with `EDI_GUARD_ENFORCE_LICENSE=1` (enforced via `X-Edi-Guard-License` header or signed `edi_guard_offline_...` token).

## 2. Common Paper Standard SLA v1.0 Terms
- **Availability:** 99.9% monthly uptime commitment for hosted validation endpoints.
- **Support Response:** P1 (Production Down) <= 4 business hours; P2 <= 1 business day.
- **Billing & Merchant of Record:** Managed via Paddle (`HMAC-SHA256` signed webhook events at `/v1/webhooks/mor`).
- **Offline Licensing:** Air-gapped warehouse and 3PL environments may use HMAC-SHA256 signed offline license tokens (`edi_guard_offline_<payload>.<signature>`) verified locally with zero outbound network calls.
