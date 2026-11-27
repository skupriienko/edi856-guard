# Standards & Chargeback Pain Matrix

| Standard / Rule | Validation Check | Chargeback Pain Prevented | Remediation |
| :--- | :--- | :--- | :--- |
| ASC X12.6 `ISA`/`IEA` | Fixed 106-char `ISA`, `ISA13==IEA02`, `IEA01==GS` | Gateway rejection ($250+) | Align `ISA` padding to 106 chars and match `IEA02`. |
| ASC X12.6 `GS`/`GE`, `ST`/`SE` | `GS06==GE02`, `GE01==ST`, `ST02==SE02`, `SE01` exact count | Translator syntax failure ($200+) | Recount `ST..SE` inclusive and match control numbers. |
| ASC X12 856 `BSN` | `BSN01` in `{00,05,07}`, non-placeholder `BSN02`, valid `CCYYMMDD`/`HHMM`, `BSN05` in `{0001,0002}` | Duplicate/invalid ASN rejection ($300+) | Use unique `BSN02` and valid calendar date/time. |
| ASC X12 856 `HL` & `CTT` | Sequential `HL01`, `S->O->[T->]P->I` (`0001`) or `S->O->I->P` (`0002`), no orphans/cycles, `CTT01==HL` | Walmart SQEP / Target DC receiving failure ($400-$500) | Repair parent `HL02` links and set `CTT01` to total `HL` count. |
| GS1 Release 24+ `SSCC-18` & `GTIN` | Exact right-to-left `3,1,3,1` Mod-10 check digit + 90-day SQLite WAL uniqueness | Unscannable GS1-128 label / duplicate SSCC ($500+) | Recompute check digit and issue unique `SSCC-18` per carton/pallet. |
| 3-Way Match (`850`/`856`/`810`) | `PO#`, `SN102` vs `PO102`, `IT102` vs `SN102`, `IT104` vs `PO104`, `TDS01 == sum(IT102*IT104)` | Over/under-ship & invoice variance deductions ($250-$350) | Align shipped/invoiced quantities, UOMs, and prices to PO. |
| `824` / `997` Advice | `OTI01`, `TED01..07`, `NTE`, `AK1/AK2/AK5/AK9` | Delayed ASN remediation | Apply exact segment/element fix and retransmit. |
