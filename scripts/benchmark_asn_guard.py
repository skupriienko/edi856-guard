"""Throughput and latency benchmark for EDI 856 ASN Guard."""

from __future__ import annotations

import statistics
import time

from edi_856_asn_guard.asn_validator import validate_856
from edi_856_asn_guard.gs1 import compute_gs1_check_digit
from edi_856_asn_guard.models import RetailerProfile


def build_sample_856() -> str:
    """Build a realistic valid 856 ASN for benchmarking."""
    s18 = "00614141000000555" + str(compute_gs1_check_digit("00614141000000555"))
    u12 = "03600029145" + str(compute_gs1_check_digit("03600029145"))
    isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~"
    tx = [
        "ST*856*0001~",
        "BSN*00*BENCH9001*20261127*1200*0001~",
        "HL*1**S*1~",
        "TD1*CTN*10****G*125.5*LB~",
        "TD5*B*2*SCAC*M~",
        "REF*BM*BOL998877~",
        "DTM*011*20261127~",
        "DTM*017*20261130~",
        "N1*SF*ACME WAREHOUSE*92*WH01~",
        "N1*ST*WALMART DC 6012*92*6012~",
        "HL*2*1*O*1~",
        "PRF*PO123456~",
        "HL*3*2*P*1~",
        f"MAN*GM*00{s18}~",
        "HL*4*3*I*0~",
        f"LIN*1*UP*{u12}~",
        "SN1*1*24*EA~",
        "CTT*4~",
    ]
    tx.append(f"SE*{len(tx) + 1}*0001~")
    return isa + "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~" + "".join(tx) + "GE*1*1~IEA*1*000000001~"


def main() -> None:
    sample = build_sample_856()
    iterations = 1000
    latencies_ms: list[float] = []

    for _ in range(iterations):
        t0 = time.perf_counter()
        report = validate_856(sample, retailer=RetailerProfile.WALMART_SQEP, storage=None)
        t1 = time.perf_counter()
        assert report.passed
        latencies_ms.append((t1 - t0) * 1000.0)

    total_s = sum(latencies_ms) / 1000.0
    p50 = statistics.median(latencies_ms)
    p95 = sorted(latencies_ms)[int(0.95 * len(latencies_ms))]
    print(f"Iterations: {iterations}")
    print(f"Throughput: {iterations / total_s:.1f} ASNs/sec")
    print(f"Latency p50: {p50:.3f} ms | p95: {p95:.3f} ms")


if __name__ == "__main__":
    main()
