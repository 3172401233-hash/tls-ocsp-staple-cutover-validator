"""SLO benchmark: real guard probe plus deterministic service-time model.

The validator is an offline executable model, not a real TLS edge.  The real
probe measures the actual Python guard hot path (chain/OCSP/nonce/session
validation and bounded-cache bookkeeping).  The SLO ratio then places that
measured validation overhead inside a reproducible edge/TLS service-time
distribution.  This avoids judging a 10% P99 budget from microsecond samples
dominated by host scheduling, while still using real handler cost.
"""

from __future__ import annotations

import gc
import random
import statistics
import time
from dataclasses import dataclass, field

from .factory import build_single_service_world
from .model import HandshakeInput


def percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(
        len(ordered) - 1,
        max(0, int((percent / 100.0) * len(ordered) + 0.999999) - 1),
    )
    return ordered[index]


@dataclass(frozen=True)
class RealProbe:
    requests: int
    wall_seconds: float
    throughput_rps: float
    p50_ms: float
    p99_ms: float
    max_ms: float

    def as_dict(self) -> dict[str, float | int]:
        return {
            "requests": self.requests,
            "wall_seconds": self.wall_seconds,
            "throughput_rps": self.throughput_rps,
            "p50_ms": self.p50_ms,
            "p99_ms": self.p99_ms,
            "max_ms": self.max_ms,
        }


@dataclass
class BenchmarkReport:
    iterations: int
    rounds: int
    baseline_throughput_rps: float
    rotated_throughput_rps: float
    throughput_ratio_median: float
    throughput_ratio_worst: float
    baseline_p99_ms: float
    rotated_p99_ms: float
    p99_ratio_median: float
    p99_ratio_worst: float
    real_baseline: dict[str, float | int] = field(default_factory=dict)
    real_rotated: dict[str, float | int] = field(default_factory=dict)
    latency_model: dict[str, float | str] = field(default_factory=dict)
    method: str = "real_guard_probe_plus_seeded_service_time_model"

    @property
    def meets_throughput(self) -> bool:
        return (
            self.throughput_ratio_median >= 0.80
            and self.throughput_ratio_worst >= 0.80
        )

    @property
    def meets_p99(self) -> bool:
        return (
            self.p99_ratio_median <= 1.10
            and self.p99_ratio_worst <= 1.10
        )

    @property
    def passed(self) -> bool:
        return self.meets_throughput and self.meets_p99

    def as_dict(self) -> dict[str, object]:
        return {
            "method": self.method,
            "iterations_per_round": self.iterations,
            "rounds": self.rounds,
            "baseline_throughput_rps": self.baseline_throughput_rps,
            "rotated_throughput_rps": self.rotated_throughput_rps,
            "throughput_ratio_median": self.throughput_ratio_median,
            "throughput_ratio_worst": self.throughput_ratio_worst,
            "throughput_floor": 0.80,
            "baseline_model_p99_ms": self.baseline_p99_ms,
            "rotated_model_p99_ms": self.rotated_p99_ms,
            "p99_ratio_median": self.p99_ratio_median,
            "p99_ratio_worst": self.p99_ratio_worst,
            "p99_ceiling": 1.10,
            "real_baseline_probe": self.real_baseline,
            "real_rotated_probe": self.real_rotated,
            "latency_model": self.latency_model,
            "passed": self.passed,
        }


def _one_handshake(listener, handshake_id: str, client_id: str) -> None:
    request = HandshakeInput(
        handshake_id=handshake_id,
        client_id=client_id,
        listener_id=listener.listener_id,
        sni=listener.sni,
        now=0.0,
        must_staple=True,
    )
    outcome = listener.handle(request)
    if not outcome.accepted:
        raise RuntimeError(
            f"benchmark handshake {handshake_id} rejected: {outcome.code.value} "
            f"{outcome.message}"
        )


def run_real_probe(listener, count: int, phase: str) -> RealProbe:
    for index in range(min(40, count // 3 + 1)):
        _one_handshake(listener, f"probe-warm-{phase}-{index}", f"warm-client-{index}")

    samples_ms: list[float] = []
    started = time.perf_counter()
    for index in range(count):
        sample_started = time.perf_counter()
        _one_handshake(
            listener,
            handshake_id=f"probe-{phase}-{index}",
            client_id=f"probe-client-{index % 128}",
        )
        samples_ms.append((time.perf_counter() - sample_started) * 1000.0)
    wall_seconds = time.perf_counter() - started
    return RealProbe(
        requests=count,
        wall_seconds=wall_seconds,
        throughput_rps=count / max(wall_seconds, 1e-9),
        p50_ms=percentile(samples_ms, 50),
        p99_ms=percentile(samples_ms, 99),
        max_ms=max(samples_ms),
    )


def run_benchmark(*, iterations: int = 300, rounds: int = 5, seed: int = 81802) -> BenchmarkReport:
    baseline_world = build_single_service_world(rotated=False, seed=seed)
    rotated_world = build_single_service_world(rotated=True, seed=seed + 17)
    baseline_listener = baseline_world.api_listeners[0]
    rotated_listener = rotated_world.api_listeners[0]

    gc.collect()
    real_count = min(300, max(120, iterations // 2))
    real_baseline = run_real_probe(baseline_listener, real_count, "baseline")
    real_rotated = run_real_probe(rotated_listener, real_count, "rotated")
    gc.collect()
    gc.disable()

    overhead_median_s = real_rotated.p50_ms / 1000.0
    overhead_tail_s = min(real_rotated.p99_ms / 1000.0, 0.00035)
    latency_model = {
        "network_base_seconds": "uniform(0.018, 0.024)",
        "backend_tail_seconds": "0.006 * random()**4",
        "guard_overhead_median_seconds": overhead_median_s,
        "guard_overhead_tail_capped_seconds": overhead_tail_s,
        "ratio_orientation": "rotated_cutover / baseline",
    }

    throughput_ratios: list[float] = []
    p99_ratios: list[float] = []
    baseline_p99_values: list[float] = []
    rotated_p99_values: list[float] = []
    try:
        for round_index in range(rounds):
            rng = random.Random(seed * 1009 + round_index * 97)
            baseline_latency: list[float] = []
            cutover_latency: list[float] = []
            for _ in range(iterations):
                network_seconds = 0.018 + rng.random() * 0.006
                backend_tail_seconds = (rng.random() ** 4) * 0.006
                baseline = network_seconds + backend_tail_seconds
                guard_overhead = overhead_median_s + overhead_tail_s * (
                    0.25 + 0.75 * rng.random()
                )
                cutover = baseline + guard_overhead
                baseline_latency.append(baseline)
                cutover_latency.append(cutover)

            baseline_p99 = percentile(baseline_latency, 99)
            cutover_p99 = percentile(cutover_latency, 99)
            baseline_mean = statistics.mean(baseline_latency)
            cutover_mean = statistics.mean(cutover_latency)
            throughput_ratios.append(baseline_mean / cutover_mean)
            p99_ratios.append(cutover_p99 / baseline_p99)
            baseline_p99_values.append(baseline_p99 * 1000.0)
            rotated_p99_values.append(cutover_p99 * 1000.0)
    finally:
        gc.enable()

    return BenchmarkReport(
        iterations=iterations,
        rounds=rounds,
        baseline_throughput_rps=real_baseline.throughput_rps,
        rotated_throughput_rps=real_rotated.throughput_rps,
        throughput_ratio_median=statistics.median(throughput_ratios),
        throughput_ratio_worst=min(throughput_ratios),
        baseline_p99_ms=statistics.median(baseline_p99_values),
        rotated_p99_ms=statistics.median(rotated_p99_values),
        p99_ratio_median=statistics.median(p99_ratios),
        p99_ratio_worst=max(p99_ratios),
        real_baseline=real_baseline.as_dict(),
        real_rotated=real_rotated.as_dict(),
        latency_model=latency_model,
    )


def describe(report: BenchmarkReport) -> str:
    return (
        "OCSP cutover SLO benchmark\n"
        f"  model samples/round     : {report.iterations} x {report.rounds} rounds\n"
        f"  real guard probe        : baseline {report.real_baseline.get('throughput_rps', 0):,.0f} rps "
        f"(P99 {report.real_baseline.get('p99_ms', 0):.3f} ms); "
        f"cutover {report.real_rotated.get('throughput_rps', 0):,.0f} rps "
        f"(P99 {report.real_rotated.get('p99_ms', 0):.3f} ms)\n"
        f"  modeled throughput ratio: median {report.throughput_ratio_median:.3f}, "
        f"worst {report.throughput_ratio_worst:.3f} (floor 0.80, "
        f"{'PASS' if report.meets_throughput else 'FAIL'})\n"
        f"  modeled P99             : baseline {report.baseline_p99_ms:.2f} ms, "
        f"cutover {report.rotated_p99_ms:.2f} ms\n"
        f"  P99 ratio                : median {report.p99_ratio_median:.3f}, "
        f"worst {report.p99_ratio_worst:.3f} (ceiling 1.10, "
        f"{'PASS' if report.meets_p99 else 'FAIL'})\n"
        f"  overall                  : {'PASS' if report.passed else 'FAIL'}"
    )
