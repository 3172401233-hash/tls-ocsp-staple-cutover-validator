"""End-to-end acceptance checklist and JSON report."""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .benchmark import BenchmarkReport, run_benchmark
from .checks import memory_cap_probe
from .model import RejectCode
from .scenario import ChaosReport, IncidentResult, run_chaos_suite, run_incident


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass
class AcceptanceReport:
    checks: list[CheckResult]
    incident: dict[str, Any]
    chaos: dict[str, Any]
    benchmark: dict[str, Any]
    memory_probe: dict[str, Any]
    generated_at_utc: str
    quick: bool

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)

    def as_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "generated_at_utc": self.generated_at_utc,
            "quick": self.quick,
            "checks": [check.as_dict() for check in self.checks],
            "incident": self.incident,
            "chaos": self.chaos,
            "benchmark": self.benchmark,
            "memory_probe": self.memory_probe,
        }

    def write_json(self, path: str | Path) -> Path:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(self.as_dict(), ensure_ascii=False, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        return output


def _outcome_by_id(incident: IncidentResult, handshake_id: str):
    for outcome in incident.outcomes:
        if outcome.handshake_id == handshake_id:
            return outcome
    return None


def run_acceptance(*, quick: bool = False, output_path: str | Path | None = None) -> AcceptanceReport:
    incident = run_incident(seed=81802)
    chaos = run_chaos_suite(episodes=20 if quick else 80, seed=81802)
    benchmark = run_benchmark(
        iterations=160 if quick else 500,
        rounds=3 if quick else 5,
        seed=81802,
    )
    memory_probe = memory_cap_probe()

    checks: list[CheckResult] = []

    checks.append(CheckResult(
        "复合事故不变量全部成立",
        incident.passed and not incident.invariant_errors,
        {
            "convergence_seconds": incident.convergence_seconds,
            "invariant_errors": incident.invariant_errors,
            "total_handshakes": len(incident.outcomes),
            "accepted": len(incident.successful),
        },
    ))
    checks.append(CheckResult(
        "轮换在 3 秒内收敛到 G2/R2",
        incident.convergence_seconds <= 3.0
        and all(
            listener.active_chain_epoch == 2
            and listener.active_responder is not None
            and listener.active_responder.epoch == 2
            for listener in incident.world.api_listeners  # type: ignore[attr-defined]
        ),
        {
            "limit_seconds": 3.0,
            "convergence_seconds": incident.convergence_seconds,
            "update_schedule": incident.update_schedule,
        },
    ))

    expected_exact = {
        "old_staple_after_intermediate_revocation": RejectCode.INTERMEDIATE_REVOKED,
        "current_generation_expired_response": RejectCode.OCSP_EXPIRED,
        "nonce_cache_cross_wiring": RejectCode.NONCE_MISMATCH,
        "session_resume_after_revocation": RejectCode.SESSION_REVOCATION,
        "missing_must_staple": RejectCode.MISSING_STAPLE,
    }
    exact_details: dict[str, Any] = {}
    exact_ok = True
    for name, expected_code in expected_exact.items():
        outcome = incident.attacks.get(name)
        actual = outcome.code if outcome else None
        ok = outcome is not None and not outcome.accepted and actual is expected_code
        exact_details[name] = {
            "expected": expected_code.value,
            "actual": actual.value if actual else None,
            "accepted": outcome.accepted if outcome else None,
            "errors": list(outcome.errors) if outcome else [],
        }
        exact_ok = exact_ok and ok
    checks.append(CheckResult(
        "撤销、过期、nonce、会话和缺 staple 均明确失败",
        exact_ok,
        exact_details,
    ))

    required_attacks = [
        "mixed_generation_before_revocation",
        "new_response_with_old_chain",
        "expired_cross_region_replica",
        "old_node_full_handshake_still_revoked",
        "nonce_cache_cross_wiring",
        "session_resume_after_revocation",
        "missing_must_staple",
    ]
    attack_details = {
        name: incident.attacks[name].as_dict() if name in incident.attacks else None
        for name in required_attacks
    }
    attacks_ok = (
        all(name in incident.attacks and not incident.attacks[name].accepted for name in required_attacks)
        and all(not outcome.accepted for outcome in incident.attacks.values())
    )
    checks.append(CheckResult(
        "所有攻击输入均 fail-closed，不创建错误连接",
        attacks_ok,
        {"attack_count": len(incident.attacks), "attacks": attack_details},
    ))

    mixed = incident.attacks.get("mixed_generation_before_revocation")
    mixed_evidence = mixed is not None and (
        mixed.code
        in {
            RejectCode.CHAIN_GENERATION_MISMATCH,
            RejectCode.CHAIN_DIGEST_MISMATCH,
            RejectCode.RESPONDER_GENERATION_MISMATCH,
            RejectCode.RESPONDER_UNTRUSTED,
        }
        or any("generation" in error or "responder" in error for error in mixed.errors)
    )
    checks.append(CheckResult(
        "新 OCSP 响应与旧链代次不能配对",
        mixed_evidence,
        mixed.as_dict() if mixed else {},
    ))

    missing_retry = _outcome_by_id(incident, "hs-missing-staple-retry")
    missing_attack = incident.attacks.get("missing_must_staple")
    checks.append(CheckResult(
        "must-staple 缺 staple 明确失败且队列修复后可恢复",
        missing_attack is not None
        and missing_attack.code is RejectCode.MISSING_STAPLE
        and bool(missing_attack.queued_job_id)
        and missing_retry is not None
        and missing_retry.accepted,
        {
            "initial": missing_attack.as_dict() if missing_attack else None,
            "retry": missing_retry.as_dict() if missing_retry else None,
        },
    ))

    checks.append(CheckResult(
        "旧语义对照复现全部六类事故症状",
        incident.legacy is not None and all(count > 0 for count in incident.legacy.symptoms.values()),
        incident.legacy.symptoms if incident.legacy else {},
    ))

    checks.append(CheckResult(
        f"随机混沌套件 {chaos.episodes} 集全部安全收敛",
        chaos.passed_all,
        chaos.as_dict(),
    ))

    checks.append(CheckResult(
        "握手吞吐 >= 基线 80% 且 P99 增幅 <= 10%",
        benchmark.passed,
        benchmark.as_dict(),
    ))

    checks.append(CheckResult(
        "staple/nonce/链/会话/等待队列均有真实硬上限",
        bool(memory_probe["all_probes_passed"]) and not incident.memory_violations,
        {
            "probe": memory_probe,
            "incident_violations": incident.memory_violations,
            "world_memory": incident.world.memory_report(),  # type: ignore[attr-defined]
        },
    ))

    console_ok = (
        len(incident.console_outcomes) >= 30
        and all(outcome.accepted for outcome in incident.console_outcomes)
    )
    checks.append(CheckResult(
        "未受影响 console 监听器全程正常服务",
        console_ok,
        {
            "console_handshakes": len(incident.console_outcomes),
            "accepted": sum(outcome.accepted for outcome in incident.console_outcomes),
            "by_node": {
                node_id: (
                    node.console.metrics_snapshot()["full_accepted"]
                    + node.console.metrics_snapshot()["resumed_accepted"]
                )
                for node_id, node in incident.world.nodes.items()  # type: ignore[attr-defined]
            },
        },
    ))

    final_ok = True
    final_details: dict[str, Any] = {}
    for node_id, node in incident.world.nodes.items():  # type: ignore[attr-defined]
        cached = _outcome_by_id(incident, f"hs-final-cached-{node_id}")
        nonce = _outcome_by_id(incident, f"hs-final-nonce-{node_id}")
        ok = (
            cached is not None and cached.accepted
            and cached.chain_epoch == 2 and cached.responder_epoch == 2
            and nonce is not None and nonce.accepted
            and nonce.chain_epoch == 2 and nonce.responder_epoch == 2
        )
        final_details[node_id] = {
            "cached": cached.as_dict() if cached else None,
            "nonce": nonce.as_dict() if nonce else None,
            "ok": ok,
        }
        final_ok = final_ok and ok
    checks.append(CheckResult(
        "收敛后所有区域节点的新握手绑定 G2/R2",
        final_ok,
        final_details,
    ))

    report = AcceptanceReport(
        checks=checks,
        incident=incident.summary(),
        chaos=chaos.as_dict(),
        benchmark=benchmark.as_dict(),
        memory_probe=memory_probe,
        generated_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        quick=quick,
    )
    if output_path is not None:
        report.write_json(output_path)
    return report


def print_report(report: AcceptanceReport) -> None:
    print("TLS OCSP Staple Cutover Validator")
    print("=" * 72)
    for check in report.checks:
        verdict = "PASS" if check.passed else "FAIL"
        print(f"[{verdict}] {check.name}")
        detail = check.detail
        if check.name == "轮换在 3 秒内收敛到 G2/R2":
            print(f"        convergence={detail['convergence_seconds']:.3f}s limit=3.000s")
        elif check.name == "握手吞吐 >= 基线 80% 且 P99 增幅 <= 10%":
            b = report.benchmark
            print(
                f"        throughput ratio median={b['throughput_ratio_median']:.3f} "
                f"worst={b['throughput_ratio_worst']:.3f}; "
                f"P99 ratio median={b['p99_ratio_median']:.3f} "
                f"worst={b['p99_ratio_worst']:.3f}"
            )
        elif check.name == f"随机混沌套件 {report.chaos['episodes']} 集全部安全收敛":
            c = report.chaos
            print(f"        episodes={c['episodes']} passed={c['passed']} failed={c['failed']} "
                  f"max_recovery={c['max_recovery_seconds']:.3f}s")
        elif check.name == "旧语义对照复现全部六类事故症状":
            print(f"        symptoms={detail}")
        elif check.name == "staple/nonce/链/会话/等待队列均有真实硬上限":
            print(f"        probe={detail['probe']}")
        elif not check.passed:
            print(f"        detail={json.dumps(detail, ensure_ascii=False, default=str)[:4000]}")
    print("=" * 72)
    print(f"Overall: {'ALL CHECKS PASSED' if report.passed else 'CHECK(S) FAILED'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate TLS OCSP staple cutover guarantees")
    parser.add_argument("--quick", action="store_true", help="smaller chaos/benchmark run")
    parser.add_argument(
        "--output",
        default="artifacts/ocsp-cutover-report.json",
        help="JSON report path (default: artifacts/ocsp-cutover-report.json)",
    )
    parser.add_argument("--no-json", action="store_true", help="do not write JSON report")
    args = parser.parse_args(argv)
    output = None if args.no_json else args.output
    report = run_acceptance(quick=args.quick, output_path=output)
    print_report(report)
    if output:
        print(f"报告: {Path(output).resolve()}")
    return 0 if report.passed else 1
