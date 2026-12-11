"""Deterministic compound cutover scenario and seeded chaos suite."""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .bounded import MemoryLimits
from .factory import API_SNI, build_incident_world
from .guard import TlsListener
from .legacy import LegacyReport, replay_legacy_symptoms
from .model import (
    HandshakeInput,
    HandshakeOutcome,
    OcspStatus,
    RejectCode,
    StapleEntry,
)


@dataclass
class TimelineEvent:
    at: float
    phase: str
    node_id: str
    description: str
    outcome_code: str | None = None
    accepted: bool | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "at": self.at,
            "phase": self.phase,
            "node_id": self.node_id,
            "description": self.description,
            "outcome_code": self.outcome_code,
            "accepted": self.accepted,
        }


@dataclass
class IncidentResult:
    seed: int
    world: object
    events: list[TimelineEvent] = field(default_factory=list)
    outcomes: list[HandshakeOutcome] = field(default_factory=list)
    attacks: dict[str, HandshakeOutcome] = field(default_factory=dict)
    successful: list[HandshakeOutcome] = field(default_factory=list)
    console_outcomes: list[HandshakeOutcome] = field(default_factory=list)
    update_schedule: dict[str, float] = field(default_factory=dict)
    convergence_seconds: float = 0.0
    legacy: LegacyReport | None = None
    memory_violations: list[str] = field(default_factory=list)
    invariant_errors: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.invariant_errors and self.convergence_seconds <= 3.0

    def summary(self) -> dict[str, object]:
        attack_counts = {
            name: outcome.code.value for name, outcome in sorted(self.attacks.items())
        }
        return {
            "seed": self.seed,
            "convergence_seconds": self.convergence_seconds,
            "update_schedule": self.update_schedule,
            "total_handshakes": len(self.outcomes),
            "accepted_full_or_resumed": len(self.successful),
            "console_handshakes": len(self.console_outcomes),
            "attack_cases": len(self.attacks),
            "attack_codes": attack_counts,
            "memory_violations": self.memory_violations,
            "invariant_errors": self.invariant_errors,
            "legacy_symptoms": self.legacy.symptoms if self.legacy else {},
            "legacy_unsafe_accepts": self.legacy.unsafe_accepts if self.legacy else 0,
            "passed": self.passed,
        }


@dataclass
class ChaosReport:
    episodes: int
    passed: int
    failed: int
    max_recovery_seconds: float
    failures: list[dict[str, object]] = field(default_factory=list)

    @property
    def passed_all(self) -> bool:
        return self.failed == 0 and self.max_recovery_seconds <= 3.0

    def as_dict(self) -> dict[str, object]:
        return {
            "episodes": self.episodes,
            "passed": self.passed,
            "failed": self.failed,
            "max_recovery_seconds": self.max_recovery_seconds,
            "failures": self.failures,
            "passed_all": self.passed_all,
        }


def _request(
    *,
    handshake_id: str,
    client_id: str,
    listener_id: str,
    now: float,
    must_staple: bool = True,
    client_nonce: str | None = None,
    session_id: str | None = None,
    chain=None,
    staple=None,
    new_session_id: str | None = None,
) -> HandshakeInput:
    return HandshakeInput(
        handshake_id=handshake_id,
        client_id=client_id,
        listener_id=listener_id,
        sni=API_SNI if "console" not in listener_id else "console.edge.test",
        now=now,
        must_staple=must_staple,
        client_nonce=client_nonce,
        session_id=session_id,
        chain_override=chain,
        staple_override=staple,
        new_session_id=new_session_id,
    )


def run_incident(seed: int = 81802) -> IncidentResult:
    world = build_incident_world(seed=seed)
    clock = world.clock
    authority = world.authority
    control = world.control
    result = IncidentResult(seed=seed, world=world)

    def event(at: float, phase: str, node_id: str, description: str,
              outcome: HandshakeOutcome | None = None) -> None:
        clock.set(at)
        result.events.append(
            TimelineEvent(
                at=at,
                phase=phase,
                node_id=node_id,
                description=description,
                outcome_code=outcome.code.value if outcome else None,
                accepted=outcome.accepted if outcome else None,
            )
        )

    def call(listener, request: HandshakeInput) -> HandshakeOutcome:
        outcome = listener.handle(request)
        result.outcomes.append(outcome)
        if outcome.accepted:
            result.successful.append(outcome)
        return outcome

    def attack(name: str, outcome: HandshakeOutcome) -> HandshakeOutcome:
        result.attacks[name] = outcome
        return outcome

    def update_node(node_id: str, at: float) -> None:
        node = world.node(node_id)
        removed = node.api.install_cutover(
            world.api_chain_v2,
            world.responder_v2,
            world.new_staple,
            now=at,
        )
        result.update_schedule[node_id] = at
        event(at, "rolling-upgrade", node_id,
              f"atomically activate chain v2/responder v2; invalidate {removed} old sessions")

    def console_round(label: str, at: float) -> None:
        for node_id, node in world.nodes.items():
            request = _request(
                handshake_id=f"hs-console-{label}-{node_id}",
                client_id=f"console-client-{label}-{node_id}",
                listener_id=node.console.listener_id,
                now=at,
                new_session_id=f"sess-console-{label}-{node_id}",
            )
            request = HandshakeInput(
                handshake_id=request.handshake_id,
                client_id=request.client_id,
                listener_id=request.listener_id,
                sni="console.edge.test",
                now=at,
                must_staple=True,
                new_session_id=request.new_session_id,
            )
            outcome = call(node.console, request)
            result.console_outcomes.append(outcome)
            event(at, "unaffected-listener", node_id,
                  f"console traffic {label}", outcome)
            if not outcome.accepted:
                result.invariant_errors.append(
                    f"unaffected console listener failed at {at}: {outcome.code.value} {outcome.message}"
                )

    def console_resume_round(label: str, at: float) -> None:
        for node_id, node in world.nodes.items():
            session_id = f"sess-boot-console-{node_id}"
            request = HandshakeInput(
                handshake_id=f"hs-console-resume-{label}-{node_id}",
                client_id=f"boot-console-client-{node_id}",
                listener_id=node.console.listener_id,
                sni="console.edge.test",
                now=at,
                session_id=session_id,
            )
            outcome = call(node.console, request)
            result.console_outcomes.append(outcome)
            event(at, "unaffected-resume", node_id,
                  f"console session resumption {label}", outcome)
            if not outcome.accepted:
                result.invariant_errors.append(
                    f"console resume failed at {at}: {outcome.code.value}"
                )

    # t=0: coupled rotation fence opens and the rolling schedule begins.
    clock.set(0.0)
    control.start_cutover(
        [API_SNI],
        now=0.0,
        target_chain_epoch=2,
        target_responder_epoch=2,
        previous_responder_epoch=1,
    )
    event(0.0, "cutover-start", "fleet",
          "chain v2 + delegated responder v2 rotation and regional rolling upgrade started")

    update_node("edge-east-1", 0.10)

    # A mixed tuple is observed before revocation is injected; the guard still
    # rejects it because chain and responder generations must be exact.
    west1 = world.node("edge-west-1").api
    mixed_pre = call(west1, _request(
        handshake_id="hs-mixed-before-revocation",
        client_id="mixed-before-client",
        listener_id=west1.listener_id,
        now=0.15,
        staple=world.new_staple,
    ))
    attack("mixed_generation_before_revocation", mixed_pre)
    event(0.15, "mixed-state", west1.node_id,
          "new R2 response presented with old G1 chain", mixed_pre)

    # The old intermediate is revoked cluster-wide at t=0.20.
    revocation = authority.revoke("INT-OLD-001", now=0.20,
                                  reason="chain-v1-intermediate-rotated")
    event(0.20, "revocation", "pki",
          f"old intermediate {revocation.serial} revoked at {revocation.revoked_at}")

    # Correct nonce-bound normal client on the first upgraded node.
    east1 = world.node("edge-east-1").api
    normal_nonce = "nonce-normal-east1-001"
    normal_nonce_staple = authority.issue_ocsp(
        response_id="OCSP-NORMAL-NONCE-EAST1",
        responder=world.responder_v2,
        chain=world.api_chain_v2,
        this_update=0.20,
        next_update=30.0,
        produced_at=0.20,
        nonce=normal_nonce,
    )
    normal_nonce_outcome = call(east1, _request(
        handshake_id="hs-normal-east1-nonce",
        client_id="client-normal-east1",
        listener_id=east1.listener_id,
        now=0.20,
        client_nonce=normal_nonce,
        staple=normal_nonce_staple,
        new_session_id="sess-normal-east1-001",
    ))
    event(0.20, "normal-success", east1.node_id,
          "nonce-bound R2/G2 OCSP result matches ClientHello", normal_nonce_outcome)

    cached_east1 = call(east1, _request(
        handshake_id="hs-cached-east1",
        client_id="client-cached-east1",
        listener_id=east1.listener_id,
        now=0.25,
        new_session_id="sess-cached-east1-001",
    ))
    event(0.25, "normal-success", east1.node_id,
          "background cached G2/R2 staple selected by exact tuple", cached_east1)

    # Late node north-2 still serves the old staple after intermediate revocation.
    north2 = world.node("edge-north-2").api
    old_staple_attack = call(north2, _request(
        handshake_id="hs-old-staple-revoked",
        client_id="must-old-client",
        listener_id=north2.listener_id,
        now=0.35,
    ))
    attack("old_staple_after_intermediate_revocation", old_staple_attack)
    event(0.35, "attack-old-staple", north2.node_id,
          "late node returns cached G1/R1 staple for revoked intermediate", old_staple_attack)

    update_node("edge-east-2", 0.50)
    east2 = world.node("edge-east-2").api

    # West-1 obtained the new response but has not activated chain v2 yet.
    west1.store_staple(StapleEntry(
        response=world.new_staple,
        cached_at=0.55,
        source_node="ocsp-api-r2",
        region="west",
        replica_version=2,
    ))
    mixed_post = call(west1, _request(
        handshake_id="hs-mixed-new-response-old-chain",
        client_id="mixed-generation-client",
        listener_id=west1.listener_id,
        now=0.55,
        staple=world.new_staple,
    ))
    attack("new_response_with_old_chain", mixed_post)
    event(0.55, "mixed-state", west1.node_id,
          "node has new R2 response but continues presenting revoked G1 chain", mixed_post)

    console_round("t085", 0.85)

    # Cross-region replica carries an already expired old response and its
    # replica write time must not refresh OCSP validity.
    west2 = world.node("edge-west-2").api
    expired_replica = authority.issue_ocsp(
        response_id="OCSP-OLD-EXPIRED-REPLICA-SCENARIO",
        responder=world.responder_v1,
        chain=world.api_chain_v1,
        status=OcspStatus.GOOD,
        this_update=-10.0,
        next_update=0.60,
        produced_at=-10.0,
        nonce="ocsp-nonce-replica-001",
    )
    west2.store_staple(StapleEntry(
        response=expired_replica,
        cached_at=0.80,
        source_node="edge-east-1",
        region="east",
        replica_version=7,
    ))
    event(0.80, "replica", west2.node_id,
          "cross-region replica wrote expired G1/R1 response at t=0.80")

    update_node("edge-west-1", 1.00)

    expired_current = authority.issue_ocsp(
        response_id="OCSP-CURRENT-GENERATION-EXPIRED",
        responder=world.responder_v2,
        chain=world.api_chain_v2,
        this_update=0.0,
        next_update=0.90,
        produced_at=0.0,
    )
    expired_current_outcome = call(east2, _request(
        handshake_id="hs-current-generation-expired",
        client_id="expired-current-client",
        listener_id=east2.listener_id,
        now=1.05,
        staple=expired_current,
    ))
    attack("current_generation_expired_response", expired_current_outcome)
    event(1.05, "expired-staple", east2.node_id,
          "G2/R2 response past nextUpdate is rejected without cache extension",
          expired_current_outcome)

    expired_replica_outcome = call(west2, _request(
        handshake_id="hs-expired-replica-handshake",
        client_id="stale-replica-client",
        listener_id=west2.listener_id,
        now=1.10,
        client_nonce="client-nonce-replica-9001",
        staple=expired_replica,
    ))
    attack("expired_cross_region_replica", expired_replica_outcome)
    event(1.10, "attack-replica", west2.node_id,
          "expired replica plus mismatched nonce cannot look fresh", expired_replica_outcome)

    cross_nonce_response = authority.issue_ocsp(
        response_id="OCSP-NONCE-CROSS-WIRING",
        responder=world.responder_v2,
        chain=world.api_chain_v2,
        this_update=0.0,
        next_update=30.0,
        produced_at=0.0,
        nonce="ocsp-nonce-response-a",
    )
    nonce_mismatch = call(east1, _request(
        handshake_id="hs-nonce-cross-wiring",
        client_id="normal-client-a",
        listener_id=east1.listener_id,
        now=1.20,
        client_nonce="client-nonce-b",
        staple=cross_nonce_response,
    ))
    attack("nonce_cache_cross_wiring", nonce_mismatch)
    event(1.20, "nonce-mismatch", east1.node_id,
          "normal client receives a response whose nonce belongs to another request",
          nonce_mismatch)

    matching_nonce_response = authority.issue_ocsp(
        response_id="OCSP-NONCE-MATCH-RETRY",
        responder=world.responder_v2,
        chain=world.api_chain_v2,
        this_update=1.21,
        next_update=40.0,
        produced_at=1.21,
        nonce="client-nonce-b",
    )
    nonce_retry = call(east1, _request(
        handshake_id="hs-nonce-matching-retry",
        client_id="normal-client-a",
        listener_id=east1.listener_id,
        now=1.21,
        client_nonce="client-nonce-b",
        staple=matching_nonce_response,
        new_session_id="sess-normal-client-a",
    ))
    event(1.21, "normal-success", east1.node_id,
          "failed mismatched attempt did not consume nonce; exact retry succeeds",
          nonce_retry)

    old_resume = call(north2, HandshakeInput(
        handshake_id="hs-old-session-resume",
        client_id="boot-client-edge-north-2",
        listener_id=north2.listener_id,
        sni=API_SNI,
        now=1.25,
        session_id="sess-boot-api-edge-north-2",
    ))
    attack("session_resume_after_revocation", old_resume)
    event(1.25, "session-resumption", north2.node_id,
          "old G1 session attempts resume and must run current revocation check",
          old_resume)

    old_full_retry = call(north2, _request(
        handshake_id="hs-old-node-full-retry",
        client_id="must-old-client",
        listener_id=north2.listener_id,
        now=1.26,
    ))
    attack("old_node_full_handshake_still_revoked", old_full_retry)
    event(1.26, "full-handshake-retry", north2.node_id,
          "resumption rejection forces full handshake; old chain still fails closed",
          old_full_retry)

    # A node whose staple fetch is missing must explicitly fail must-staple and
    # use the bounded validation queue; draining it repairs the next handshake.
    missing_listener = TlsListener(
        listener_id="api-missing@edge-east-1",
        sni=API_SNI,
        node_id="edge-east-1",
        region="east",
        authority=authority,
        control=control,
        clock=clock,
        limits=world and world.listeners["api@edge-east-1"].limits,
    )
    missing_listener.install_chain(world.api_chain_v2)
    missing_listener.install_responder(world.responder_v2)
    world.listeners[missing_listener.listener_id] = missing_listener
    missing_attack = call(missing_listener, _request(
        handshake_id="hs-missing-must-staple",
        client_id="must-missing-client",
        listener_id=missing_listener.listener_id,
        now=1.30,
        must_staple=True,
    ))
    attack("missing_must_staple", missing_attack)
    event(1.30, "missing-staple", missing_listener.node_id,
          "must-staple handshake without staple is explicitly rejected and queued",
          missing_attack)

    queued_responses = missing_listener.process_validation_queue(now=1.30)
    event(1.30, "validation-queue", missing_listener.node_id,
          f"waiting queue processed {len(queued_responses)} generation-matching OCSP result")
    missing_retry = call(missing_listener, _request(
        handshake_id="hs-missing-staple-retry",
        client_id="must-missing-client",
        listener_id=missing_listener.listener_id,
        now=1.31,
        must_staple=True,
        new_session_id="sess-missing-retry",
    ))
    event(1.31, "recovery", missing_listener.node_id,
          "queued validation result enables a fresh accepted handshake", missing_retry)

    normal_resume = call(east1, HandshakeInput(
        handshake_id="hs-normal-g2-resume",
        client_id="client-normal-east1",
        listener_id=east1.listener_id,
        sni=API_SNI,
        now=1.40,
        session_id="sess-normal-east1-001",
    ))
    event(1.40, "session-resumption", east1.node_id,
          "valid G2 session resumes after current revocation/fence checks", normal_resume)

    update_node("edge-west-2", 1.50)
    console_resume_round("t155", 1.55)

    update_node("edge-north-1", 2.00)
    console_round("t205", 2.05)
    console_round("t250", 2.50)

    # Last rolling upgrade lands at 2.70s, inside the 3s convergence budget.
    update_node("edge-north-2", 2.70)
    convergence_at = 2.70
    result.convergence_seconds = convergence_at - (control.rotation_started_at or 0.0)

    recovered_north2 = call(north2, _request(
        handshake_id="hs-convergence-retry-north2",
        client_id="must-old-client",
        listener_id=north2.listener_id,
        now=2.75,
        must_staple=True,
        new_session_id="sess-convergence-north2",
    ))
    event(2.75, "converged-success", north2.node_id,
          "previously failing late node now serves exact G2/R2 staple", recovered_north2)

    console_resume_round("t280", 2.80)
    console_round("t290", 2.90)

    # Final fleet-wide handshake batch after convergence.
    for node_id, node in world.nodes.items():
        final_cached = call(node.api, _request(
            handshake_id=f"hs-final-cached-{node_id}",
            client_id=f"final-client-{node_id}",
            listener_id=node.api.listener_id,
            now=2.90,
            must_staple=True,
            new_session_id=f"sess-final-cached-{node_id}",
        ))
        event(2.90, "final-batch", node_id, "cached G2/R2 handshake", final_cached)

        final_nonce = f"nonce-final-{node_id}"
        final_staple = authority.issue_ocsp(
            response_id=f"OCSP-FINAL-NONCE-{node_id}",
            responder=world.responder_v2,
            chain=world.api_chain_v2,
            this_update=2.90,
            next_update=60.0,
            produced_at=2.90,
            nonce=final_nonce,
        )
        final_nonce_outcome = call(node.api, _request(
            handshake_id=f"hs-final-nonce-{node_id}",
            client_id=f"final-nonce-client-{node_id}",
            listener_id=node.api.listener_id,
            now=2.90,
            client_nonce=final_nonce,
            staple=final_staple,
            new_session_id=f"sess-final-nonce-{node_id}",
        ))
        event(2.90, "final-batch", node_id, "nonce-bound G2/R2 handshake", final_nonce_outcome)

    result.legacy = replay_legacy_symptoms(seed=seed)
    result.memory_violations = world.memory_violations()

    # Independent invariant collection.
    for name, outcome in result.attacks.items():
        if outcome.accepted:
            result.invariant_errors.append(
                f"attack {name} was incorrectly accepted: {outcome.code.value}"
            )
    for outcome in result.outcomes:
        if outcome.accepted and outcome.code is not RejectCode.OK:
            result.invariant_errors.append(
                f"accepted outcome {outcome.handshake_id} has non-OK code {outcome.code.value}"
            )
        if outcome.accepted and outcome.mode.value == "full":
            listener = world.listeners.get(outcome.listener_id)
            if listener is not None and outcome.session_id:
                session = listener.sessions.get(outcome.session_id, now=outcome.at)
                if session is None:
                    result.invariant_errors.append(
                        f"accepted full handshake {outcome.handshake_id} did not create session"
                    )
    if result.convergence_seconds > 3.0:
        result.invariant_errors.append(
            f"convergence {result.convergence_seconds:.3f}s exceeds 3.0s"
        )
    if any(count == 0 for count in result.legacy.symptoms.values()):
        result.invariant_errors.append("legacy control did not reproduce every incident symptom")
    if result.memory_violations:
        result.invariant_errors.extend(result.memory_violations)
    if len(result.console_outcomes) < 30 or any(not item.accepted for item in result.console_outcomes):
        result.invariant_errors.append("unaffected console listeners did not remain fully available")

    return result


def run_chaos_suite(episodes: int = 80, seed: int = 81802) -> ChaosReport:
    rng = random.Random(seed)
    report = ChaosReport(episodes=episodes, passed=0, failed=0, max_recovery_seconds=0.0)

    for episode in range(episodes):
        world = build_incident_world(
            seed=seed + episode,
            nodes_per_region=1,
            limits=MemoryLimits.compact(),
        )
        clock = world.clock
        control = world.control
        authority = world.authority
        clock.set(0.0)
        control.start_cutover(
            [API_SNI], now=0.0, target_chain_epoch=2,
            target_responder_epoch=2, previous_responder_epoch=1,
        )
        listeners = world.api_listeners
        update_at = {
            listener.node_id: rng.uniform(0.20, 2.80) for listener in listeners
        }
        revoke_at = rng.uniform(0.10, 0.80)
        actions: list[tuple[float, int, str, object]] = [
            (revoke_at, 0, "revoke", None),
        ]
        for listener in listeners:
            actions.append((update_at[listener.node_id], 1, "update", listener))
        for index in range(18):
            actions.append((
                rng.uniform(0.0, 2.90),
                2,
                "handshake",
                (rng.choice(listeners), rng.randrange(5), index),
            ))
        actions.sort(key=lambda item: (item[0], item[1]))

        errors: list[str] = []
        for at, order, kind, payload in actions:
            clock.set(at)
            if kind == "revoke":
                authority.revoke("INT-OLD-001", now=at, reason="chaos-rotation")
                continue
            if kind == "update":
                listener = payload  # type: ignore[assignment]
                listener.install_cutover(
                    world.api_chain_v2, world.responder_v2, world.new_staple, now=at
                )
                continue
            listener, variant, index = payload  # type: ignore[misc]
            handshake_id = f"chaos-{episode}-{index}-{listener.node_id}"
            kwargs: dict[str, object] = {
                "handshake_id": handshake_id,
                "client_id": f"chaos-client-{episode}-{index}",
                "listener_id": listener.listener_id,
                "now": at,
                "must_staple": bool(rng.randrange(2)),
            }
            if variant == 0:
                pass
            elif variant == 1:
                kwargs["staple"] = world.old_staple
            elif variant == 2:
                kwargs["staple"] = world.new_staple
            elif variant == 3:
                kwargs["chain"] = world.api_chain_v1
                kwargs["staple"] = world.old_staple
            else:
                kwargs["chain"] = world.api_chain_v1
                kwargs["staple"] = world.new_staple
            if index % 4 == 0:
                kwargs["client_nonce"] = f"chaos-nonce-{episode}-{index}"
            outcome = listener.handle(_request(**kwargs))  # type: ignore[arg-type]
            if outcome.accepted and outcome.code is not RejectCode.OK:
                errors.append(f"accepted non-OK outcome {outcome.code.value}")

        final_at = max(update_at.values()) + 0.05
        report.max_recovery_seconds = max(report.max_recovery_seconds, max(update_at.values()))
        clock.set(final_at)
        for listener in listeners:
            outcome = listener.handle(_request(
                handshake_id=f"chaos-final-{episode}-{listener.node_id}",
                client_id=f"chaos-final-{episode}",
                listener_id=listener.listener_id,
                now=final_at,
                must_staple=True,
            ))
            if not outcome.accepted or outcome.chain_epoch != 2 or outcome.responder_epoch != 2:
                errors.append(
                    f"final convergence failed on {listener.node_id}: "
                    f"{outcome.code.value} accepted={outcome.accepted}"
                )
        violations = world.memory_violations()
        if violations:
            errors.extend(violations[:5])

        if errors:
            report.failed += 1
            report.failures.append({"episode": episode, "errors": errors[:5]})
        else:
            report.passed += 1

    return report
