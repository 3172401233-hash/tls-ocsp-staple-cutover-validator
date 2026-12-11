"""Unfenced legacy behavior replay used as a concrete negative control."""

from __future__ import annotations

from dataclasses import dataclass, field

from .crypto import verify_signature
from .factory import API_SNI, build_incident_world
from .model import HandshakeInput, OcspStatus


@dataclass
class LegacyVerdict:
    accepted: bool
    reason: str
    case: str
    details: dict[str, object] = field(default_factory=dict)


@dataclass
class LegacyReport:
    symptoms: dict[str, int]
    verdicts: list[LegacyVerdict]

    @property
    def unsafe_accepts(self) -> int:
        return sum(self.symptoms.values())


class NaiveCutoverProxy:
    """A simplified vulnerable proxy.

    It checks an OCSP signature but intentionally lacks generation fencing,
    current chain revocation, response-time ownership, strict nonce binding
    and resumption revocation.  Cache/replica receipt time is incorrectly used
    to extend an OCSP validity window.
    """

    def __init__(self, world) -> None:
        self.world = world
        self.nonce_aliases: dict[tuple[str, str], str] = {}

    def _naive_fresh(self, response, now: float, cache_received_at: float | None) -> bool:
        effective_next = response.next_update
        if cache_received_at is not None and cache_received_at > response.next_update:
            # Vulnerable behavior: a fresh replica/cache write is treated as
            # proof that the OCSP window was refreshed.
            effective_next = max(response.next_update, cache_received_at + 30.0)
        return response.this_update <= now <= effective_next

    def full_handshake(
        self,
        *,
        case: str,
        listener_id: str,
        client_id: str,
        now: float,
        chain,
        response,
        request_nonce: str | None = None,
        must_staple: bool = True,
        cache_received_at: float | None = None,
    ) -> LegacyVerdict:
        if response is None:
            if must_staple:
                return LegacyVerdict(
                    True,
                    "missing_staple_downgraded",
                    case,
                    {"action": "complete handshake without required staple"},
                )
            return LegacyVerdict(False, "no_staple", case)

        signature_ok = verify_signature(
            response.signing_dict(), response.signature, self.world.authority.secrets
        )
        if not signature_ok:
            return LegacyVerdict(False, "bad_signature", case)

        if request_nonce is not None:
            alias = self.nonce_aliases.get((listener_id, request_nonce))
            if alias is not None:
                return LegacyVerdict(
                    True,
                    "nonce_cache_alias_accepted",
                    case,
                    {"alias_response_id": alias, "response_nonce": response.nonce},
                )
            if response.nonce != request_nonce:
                return LegacyVerdict(False, "nonce_mismatch", case)

        if not self._naive_fresh(response, now, cache_received_at):
            return LegacyVerdict(False, "expired", case)
        if response.status is not OcspStatus.GOOD:
            return LegacyVerdict(False, f"ocsp_{response.status.value}", case)

        # The vulnerable proxy never checks chain epochs/digests, certificate
        # revocation, responder generation or delegated responder revocation.
        return LegacyVerdict(
            True,
            "accepted_without_generation_or_revocation_checks",
            case,
            {
                "chain_epoch": chain.epoch if chain is not None else None,
                "response_chain_epoch": response.chain_epoch,
                "responder_epoch": response.responder_epoch,
            },
        )

    def resume(self, *, case: str, listener_id: str, client_id: str,
               session_id: str, now: float) -> LegacyVerdict:
        listener = self.world.listeners[listener_id]
        session = listener.sessions.get(session_id, now=now)
        if session is None:
            return LegacyVerdict(False, "session_not_found", case)
        # Vulnerable resumption trusts the cached session and skips the current
        # certificate/OCSP revocation gate.
        return LegacyVerdict(
            True,
            "resumed_without_current_revocation_check",
            case,
            {
                "session_id": session_id,
                "chain_epoch": session.chain_epoch,
                "responder_epoch": session.responder_epoch,
            },
        )


def replay_legacy_symptoms(seed: int = 81802) -> LegacyReport:
    world = build_incident_world(seed=seed)
    proxy = NaiveCutoverProxy(world)
    authority = world.authority

    # The old intermediate is revoked before the late node is upgraded.
    authority.revoke("INT-OLD-001", now=0.20, reason="rotated_to_intermediate_v2")

    expired_replica_response = authority.issue_ocsp(
        response_id="OCSP-OLD-EXPIRED-REPLICA",
        responder=world.responder_v1,
        chain=world.api_chain_v1,
        status=OcspStatus.GOOD,
        this_update=-10.0,
        next_update=0.60,
        produced_at=-10.0,
        nonce="ocsp-nonce-old-expired",
    )
    cross_nonce_response = authority.issue_ocsp(
        response_id="OCSP-NEW-CROSS-NONCE",
        responder=world.responder_v2,
        chain=world.api_chain_v2,
        status=OcspStatus.GOOD,
        this_update=0.0,
        next_update=30.0,
        produced_at=0.0,
        nonce="ocsp-nonce-response-a",
    )
    proxy.nonce_aliases[("api@edge-west-2", "client-nonce-cross")] = cross_nonce_response.response_id

    verdicts: list[LegacyVerdict] = []
    symptoms = {
        "revoked_old_chain_accepted": 0,
        "new_response_old_chain_mismatch_accepted": 0,
        "expired_replica_response_refreshed": 0,
        "nonce_cross_wiring_accepted": 0,
        "revoked_session_resumed": 0,
        "missing_must_staple_accepted": 0,
    }

    verdicts.append(proxy.full_handshake(
        case="revoked-old-chain",
        listener_id="api@edge-north-2",
        client_id="must-old-client",
        now=0.35,
        chain=world.api_chain_v1,
        response=world.old_staple,
    ))
    symptoms["revoked_old_chain_accepted"] += int(verdicts[-1].accepted)

    verdicts.append(proxy.full_handshake(
        case="new-response-on-old-chain",
        listener_id="api@edge-west-1",
        client_id="mixed-generation-client",
        now=0.55,
        chain=world.api_chain_v1,
        response=world.new_staple,
    ))
    symptoms["new_response_old_chain_mismatch_accepted"] += int(verdicts[-1].accepted)

    verdicts.append(proxy.full_handshake(
        case="expired-cross-region-replica",
        listener_id="api@edge-west-2",
        client_id="stale-replica-client",
        now=1.10,
        chain=world.api_chain_v1,
        response=expired_replica_response,
        cache_received_at=0.80,
    ))
    symptoms["expired_replica_response_refreshed"] += int(verdicts[-1].accepted)

    verdicts.append(proxy.full_handshake(
        case="nonce-cache-cross-wiring",
        listener_id="api@edge-west-2",
        client_id="normal-client-a",
        now=1.20,
        chain=world.api_chain_v2,
        response=cross_nonce_response,
        request_nonce="client-nonce-cross",
    ))
    symptoms["nonce_cross_wiring_accepted"] += int(verdicts[-1].accepted)

    verdicts.append(proxy.resume(
        case="old-session-after-intermediate-revocation",
        listener_id="api@edge-north-2",
        client_id="boot-client-edge-north-2",
        session_id="sess-boot-api-edge-north-2",
        now=1.25,
    ))
    symptoms["revoked_session_resumed"] += int(verdicts[-1].accepted)

    verdicts.append(proxy.full_handshake(
        case="must-staple-missing",
        listener_id="api@edge-east-2",
        client_id="must-staple-missing-client",
        now=1.30,
        chain=world.api_chain_v2,
        response=None,
        must_staple=True,
    ))
    symptoms["missing_must_staple_accepted"] += int(verdicts[-1].accepted)

    return LegacyReport(symptoms=symptoms, verdicts=verdicts)
