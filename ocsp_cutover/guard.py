"""Per-listener fail-closed OCSP stapling and session resumption guard."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from .bounded import BoundedLRU, BoundedQueue, MemoryLimits, QueueFull
from .model import (
    HandshakeInput,
    HandshakeMode,
    HandshakeOutcome,
    NonceRecord,
    OcspResult,
    OcspStatus,
    RejectCode,
    ResponderGeneration,
    SessionRecord,
    StapleEntry,
    ValidationJob,
    reject_message,
)
from .pki import CutoverControl, PkiAuthority

_SEVERITY = {
    RejectCode.LEAF_REVOKED: 100,
    RejectCode.INTERMEDIATE_REVOKED: 100,
    RejectCode.RESPONDER_CERT_REVOKED: 96,
    RejectCode.OCSP_REVOKED: 92,
    RejectCode.CHAIN_SIGNATURE_INVALID: 90,
    RejectCode.OCSP_SIGNATURE_INVALID: 90,
    RejectCode.RESPONDER_UNTRUSTED: 88,
    RejectCode.CHAIN_DIGEST_MISMATCH: 86,
    RejectCode.CHAIN_GENERATION_MISMATCH: 85,
    RejectCode.RESPONDER_GENERATION_MISMATCH: 84,
    RejectCode.RESPONDER_SUPERSEDED: 83,
    RejectCode.LEAF_SERIAL_MISMATCH: 82,
    RejectCode.ISSUER_BINDING_MISMATCH: 82,
    RejectCode.OCSP_EXPIRED: 80,
    RejectCode.OCSP_NOT_YET_VALID: 78,
    RejectCode.OCSP_UNKNOWN: 76,
    RejectCode.NONCE_MISMATCH: 74,
    RejectCode.NONCE_REPLAY: 75,
    RejectCode.CHAIN_EXPIRED: 72,
    RejectCode.MISSING_STAPLE: 70,
    RejectCode.VALIDATION_QUEUE_FULL: 69,
}


def primary_code(codes: list[RejectCode] | tuple[RejectCode, ...],
                 fallback: RejectCode = RejectCode.INTERNAL_VALIDATION_ERROR) -> RejectCode:
    if not codes:
        return fallback
    return sorted(codes, key=lambda code: (-_SEVERITY.get(code, 0), code.value))[0]


class TlsListener:
    """One TLS service listener on one regional edge node."""

    def __init__(
        self,
        *,
        listener_id: str,
        sni: str,
        node_id: str,
        region: str,
        authority: PkiAuthority,
        control: CutoverControl,
        clock: Callable[[], float],
        limits: MemoryLimits | None = None,
        session_ttl_seconds: float = 3600.0,
        nonce_ttl_seconds: float = 300.0,
    ) -> None:
        self.listener_id = listener_id
        self.sni = sni
        self.node_id = node_id
        self.region = region
        self.authority = authority
        self.control = control
        self.clock = clock
        self.limits = limits or MemoryLimits()
        self.session_ttl_seconds = session_ttl_seconds
        self.nonce_ttl_seconds = nonce_ttl_seconds

        self.chains = BoundedLRU(
            f"certificate-chain:{listener_id}",
            self.limits.chain_entries,
            self.limits.chain_bytes,
            clock=clock,
        )
        self.responders = BoundedLRU(
            f"responder-generation:{listener_id}",
            self.limits.chain_entries,
            self.limits.chain_bytes,
            clock=clock,
        )
        self.staples = BoundedLRU(
            f"ocsp-staple:{listener_id}",
            self.limits.staple_entries,
            self.limits.staple_bytes,
            clock=clock,
        )
        self.nonces = BoundedLRU(
            f"ocsp-nonce:{listener_id}",
            self.limits.nonce_entries,
            self.limits.nonce_bytes,
            ttl_seconds=nonce_ttl_seconds,
            clock=clock,
        )
        self.sessions = BoundedLRU(
            f"tls-session:{listener_id}",
            self.limits.session_entries,
            self.limits.session_bytes,
            clock=clock,
        )
        self.validation_queue = BoundedQueue(
            f"waiting-validation:{listener_id}",
            self.limits.queue_entries,
            self.limits.queue_bytes,
        )
        self.active_chain_epoch: int | None = None
        self.active_responder: ResponderGeneration | None = None
        self.metrics: dict[str, int] = {
            "handshakes": 0,
            "full_accepted": 0,
            "resumed_accepted": 0,
            "rejected": 0,
            "missing_staple": 0,
            "validation_jobs_queued": 0,
            "validation_queue_full": 0,
            "validation_jobs_processed": 0,
            "nonce_replays": 0,
            "session_revocations_rejected": 0,
            "fallback_full_required": 0,
        }
        self._lock = threading.RLock()

    def _increment(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self.metrics[key] = self.metrics.get(key, 0) + amount

    def metrics_snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self.metrics)

    def memory_report(self) -> dict[str, dict[str, int | str]]:
        return {
            "staple": self.staples.stats().as_dict(),
            "nonce": self.nonces.stats().as_dict(),
            "certificate_chain": self.chains.stats().as_dict(),
            "session": self.sessions.stats().as_dict(),
            "waiting_validation_queue": self.validation_queue.stats().as_dict(),
            "responder_generation": self.responders.stats().as_dict(),
        }

    def install_chain(self, chain: Any, *, activate: bool = True) -> None:
        self.chains.put(f"chain:{chain.epoch}", chain)
        if activate:
            self.active_chain_epoch = chain.epoch

    def activate_chain(self, epoch: int) -> None:
        if self.chains.get(f"chain:{epoch}") is None:
            raise KeyError(f"chain generation {epoch} is not installed on {self.listener_id}")
        self.active_chain_epoch = epoch

    def install_responder(self, responder: ResponderGeneration, *, activate: bool = True) -> None:
        self.responders.put(f"responder:{responder.epoch}", responder)
        if activate:
            self.active_responder = responder

    def store_staple(self, entry: StapleEntry) -> None:
        self.staples.put(entry.response.cache_key(), entry, now=entry.cached_at)

    def install_cutover(
        self,
        chain: Any,
        responder: ResponderGeneration,
        staple: OcspResult | None = None,
        *,
        now: float,
        source_node: str | None = None,
        region: str | None = None,
    ) -> int:
        self.install_chain(chain)
        self.install_responder(responder)
        if staple is not None:
            self.store_staple(
                StapleEntry(
                    response=staple,
                    cached_at=now,
                    source_node=source_node or self.node_id,
                    region=region or self.region,
                    replica_version=1,
                )
            )
        removed = self.sessions.delete_if(
            lambda _key, session: (
                session.chain_epoch != chain.epoch
                or session.responder_epoch != responder.epoch
            )
        )
        return removed

    def _staple_cache_key(self, chain: Any, responder_epoch: int) -> str:
        return ":".join(
            (
                "ocsp",
                str(chain.epoch),
                chain.digest[:16],
                str(responder_epoch),
                chain.leaf.serial,
            )
        )

    def queue_validation(
        self,
        request: HandshakeInput,
        chain: Any,
        responder_epoch: int,
        now: float,
        *,
        ttl_seconds: float = 1.0,
    ) -> str | None:
        job_id = f"validation-job:{request.handshake_id}"
        job = ValidationJob(
            job_id=job_id,
            handshake_id=request.handshake_id,
            listener_id=self.listener_id,
            client_id=request.client_id,
            chain_epoch=chain.epoch,
            responder_epoch=responder_epoch,
            leaf_serial=chain.leaf.serial,
            created_at=now,
            deadline=now + ttl_seconds,
            must_staple=request.must_staple,
        )
        try:
            self.validation_queue.put_nowait(job)
        except QueueFull:
            self._increment("validation_queue_full")
            return None
        self._increment("validation_jobs_queued")
        return job_id

    def process_validation_queue(self, now: float | None = None) -> list[OcspResult]:
        now = self.clock() if now is None else now
        produced: list[OcspResult] = []
        while True:
            job = self.validation_queue.get_nowait()
            if job is None:
                break
            chain = self.authority.get_chain(self.sni, job.chain_epoch)
            responder = self.authority.get_responder(self.active_responder.responder_id if self.active_responder else "ocsp-default", job.responder_epoch)
            if chain is None or responder is None:
                continue
            response = self.authority.issue_ocsp(
                response_id=f"ocsp-queue-{job.job_id}",
                responder=responder,
                chain=chain,
                this_update=now,
                next_update=now + 30.0,
                produced_at=now,
            )
            self.store_staple(
                StapleEntry(
                    response=response,
                    cached_at=now,
                    source_node=self.node_id,
                    region=self.region,
                )
            )
            produced.append(response)
            self._increment("validation_jobs_processed")
        return produced

    def handle(self, request: HandshakeInput) -> HandshakeOutcome:
        with self._lock:
            self._increment("handshakes")
            try:
                if request.listener_id != self.listener_id or request.sni != self.sni:
                    return self._reject(
                        request,
                        RejectCode.SESSION_BINDING_MISMATCH,
                        ("request listener/SNI does not match this listener",),
                    )
                if request.session_id is not None:
                    return self._resume(request)
                return self._full_handshake(request)
            except MemoryError:
                raise
            except Exception as exc:  # fail closed on unexpected validation faults
                return self._reject(
                    request,
                    RejectCode.INTERNAL_VALIDATION_ERROR,
                    (f"{type(exc).__name__}: {exc}",),
                    full_handshake_required=True,
                )

    def _full_handshake(self, request: HandshakeInput) -> HandshakeOutcome:
        now = request.now
        chain = request.chain_override
        if chain is None and self.active_chain_epoch is not None:
            chain = self.chains.get(f"chain:{self.active_chain_epoch}", now=now)
        if chain is None:
            return self._reject(
                request,
                RejectCode.NO_ACTIVE_CHAIN,
                ("listener has no installed certificate chain",),
                full_handshake_required=True,
            )

        response = request.staple_override
        queued_job_id: str | None = None
        if response is None:
            if self.active_responder is None:
                return self._reject(
                    request,
                    RejectCode.RESPONDER_GENERATION_MISMATCH,
                    ("listener has no active OCSP responder generation",),
                    chain=chain,
                    full_handshake_required=True,
                )
            cache_key = self._staple_cache_key(chain, self.active_responder.epoch)
            entry = self.staples.get(cache_key, now=now)
            response = entry.response if entry is not None else None

        if response is None:
            responder_epoch = self.active_responder.epoch if self.active_responder else 0
            queued_job_id = self.queue_validation(request, chain, responder_epoch, now)
            if queued_job_id is None:
                code = RejectCode.VALIDATION_QUEUE_FULL
                message_errors = ("waiting validation queue is full; backpressure rejects handshake",)
            else:
                code = RejectCode.MISSING_STAPLE
                message_errors = (
                    "no generation-matching OCSP staple is available; validation job queued",
                )
            self._increment("missing_staple")
            return self._reject(
                request,
                code,
                message_errors,
                chain=chain,
                queued_job_id=queued_job_id,
            )

        code, errors = self._evaluate_staple(request, chain, response, now)
        if code is not RejectCode.OK:
            if code is RejectCode.NONCE_REPLAY:
                self._increment("nonce_replays")
            return self._reject(
                request,
                code,
                errors,
                chain=chain,
                response=response,
                full_handshake_required=True,
            )

        session_id = request.new_session_id or f"sess-{request.handshake_id}"
        session = SessionRecord(
            session_id=session_id,
            client_id=request.client_id,
            listener_id=self.listener_id,
            sni=self.sni,
            created_at=now,
            expires_at=now + self.session_ttl_seconds,
            chain_epoch=chain.epoch,
            chain_digest=chain.digest,
            responder_epoch=response.responder_epoch,
            response_id=response.response_id,
            leaf_serial=chain.leaf.serial,
            must_staple=request.must_staple,
        )
        self.sessions.put(session_id, session, now=now)
        self._increment("full_accepted")
        return HandshakeOutcome(
            accepted=True,
            mode=HandshakeMode.FULL,
            code=RejectCode.OK,
            message="chain, responder generation, OCSP validity and nonce binding all match",
            handshake_id=request.handshake_id,
            listener_id=self.listener_id,
            node_id=self.node_id,
            at=now,
            chain_epoch=chain.epoch,
            chain_digest=chain.digest,
            responder_epoch=response.responder_epoch,
            response_id=response.response_id,
            session_id=session_id,
        )

    def _resume(self, request: HandshakeInput) -> HandshakeOutcome:
        now = request.now
        session_id = request.session_id or ""
        session = self.sessions.get(session_id, now=now)
        if session is None:
            return self._reject(
                request,
                RejectCode.SESSION_NOT_FOUND,
                (f"session {session_id} is absent or evicted",),
                full_handshake_required=True,
            )
        if session.expires_at <= now:
            self.sessions.delete(session_id)
            return self._reject(
                request,
                RejectCode.SESSION_EXPIRED,
                (f"session expired at {session.expires_at}",),
                session_id=session_id,
                full_handshake_required=True,
            )
        if session.listener_id != self.listener_id or session.sni != self.sni:
            return self._reject(
                request,
                RejectCode.SESSION_BINDING_MISMATCH,
                ("session belongs to another listener/SNI",),
                session_id=session_id,
                full_handshake_required=True,
            )
        if session.client_id != request.client_id:
            return self._reject(
                request,
                RejectCode.SESSION_CLIENT_MISMATCH,
                ("session client identity differs from ClientHello",),
                session_id=session_id,
                full_handshake_required=True,
            )

        chain = self.authority.get_chain(self.sni, session.chain_epoch)
        if chain is None:
            chain = self.chains.get(f"chain:{session.chain_epoch}", now=now)
        if chain is None or chain.digest != session.chain_digest:
            return self._reject(
                request,
                RejectCode.SESSION_BINDING_MISMATCH,
                ("session chain generation/digest cannot be resolved",),
                session_id=session_id,
                chain_epoch=session.chain_epoch,
                full_handshake_required=True,
            )

        chain_check = self.authority.verify_chain(chain, now)
        if not chain_check.valid:
            self._increment("session_revocations_rejected")
            self._increment("fallback_full_required")
            detail = tuple(f"{code.value}: {message}" for code, message in zip(chain_check.codes, chain_check.errors))
            return self._reject(
                request,
                RejectCode.SESSION_REVOCATION,
                detail or ("current certificate revocation check failed",),
                chain=chain,
                session_id=session_id,
                full_handshake_required=True,
            )

        target_chain, target_responder = self.control.target_tuple(self.sni)
        if target_chain is not None and session.chain_epoch != target_chain:
            self._increment("fallback_full_required")
            return self._reject(
                request,
                RejectCode.SESSION_GENERATION_SUPERSEDED,
                (
                    f"session chain epoch {session.chain_epoch} != target {target_chain}",
                ),
                chain=chain,
                session_id=session_id,
                full_handshake_required=True,
            )
        if self.control.is_responder_retired(self.sni, session.responder_epoch):
            self._increment("fallback_full_required")
            return self._reject(
                request,
                RejectCode.SESSION_GENERATION_SUPERSEDED,
                (
                    f"session responder epoch {session.responder_epoch} is retired",
                ),
                chain=chain,
                session_id=session_id,
                full_handshake_required=True,
            )
        if target_responder is not None and session.responder_epoch != target_responder:
            return self._reject(
                request,
                RejectCode.SESSION_GENERATION_SUPERSEDED,
                (
                    f"session responder epoch {session.responder_epoch} != target {target_responder}",
                ),
                chain=chain,
                session_id=session_id,
                full_handshake_required=True,
            )

        cache_key = self._staple_cache_key(chain, session.responder_epoch)
        staple_entry = self.staples.get(cache_key, now=now)
        if staple_entry is None:
            return self._reject(
                request,
                RejectCode.MISSING_STAPLE,
                (
                    "resumed session has no current OCSP staple bound to its exact "
                    "chain/responder tuple",
                ),
                chain=chain,
                session_id=session_id,
                full_handshake_required=True,
            )
        ocsp_code, ocsp_errors = self._evaluate_staple(
            request, chain, staple_entry.response, now
        )
        if ocsp_code is not RejectCode.OK:
            self._increment("session_revocations_rejected")
            self._increment("fallback_full_required")
            return self._reject(
                request,
                ocsp_code,
                ocsp_errors,
                chain=chain,
                response=staple_entry.response,
                session_id=session_id,
                full_handshake_required=True,
            )

        self._increment("resumed_accepted")
        return HandshakeOutcome(
            accepted=True,
            mode=HandshakeMode.RESUMED,
            code=RejectCode.OK,
            message="session resumed only after current chain/revocation and generation fence checks",
            handshake_id=request.handshake_id,
            listener_id=self.listener_id,
            node_id=self.node_id,
            at=now,
            chain_epoch=session.chain_epoch,
            chain_digest=session.chain_digest,
            responder_epoch=session.responder_epoch,
            response_id=staple_entry.response.response_id,
            session_id=session.session_id,
        )

    def _evaluate_staple(
        self,
        request: HandshakeInput,
        chain: Any,
        response: OcspResult,
        now: float,
    ) -> tuple[RejectCode, tuple[str, ...]]:
        codes: list[RejectCode] = []
        errors: list[str] = []

        chain_check = self.authority.verify_chain(chain, now)
        if not chain_check.valid:
            codes.extend(chain_check.codes)
            errors.extend(chain_check.errors)

        if response.chain_epoch != chain.epoch:
            codes.append(RejectCode.CHAIN_GENERATION_MISMATCH)
            errors.append(
                f"OCSP chain epoch {response.chain_epoch} != presented chain epoch {chain.epoch}"
            )
        if response.chain_digest != chain.digest:
            codes.append(RejectCode.CHAIN_DIGEST_MISMATCH)
            errors.append("OCSP chain digest does not match presented chain digest")
        if response.leaf_serial != chain.leaf.serial:
            codes.append(RejectCode.LEAF_SERIAL_MISMATCH)
            errors.append(
                f"OCSP leaf {response.leaf_serial} != chain leaf {chain.leaf.serial}"
            )
        if response.issuer_key_id != chain.intermediate.key_id:
            codes.append(RejectCode.ISSUER_BINDING_MISMATCH)
            errors.append("OCSP issuer key binding does not match chain intermediate")

        active_responder = self.active_responder
        if (
            active_responder is None
            or response.responder_id != active_responder.responder_id
            or response.responder_epoch != active_responder.epoch
        ):
            codes.append(RejectCode.RESPONDER_GENERATION_MISMATCH)
            active_description = (
                f"{active_responder.responder_id}#{active_responder.epoch}"
                if active_responder is not None
                else "none"
            )
            errors.append(
                f"OCSP responder {response.responder_id}#{response.responder_epoch} "
                f"!= listener active {active_description}"
            )
        elif self.control.is_responder_retired(self.sni, response.responder_epoch):
            codes.append(RejectCode.RESPONDER_SUPERSEDED)
            errors.append(f"responder epoch {response.responder_epoch} is retired by cutover fence")

        ocsp_check = self.authority.verify_ocsp_cryptographic(response, chain, now)
        if not ocsp_check.valid:
            for code in ocsp_check.codes:
                if code not in codes:
                    codes.append(code)
            errors.extend(ocsp_check.errors)

        if now < response.this_update:
            codes.append(RejectCode.OCSP_NOT_YET_VALID)
            errors.append(f"now {now} < thisUpdate {response.this_update}")
        if now > response.next_update:
            codes.append(RejectCode.OCSP_EXPIRED)
            errors.append(
                f"now {now} > nextUpdate {response.next_update}; cache receipt/replica time cannot extend it"
            )
        if response.status is OcspStatus.REVOKED:
            codes.append(RejectCode.OCSP_REVOKED)
            errors.append(f"OCSP status revoked for {response.revocation_serial or response.leaf_serial}")
        elif response.status is OcspStatus.UNKNOWN:
            codes.append(RejectCode.OCSP_UNKNOWN)
            errors.append("OCSP status unknown is not a valid good staple")

        if request.client_nonce is not None and response.nonce != request.client_nonce:
            codes.append(RejectCode.NONCE_MISMATCH)
            errors.append(
                f"client nonce {request.client_nonce!r} != OCSP nonce {response.nonce!r}"
            )
        if request.client_nonce is None and response.nonce is not None:
            codes.append(RejectCode.NONCE_MISMATCH)
            errors.append("OCSP response carries a nonce but ClientHello has no matching nonce")

        if codes:
            return primary_code(codes), tuple(errors)

        if request.client_nonce is not None:
            existing = self.nonces.get(request.client_nonce, now=now)
            if existing is not None and existing.consumed_at is not None:
                return RejectCode.NONCE_REPLAY, (
                    f"nonce {request.client_nonce} was consumed at {existing.consumed_at}",
                )
            record = NonceRecord(
                nonce=request.client_nonce,
                response_id=response.response_id,
                binding_key=":".join(str(part) for part in response.binding_key()),
                created_at=now,
                expires_at=now + self.nonce_ttl_seconds,
                consumed_at=now,
            )
            self.nonces.put(request.client_nonce, record, now=now)

        return RejectCode.OK, ()

    def _reject(
        self,
        request: HandshakeInput,
        code: RejectCode,
        errors: tuple[str, ...] | list[str] = (),
        *,
        chain: Any | None = None,
        response: OcspResult | None = None,
        session_id: str | None = None,
        queued_job_id: str | None = None,
        full_handshake_required: bool = False,
    ) -> HandshakeOutcome:
        self._increment("rejected")
        self._increment(f"reject_{code.value}")
        return HandshakeOutcome(
            accepted=False,
            mode=HandshakeMode.REJECTED,
            code=code,
            message=reject_message(code),
            handshake_id=request.handshake_id,
            listener_id=self.listener_id,
            node_id=self.node_id,
            at=request.now,
            chain_epoch=chain.epoch if chain is not None else None,
            chain_digest=chain.digest if chain is not None else None,
            responder_epoch=response.responder_epoch if response is not None else None,
            response_id=response.response_id if response is not None else None,
            session_id=session_id or request.session_id,
            errors=tuple(errors),
            queued_job_id=queued_job_id,
            full_handshake_required=full_handshake_required,
        )
