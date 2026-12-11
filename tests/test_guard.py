import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from ocsp_cutover.bounded import MemoryLimits
from ocsp_cutover.crypto import sign_payload
from ocsp_cutover.factory import API_SNI, build_incident_world
from ocsp_cutover.guard import TlsListener
from ocsp_cutover.model import (
    HandshakeInput,
    HandshakeMode,
    OcspStatus,
    RejectCode,
    StapleEntry,
)


def build_listener(*, rotated: bool = False, limits: MemoryLimits | None = None):
    world = build_incident_world(seed=42, nodes_per_region=1, limits=limits)
    listener = world.api_listeners[0]
    if rotated:
        world.control.start_cutover(
            [API_SNI],
            now=0.0,
            target_chain_epoch=2,
            target_responder_epoch=2,
            previous_responder_epoch=1,
        )
        listener.install_cutover(
            world.api_chain_v2,
            world.responder_v2,
            world.new_staple,
            now=0.0,
        )
    return world, listener


def handshake(listener, handshake_id: str, **kwargs) -> HandshakeInput:
    defaults = {
        "handshake_id": handshake_id,
        "client_id": "test-client",
        "listener_id": listener.listener_id,
        "sni": listener.sni,
        "now": 0.0,
        "must_staple": True,
    }
    defaults.update(kwargs)
    return HandshakeInput(**defaults)


class GuardBindingTests(unittest.TestCase):
    def test_valid_g2_cached_staple_accepts_full_handshake(self) -> None:
        world, listener = build_listener(rotated=True)
        outcome = listener.handle(
            handshake(listener, "ok-g2", new_session_id="session-ok-g2")
        )

        self.assertTrue(outcome.accepted, outcome.as_dict())
        self.assertIs(outcome.code, RejectCode.OK)
        self.assertIs(outcome.mode, HandshakeMode.FULL)
        self.assertEqual((outcome.chain_epoch, outcome.responder_epoch), (2, 2))
        self.assertIsNotNone(listener.sessions.get("session-ok-g2", now=0.0))
        self.assertEqual(world.memory_violations(), [])

    def test_revoked_old_intermediate_blocks_old_staple(self) -> None:
        world, listener = build_listener()
        world.authority.revoke("INT-OLD-001", now=0.2, reason="test revocation")
        outcome = listener.handle(handshake(listener, "old-intermediate-revoked", now=0.35))

        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.INTERMEDIATE_REVOKED)
        self.assertTrue(outcome.full_handshake_required)

    def test_revoked_leaf_blocks_new_connection(self) -> None:
        world, listener = build_listener()
        world.authority.revoke("LEAF-OLD-001", now=0.2, reason="leaf compromise")
        outcome = listener.handle(handshake(listener, "old-leaf-revoked", now=0.35))

        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.LEAF_REVOKED)

    def test_chain_generation_mismatch_is_rejected_even_if_resigned(self) -> None:
        world, listener = build_listener(rotated=True)
        tampered = replace(world.new_staple, chain_epoch=99)
        signature = sign_payload(
            tampered.signing_dict(),
            tampered.signer_key_id,
            world.authority.secrets[tampered.signer_key_id],
        )
        tampered = replace(tampered, signature=signature)

        outcome = listener.handle(
            handshake(listener, "chain-generation-mismatch", staple_override=tampered)
        )

        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.CHAIN_GENERATION_MISMATCH)

    def test_responder_generation_mismatch_is_rejected(self) -> None:
        world, listener = build_listener()
        listener.install_responder(world.responder_v2)

        outcome = listener.handle(
            handshake(listener, "responder-generation-mismatch", staple_override=world.old_staple)
        )

        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.RESPONDER_GENERATION_MISMATCH)

    def test_expired_response_uses_its_own_next_update(self) -> None:
        world, listener = build_listener(rotated=True)
        expired = world.authority.issue_ocsp(
            response_id="ocsp-expired-test",
            responder=world.responder_v2,
            chain=world.api_chain_v2,
            this_update=-10.0,
            next_update=-1.0,
            produced_at=-10.0,
        )
        outcome = listener.handle(
            handshake(listener, "expired-ocsp", now=0.0, staple_override=expired)
        )

        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.OCSP_EXPIRED)

    def test_revoked_ocsp_status_is_not_good_staple(self) -> None:
        world, listener = build_listener(rotated=True)
        revoked = world.authority.issue_ocsp(
            response_id="ocsp-revoked-test",
            responder=world.responder_v2,
            chain=world.api_chain_v2,
            status=OcspStatus.REVOKED,
            this_update=0.0,
            next_update=30.0,
            produced_at=0.0,
            revocation_serial="LEAF-NEW-002",
        )
        outcome = listener.handle(
            handshake(listener, "ocsp-revoked-status", staple_override=revoked)
        )

        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.OCSP_REVOKED)

    def test_nonce_mismatch_does_not_consume_nonce_and_replay_is_blocked(self) -> None:
        world, listener = build_listener(rotated=True)
        nonce = "client-nonce-unit-001"
        mismatched_response = world.authority.issue_ocsp(
            response_id="ocsp-nonce-other",
            responder=world.responder_v2,
            chain=world.api_chain_v2,
            this_update=0.0,
            next_update=30.0,
            produced_at=0.0,
            nonce="response-nonce-other",
        )
        mismatch = listener.handle(
            handshake(
                listener,
                "nonce-mismatch",
                client_nonce=nonce,
                staple_override=mismatched_response,
            )
        )
        self.assertFalse(mismatch.accepted)
        self.assertIs(mismatch.code, RejectCode.NONCE_MISMATCH)

        matching_response = world.authority.issue_ocsp(
            response_id="ocsp-nonce-match",
            responder=world.responder_v2,
            chain=world.api_chain_v2,
            this_update=0.0,
            next_update=30.0,
            produced_at=0.0,
            nonce=nonce,
        )
        first = listener.handle(
            handshake(
                listener,
                "nonce-first",
                client_nonce=nonce,
                staple_override=matching_response,
                new_session_id="session-nonce-first",
            )
        )
        self.assertTrue(first.accepted, first.as_dict())

        replay = listener.handle(
            handshake(
                listener,
                "nonce-replay",
                client_nonce=nonce,
                staple_override=matching_response,
            )
        )
        self.assertFalse(replay.accepted)
        self.assertIs(replay.code, RejectCode.NONCE_REPLAY)

    def test_missing_must_staple_fails_and_queue_repair_recovers(self) -> None:
        world, _ = build_listener()
        empty_listener = TlsListener(
            listener_id="api-empty@test-node",
            sni=API_SNI,
            node_id="test-node",
            region="test",
            authority=world.authority,
            control=world.control,
            clock=world.clock,
            limits=MemoryLimits(),
        )
        empty_listener.install_chain(world.api_chain_v2)
        empty_listener.install_responder(world.responder_v2)

        missing = empty_listener.handle(
            handshake(empty_listener, "missing-staple", now=1.0)
        )
        self.assertFalse(missing.accepted)
        self.assertIs(missing.code, RejectCode.MISSING_STAPLE)
        self.assertIsNotNone(missing.queued_job_id)
        self.assertEqual(len(empty_listener.validation_queue), 1)

        processed = empty_listener.process_validation_queue(now=1.0)
        self.assertEqual(len(processed), 1)

        retry = empty_listener.handle(
            handshake(
                empty_listener,
                "missing-staple-retry",
                now=1.01,
                new_session_id="session-queue-repaired",
            )
        )
        self.assertTrue(retry.accepted, retry.as_dict())

    def test_session_resumption_performs_current_revocation_check(self) -> None:
        world, listener = build_listener()
        world.authority.revoke("INT-OLD-001", now=0.2)
        outcome = listener.handle(
            HandshakeInput(
                handshake_id="resume-revoked",
                client_id="boot-client-edge-east-1",
                listener_id=listener.listener_id,
                sni=listener.sni,
                now=1.0,
                session_id="sess-boot-api-edge-east-1",
            )
        )
        self.assertFalse(outcome.accepted)
        self.assertIs(outcome.code, RejectCode.SESSION_REVOCATION)
        self.assertTrue(outcome.full_handshake_required)

    def test_valid_g2_session_can_resume_after_current_checks(self) -> None:
        world, listener = build_listener(rotated=True)
        full = listener.handle(
            handshake(listener, "full-before-resume", now=0.2, new_session_id="session-resume-ok")
        )
        self.assertTrue(full.accepted, full.as_dict())

        resumed = listener.handle(
            HandshakeInput(
                handshake_id="resume-ok",
                client_id="test-client",
                listener_id=listener.listener_id,
                sni=listener.sni,
                now=0.3,
                session_id="session-resume-ok",
            )
        )
        self.assertTrue(resumed.accepted, resumed.as_dict())
        self.assertIs(resumed.mode, HandshakeMode.RESUMED)
        self.assertEqual((resumed.chain_epoch, resumed.responder_epoch), (2, 2))

    def test_expired_session_is_rejected(self) -> None:
        world, _ = build_listener()
        short_session_listener = TlsListener(
            listener_id="api-short-session@test-node",
            sni=API_SNI,
            node_id="test-node",
            region="test",
            authority=world.authority,
            control=world.control,
            clock=world.clock,
            limits=MemoryLimits(),
            session_ttl_seconds=1.0,
        )
        short_session_listener.install_chain(world.api_chain_v2)
        short_session_listener.install_responder(world.responder_v2)
        short_session_listener.store_staple(
            StapleEntry(
                response=world.new_staple,
                cached_at=0.0,
                source_node="test",
                region="test",
            )
        )
        full = short_session_listener.handle(
            handshake(short_session_listener, "short-full", now=0.0, new_session_id="short-session")
        )
        self.assertTrue(full.accepted, full.as_dict())

        expired = short_session_listener.handle(
            HandshakeInput(
                handshake_id="short-resume-expired",
                client_id="test-client",
                listener_id=short_session_listener.listener_id,
                sni=API_SNI,
                now=2.0,
                session_id="short-session",
            )
        )
        self.assertFalse(expired.accepted)
        self.assertIs(expired.code, RejectCode.SESSION_EXPIRED)

    def test_resume_cannot_reuse_expired_matching_generation_staple(self) -> None:
        world, listener = build_listener(rotated=True)
        full = listener.handle(
            handshake(listener, "full-before-stale-staple", now=0.2,
                      new_session_id="session-stale-staple")
        )
        self.assertTrue(full.accepted, full.as_dict())

        expired = world.authority.issue_ocsp(
            response_id="ocsp-resume-expired",
            responder=world.responder_v2,
            chain=world.api_chain_v2,
            this_update=-10.0,
            next_update=0.9,
            produced_at=-10.0,
        )
        listener.store_staple(StapleEntry(
            response=expired,
            cached_at=1.0,
            source_node=listener.node_id,
            region=listener.region,
        ))

        resumed = listener.handle(HandshakeInput(
            handshake_id="resume-with-expired-staple",
            client_id="test-client",
            listener_id=listener.listener_id,
            sni=listener.sni,
            now=1.0,
            session_id="session-stale-staple",
        ))
        self.assertFalse(resumed.accepted)
        self.assertIs(resumed.code, RejectCode.OCSP_EXPIRED)
        self.assertTrue(resumed.full_handshake_required)

    def test_rejected_handshake_does_not_create_session(self) -> None:
        world, listener = build_listener()
        world.authority.revoke("INT-OLD-001", now=0.2)
        outcome = listener.handle(
            handshake(listener, "no-session-on-failure", now=0.3, new_session_id="must-not-exist")
        )
        self.assertFalse(outcome.accepted)
        self.assertIsNone(listener.sessions.get("must-not-exist", now=0.3))

    def test_concurrent_handshakes_remain_safe_and_bounded(self) -> None:
        world, listener = build_listener(rotated=True, limits=MemoryLimits.compact())

        def one(index: int) -> bool:
            outcome = listener.handle(
                handshake(
                    listener,
                    f"concurrent-{index}",
                    client_id=f"concurrent-client-{index % 16}",
                    new_session_id=f"concurrent-session-{index}",
                )
            )
            return outcome.accepted

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(one, range(64)))

        self.assertEqual(len(results), 64)
        self.assertTrue(all(results))
        self.assertEqual(world.memory_violations(), [])


if __name__ == "__main__":
    unittest.main()
