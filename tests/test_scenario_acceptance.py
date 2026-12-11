import unittest

from ocsp_cutover.acceptance import main, run_acceptance
from ocsp_cutover.model import RejectCode
from ocsp_cutover.scenario import run_chaos_suite, run_incident


class IncidentScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.incident = run_incident(seed=81802)

    def test_compound_incident_passes_all_invariants(self) -> None:
        result = self.incident
        self.assertTrue(result.passed, result.invariant_errors)
        self.assertEqual(result.invariant_errors, [])
        self.assertLessEqual(result.convergence_seconds, 3.0)
        self.assertEqual(result.memory_violations, [])

    def test_required_attack_cases_are_explicit_rejections(self) -> None:
        attacks = self.incident.attacks
        expected_exact = {
            "old_staple_after_intermediate_revocation": RejectCode.INTERMEDIATE_REVOKED,
            "current_generation_expired_response": RejectCode.OCSP_EXPIRED,
            "nonce_cache_cross_wiring": RejectCode.NONCE_MISMATCH,
            "session_resume_after_revocation": RejectCode.SESSION_REVOCATION,
            "missing_must_staple": RejectCode.MISSING_STAPLE,
        }
        for name, code in expected_exact.items():
            outcome = attacks[name]
            self.assertFalse(outcome.accepted, name)
            self.assertIs(outcome.code, code, (name, outcome.code, outcome.errors))

        for name, outcome in attacks.items():
            self.assertFalse(outcome.accepted, name)
            self.assertIsNot(outcome.code, RejectCode.OK)

    def test_legacy_control_reproduces_every_symptom(self) -> None:
        symptoms = self.incident.legacy.symptoms
        self.assertEqual(
            set(symptoms),
            {
                "revoked_old_chain_accepted",
                "new_response_old_chain_mismatch_accepted",
                "expired_replica_response_refreshed",
                "nonce_cross_wiring_accepted",
                "revoked_session_resumed",
                "missing_must_staple_accepted",
            },
        )
        self.assertTrue(all(count > 0 for count in symptoms.values()))

    def test_unaffected_console_listeners_remain_available(self) -> None:
        console = self.incident.console_outcomes
        self.assertGreaterEqual(len(console), 30)
        self.assertTrue(all(outcome.accepted for outcome in console))

    def test_final_fleet_uses_generation_two_tuple(self) -> None:
        for node_id in self.incident.world.nodes:
            cached = next(
                outcome
                for outcome in self.incident.outcomes
                if outcome.handshake_id == f"hs-final-cached-{node_id}"
            )
            nonce = next(
                outcome
                for outcome in self.incident.outcomes
                if outcome.handshake_id == f"hs-final-nonce-{node_id}"
            )
            self.assertTrue(cached.accepted)
            self.assertTrue(nonce.accepted)
            self.assertEqual((cached.chain_epoch, cached.responder_epoch), (2, 2))
            self.assertEqual((nonce.chain_epoch, nonce.responder_epoch), (2, 2))


class ChaosAndAcceptanceTests(unittest.TestCase):
    def test_small_chaos_suite_converges_within_budget(self) -> None:
        report = run_chaos_suite(episodes=12, seed=81802)
        self.assertEqual(report.failed, 0, report.failures)
        self.assertEqual(report.passed, report.episodes)
        self.assertLessEqual(report.max_recovery_seconds, 3.0)

    def test_quick_acceptance_report_passes(self) -> None:
        report = run_acceptance(quick=True, output_path=None)
        failed = [check.name for check in report.checks if not check.passed]
        self.assertEqual(failed, [], report.as_dict())
        self.assertTrue(report.passed)

    def test_cli_quick_entrypoint_returns_zero(self) -> None:
        exit_code = main(["--quick", "--no-json"])
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
