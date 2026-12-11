"""Simulated PKI, certificate-chain verification and OCSP authority."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from .bounded import BoundedLRU
from .crypto import sign_payload, verify_signature
from .model import (
    CertificateChain,
    CertificateRecord,
    CertRole,
    OcspResult,
    OcspStatus,
    RejectCode,
    ResponderGeneration,
)


@dataclass(frozen=True)
class RevocationRecord:
    serial: str
    revoked_at: float
    reason: str
    fence_version: int

    def wire_size(self) -> int:
        return len(
            str(
                {
                    "serial": self.serial,
                    "revoked_at": self.revoked_at,
                    "reason": self.reason,
                    "fence_version": self.fence_version,
                }
            ).encode("utf-8")
        )


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    codes: tuple[RejectCode, ...]
    errors: tuple[str, ...]
    revoked_serials: tuple[str, ...]


@dataclass(frozen=True)
class OcspVerification:
    valid: bool
    codes: tuple[RejectCode, ...]
    errors: tuple[str, ...]


class PkiAuthority:
    """Issues signed chain/OCSP records and performs trust-path checks."""

    def __init__(self) -> None:
        self.secrets: dict[str, str] = {}
        self.certificates: dict[str, CertificateRecord] = {}
        self.chains: dict[tuple[str, int], CertificateChain] = {}
        self.responders: dict[tuple[str, int], ResponderGeneration] = {}
        self.ocsp_responses: dict[str, OcspResult] = {}
        self.revocations = BoundedLRU(
            "revocation-tombstones",
            max_entries=100_000,
            max_bytes=16 * 1024 * 1024,
            ttl_seconds=None,
            clock=lambda: 0.0,
        )
        self.fence_version = 0

    def add_signing_key(self, key_id: str, secret: str) -> None:
        self.secrets[key_id] = secret

    def issue_certificate(
        self,
        *,
        serial: str,
        subject: str,
        issuer: str,
        role: CertRole,
        key_id: str,
        signer_key_id: str,
        valid_from: float,
        valid_to: float,
        chain_epoch: int | None = None,
    ) -> CertificateRecord:
        if key_id not in self.secrets:
            raise KeyError(f"missing certificate key material for {key_id}")
        if signer_key_id not in self.secrets:
            raise KeyError(f"missing issuer signing key {signer_key_id}")
        certificate = CertificateRecord(
            serial=serial,
            subject=subject,
            issuer=issuer,
            role=role,
            key_id=key_id,
            signer_key_id=signer_key_id,
            valid_from=valid_from,
            valid_to=valid_to,
            chain_epoch=chain_epoch,
        )
        signature = sign_payload(certificate.signing_dict(), signer_key_id, self.secrets[signer_key_id])
        certificate = replace(certificate, signature=signature)
        self.certificates[serial] = certificate
        return certificate

    def register_chain(self, chain: CertificateChain) -> CertificateChain:
        self.chains[(chain.chain_id, chain.epoch)] = chain
        return chain

    def get_chain(self, chain_id: str, epoch: int) -> CertificateChain | None:
        return self.chains.get((chain_id, epoch))

    def register_responder(self, responder: ResponderGeneration) -> ResponderGeneration:
        self.responders[(responder.responder_id, responder.epoch)] = responder
        return responder

    def get_responder(self, responder_id: str, epoch: int) -> ResponderGeneration | None:
        return self.responders.get((responder_id, epoch))

    def revoke(
        self,
        serial: str,
        *,
        now: float,
        reason: str = "rotated_or_compromised",
    ) -> RevocationRecord:
        self.fence_version += 1
        record = RevocationRecord(
            serial=serial,
            revoked_at=now,
            reason=reason,
            fence_version=self.fence_version,
        )
        self.revocations.put(serial, record, now=now)
        return record

    def revocation(self, serial: str, now: float) -> RevocationRecord | None:
        record = self.revocations.get(serial, now=now)
        if record is None:
            return None
        return record if record.revoked_at <= now else None

    def _verify_certificate_link(
        self,
        certificate: CertificateRecord,
        issuer: CertificateRecord | None,
        now: float,
    ) -> list[tuple[RejectCode, str]]:
        findings: list[tuple[RejectCode, str]] = []
        if not certificate.valid_at(now):
            findings.append((
                RejectCode.CHAIN_EXPIRED,
                f"{certificate.serial} outside validity [{certificate.valid_from}, {certificate.valid_to}]",
            ))
        if not verify_signature(certificate.signing_dict(), certificate.signature, self.secrets):
            findings.append((
                RejectCode.CHAIN_SIGNATURE_INVALID,
                f"signature verification failed for {certificate.serial}",
            ))
        revocation = self.revocation(certificate.serial, now)
        if revocation is not None:
            if certificate.role is CertRole.LEAF:
                code = RejectCode.LEAF_REVOKED
            elif certificate.role is CertRole.INTERMEDIATE:
                code = RejectCode.INTERMEDIATE_REVOKED
            elif certificate.role is CertRole.OCSP_RESPONDER:
                code = RejectCode.RESPONDER_CERT_REVOKED
            else:
                code = RejectCode.INTERMEDIATE_REVOKED
            findings.append((
                code,
                f"{certificate.serial} revoked at {revocation.revoked_at}: {revocation.reason}",
            ))
        if issuer is None:
            if certificate.issuer != certificate.subject or certificate.signer_key_id != certificate.key_id:
                findings.append((
                    RejectCode.CHAIN_LINK_INVALID,
                    f"root {certificate.serial} is not self-signed",
                ))
            return findings
        if certificate.issuer != issuer.subject:
            findings.append((
                RejectCode.CHAIN_LINK_INVALID,
                f"{certificate.serial} issuer {certificate.issuer!r} != {issuer.subject!r}",
            ))
        if certificate.signer_key_id != issuer.key_id:
            findings.append((
                RejectCode.CHAIN_LINK_INVALID,
                f"{certificate.serial} signer key {certificate.signer_key_id} != issuer key {issuer.key_id}",
            ))
        return findings

    def verify_chain(self, chain: CertificateChain, now: float) -> ChainVerification:
        codes: list[RejectCode] = []
        errors: list[str] = []
        revoked: list[str] = []
        expected_roles = [CertRole.LEAF, CertRole.INTERMEDIATE, CertRole.ROOT]
        roles = tuple(cert.role for cert in chain.certificates)
        if roles[: len(expected_roles)] != tuple(expected_roles[: len(roles)]):
            codes.append(RejectCode.CHAIN_LINK_INVALID)
            errors.append(f"unexpected chain role order: {[role.value for role in roles]}")

        from .model import compute_chain_digest

        if chain.digest != compute_chain_digest(chain.certificates):
            codes.append(RejectCode.CHAIN_DIGEST_MISMATCH)
            errors.append("chain digest does not match certificate records")

        for index, certificate in enumerate(chain.certificates):
            issuer = chain.certificates[index + 1] if index + 1 < len(chain.certificates) else None
            for code, message in self._verify_certificate_link(certificate, issuer, now):
                if code not in codes:
                    codes.append(code)
                errors.append(message)
                if code in {
                    RejectCode.LEAF_REVOKED,
                    RejectCode.INTERMEDIATE_REVOKED,
                }:
                    revoked.append(certificate.serial)
        if chain.leaf.subject != chain.chain_id:
            codes.append(RejectCode.CHAIN_LINK_INVALID)
            errors.append(
                f"leaf subject {chain.leaf.subject!r} does not match chain id/SNI {chain.chain_id!r}"
            )
        return ChainVerification(not codes, tuple(codes), tuple(errors), tuple(revoked))

    def issue_ocsp(
        self,
        *,
        response_id: str,
        responder: ResponderGeneration,
        chain: CertificateChain,
        status: OcspStatus = OcspStatus.GOOD,
        this_update: float,
        next_update: float,
        produced_at: float,
        nonce: str | None = None,
        revocation_serial: str | None = None,
    ) -> OcspResult:
        responder_cert = self.certificates[responder.cert_serial]
        result = OcspResult(
            response_id=response_id,
            responder_id=responder.responder_id,
            responder_epoch=responder.epoch,
            signer_key_id=responder.key_id,
            responder_cert_serial=responder.cert_serial,
            chain_epoch=chain.epoch,
            chain_digest=chain.digest,
            leaf_serial=chain.leaf.serial,
            issuer_key_id=chain.intermediate.key_id,
            status=status,
            this_update=this_update,
            next_update=next_update,
            produced_at=produced_at,
            nonce=nonce,
            revocation_serial=revocation_serial,
        )
        signature = sign_payload(
            result.signing_dict(), responder.key_id, self.secrets[responder.key_id]
        )
        result = replace(result, signature=signature)
        self.ocsp_responses[response_id] = result
        return result

    def verify_ocsp_cryptographic(
        self,
        response: OcspResult,
        chain: CertificateChain,
        now: float,
    ) -> OcspVerification:
        codes: list[RejectCode] = []
        errors: list[str] = []
        if not verify_signature(response.signing_dict(), response.signature, self.secrets):
            codes.append(RejectCode.OCSP_SIGNATURE_INVALID)
            errors.append(f"OCSP signature invalid for {response.response_id}")

        responder_cert = self.certificates.get(response.responder_cert_serial)
        responder_generation = self.get_responder(response.responder_id, response.responder_epoch)
        if responder_cert is None or responder_generation is None:
            codes.append(RejectCode.RESPONDER_UNTRUSTED)
            errors.append(
                f"unknown responder {response.responder_id} epoch {response.responder_epoch}"
            )
            return OcspVerification(False, tuple(codes), tuple(errors))

        if response.signer_key_id != responder_generation.key_id or responder_cert.key_id != responder_generation.key_id:
            codes.append(RejectCode.RESPONDER_UNTRUSTED)
            errors.append("OCSP signer key does not match registered responder generation")

        if responder_cert.role is not CertRole.OCSP_RESPONDER:
            codes.append(RejectCode.RESPONDER_UNTRUSTED)
            errors.append(f"{responder_cert.serial} is not an OCSP responder certificate")

        if responder_cert.chain_epoch != chain.epoch:
            codes.append(RejectCode.RESPONDER_UNTRUSTED)
            errors.append(
                f"responder cert chain epoch {responder_cert.chain_epoch} != chain epoch {chain.epoch}"
            )

        delegation_findings = self._verify_certificate_link(
            responder_cert, chain.intermediate, now
        )
        for code, message in delegation_findings:
            if code is RejectCode.CHAIN_EXPIRED:
                codes.append(RejectCode.CHAIN_EXPIRED)
            elif code is RejectCode.CHAIN_SIGNATURE_INVALID:
                codes.append(RejectCode.RESPONDER_UNTRUSTED)
            elif code is RejectCode.RESPONDER_CERT_REVOKED:
                codes.append(RejectCode.RESPONDER_CERT_REVOKED)
            elif code is RejectCode.CHAIN_LINK_INVALID:
                codes.append(RejectCode.RESPONDER_UNTRUSTED)
            if code not in codes:
                codes.append(code)
            errors.append(message)

        return OcspVerification(not codes, tuple(codes), tuple(errors))


@dataclass
class CutoverControl:
    convergence_budget_seconds: float = 3.0
    fence_version: int = 0
    rotation_started_at: float | None = None
    target_chain_epoch: dict[str, int] = None  # type: ignore[assignment]
    target_responder_epoch: dict[str, int] = None  # type: ignore[assignment]
    retired_responder_epochs: dict[str, set[int]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.target_chain_epoch is None:
            self.target_chain_epoch = {}
        if self.target_responder_epoch is None:
            self.target_responder_epoch = {}
        if self.retired_responder_epochs is None:
            self.retired_responder_epochs = {}

    def start_cutover(
        self,
        listener_ids: list[str],
        *,
        now: float,
        target_chain_epoch: int,
        target_responder_epoch: int,
        previous_responder_epoch: int,
    ) -> int:
        self.fence_version += 1
        self.rotation_started_at = now
        for listener_id in listener_ids:
            self.target_chain_epoch[listener_id] = target_chain_epoch
            self.target_responder_epoch[listener_id] = target_responder_epoch
            self.retired_responder_epochs.setdefault(listener_id, set()).add(
                previous_responder_epoch
            )
        return self.fence_version

    def is_responder_retired(self, listener_id: str, epoch: int) -> bool:
        return epoch in self.retired_responder_epochs.get(listener_id, set())

    def target_tuple(self, listener_id: str) -> tuple[int | None, int | None]:
        return self.target_chain_epoch.get(listener_id), self.target_responder_epoch.get(listener_id)

    def within_budget(self, convergence_at: float) -> bool:
        if self.rotation_started_at is None:
            return False
        return convergence_at - self.rotation_started_at <= self.convergence_budget_seconds
