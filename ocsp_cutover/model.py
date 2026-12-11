"""Domain models and explicit rejection codes for OCSP cutover validation."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

from .crypto import canonical_bytes, digest_object, sha256_hex


class CertRole(str, enum.Enum):
    ROOT = "root"
    INTERMEDIATE = "intermediate"
    LEAF = "leaf"
    OCSP_RESPONDER = "ocsp_responder"


class OcspStatus(str, enum.Enum):
    GOOD = "good"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class HandshakeMode(str, enum.Enum):
    FULL = "full"
    RESUMED = "resumed"
    REJECTED = "rejected"


class RejectCode(str, enum.Enum):
    OK = "ok"
    NO_ACTIVE_CHAIN = "no_active_certificate_chain"
    CHAIN_SIGNATURE_INVALID = "chain_signature_invalid"
    CHAIN_LINK_INVALID = "chain_link_invalid"
    CHAIN_EXPIRED = "certificate_expired"
    LEAF_REVOKED = "leaf_certificate_revoked"
    INTERMEDIATE_REVOKED = "intermediate_certificate_revoked"
    RESPONDER_CERT_REVOKED = "ocsp_responder_certificate_revoked"
    CHAIN_GENERATION_MISMATCH = "chain_generation_mismatch"
    CHAIN_DIGEST_MISMATCH = "chain_digest_mismatch"
    LEAF_SERIAL_MISMATCH = "leaf_serial_mismatch"
    ISSUER_BINDING_MISMATCH = "issuer_binding_mismatch"
    RESPONDER_GENERATION_MISMATCH = "responder_generation_mismatch"
    RESPONDER_SUPERSEDED = "responder_generation_superseded"
    RESPONDER_UNTRUSTED = "ocsp_responder_untrusted"
    OCSP_SIGNATURE_INVALID = "ocsp_signature_invalid"
    OCSP_EXPIRED = "ocsp_response_expired"
    OCSP_NOT_YET_VALID = "ocsp_response_not_yet_valid"
    OCSP_REVOKED = "ocsp_response_revoked"
    OCSP_UNKNOWN = "ocsp_status_unknown"
    NONCE_MISMATCH = "ocsp_nonce_mismatch"
    NONCE_REPLAY = "ocsp_nonce_replay"
    MISSING_STAPLE = "missing_ocsp_staple"
    VALIDATION_QUEUE_FULL = "waiting_validation_queue_full"
    SESSION_NOT_FOUND = "session_not_found"
    SESSION_EXPIRED = "session_expired"
    SESSION_CLIENT_MISMATCH = "session_client_mismatch"
    SESSION_BINDING_MISMATCH = "session_binding_mismatch"
    SESSION_REVOCATION = "session_current_revocation_failed"
    SESSION_GENERATION_SUPERSEDED = "session_generation_superseded"
    INTERNAL_VALIDATION_ERROR = "validation_error"


REJECT_MESSAGES_ZH: dict[RejectCode, str] = {
    RejectCode.OK: "校验通过",
    RejectCode.NO_ACTIVE_CHAIN: "监听器没有当前证书链，fail-closed",
    RejectCode.CHAIN_SIGNATURE_INVALID: "证书链签名无法由可信签发者验证",
    RejectCode.CHAIN_LINK_INVALID: "证书主体/签发者链接或顺序不正确",
    RejectCode.CHAIN_EXPIRED: "链中证书已超出有效期",
    RejectCode.LEAF_REVOKED: "叶证书已撤销，不能建立新连接",
    RejectCode.INTERMEDIATE_REVOKED: "旧中间证书已撤销，旧链和旧 staple 必须拒绝",
    RejectCode.RESPONDER_CERT_REVOKED: "OCSP responder 证书已撤销",
    RejectCode.CHAIN_GENERATION_MISMATCH: "OCSP 结果的证书链代次与呈现链不一致",
    RejectCode.CHAIN_DIGEST_MISMATCH: "OCSP 绑定的链摘要与当前链不一致",
    RejectCode.LEAF_SERIAL_MISMATCH: "OCSP 结果对应的叶证书序列号不一致",
    RejectCode.ISSUER_BINDING_MISMATCH: "OCSP issuer 绑定与链中签发者不一致",
    RejectCode.RESPONDER_GENERATION_MISMATCH: "OCSP responder 代次与监听器当前代次不一致",
    RejectCode.RESPONDER_SUPERSEDED: "旧 responder 代次已被集群切换围栏",
    RejectCode.RESPONDER_UNTRUSTED: "OCSP responder 签名或委派链不受信任",
    RejectCode.OCSP_SIGNATURE_INVALID: "OCSP 响应签名无效或密钥不可信",
    RejectCode.OCSP_EXPIRED: "OCSP 响应已超过 nextUpdate，缓存接收时间不能延长有效期",
    RejectCode.OCSP_NOT_YET_VALID: "OCSP 响应尚未到 thisUpdate",
    RejectCode.OCSP_REVOKED: "OCSP 状态为 revoked",
    RejectCode.OCSP_UNKNOWN: "OCSP 状态为 unknown，不能作为有效 staple",
    RejectCode.NONCE_MISMATCH: "OCSP nonce 与当前 ClientHello 不对应",
    RejectCode.NONCE_REPLAY: "OCSP nonce 已被消费，拒绝重放",
    RejectCode.MISSING_STAPLE: "must-staple 客户端缺少有效 OCSP staple，明确失败",
    RejectCode.VALIDATION_QUEUE_FULL: "等待验证队列已满，执行背压并拒绝本次握手",
    RejectCode.SESSION_NOT_FOUND: "会话缓存中没有可恢复会话",
    RejectCode.SESSION_EXPIRED: "TLS 会话已过期",
    RejectCode.SESSION_CLIENT_MISMATCH: "TLS 会话与客户端身份不匹配",
    RejectCode.SESSION_BINDING_MISMATCH: "TLS 会话绑定的链/responder 元组不一致",
    RejectCode.SESSION_REVOCATION: "会话恢复时当前撤销检查失败",
    RejectCode.SESSION_GENERATION_SUPERSEDED: "会话绑定的旧代次已轮换",
    RejectCode.INTERNAL_VALIDATION_ERROR: "验证过程发生内部错误，按失败处理",
}


def reject_message(code: RejectCode) -> str:
    return REJECT_MESSAGES_ZH.get(code, code.value)


@dataclass(frozen=True)
class CertificateRecord:
    serial: str
    subject: str
    issuer: str
    role: CertRole
    key_id: str
    signer_key_id: str
    valid_from: float
    valid_to: float
    chain_epoch: int | None = None
    signature: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "serial": self.serial,
            "subject": self.subject,
            "issuer": self.issuer,
            "role": self.role.value,
            "key_id": self.key_id,
            "signer_key_id": self.signer_key_id,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "chain_epoch": self.chain_epoch,
            "signature": self.signature,
        }

    def signing_dict(self) -> dict[str, Any]:
        return {key: value for key, value in self.to_dict().items() if key != "signature"}

    @property
    def fingerprint(self) -> str:
        return sha256_hex(canonical_bytes(self.signing_dict()))[:32]

    def wire_size(self) -> int:
        return len(canonical_bytes(self.to_dict()))

    def valid_at(self, now: float, skew_seconds: float = 0.0) -> bool:
        return self.valid_from - skew_seconds <= now <= self.valid_to + skew_seconds


@dataclass(frozen=True)
class CertificateChain:
    chain_id: str
    epoch: int
    certificates: tuple[CertificateRecord, ...]
    digest: str
    created_at: float

    @property
    def leaf(self) -> CertificateRecord:
        return next(cert for cert in self.certificates if cert.role is CertRole.LEAF)

    @property
    def intermediates(self) -> tuple[CertificateRecord, ...]:
        return tuple(cert for cert in self.certificates if cert.role is CertRole.INTERMEDIATE)

    @property
    def root(self) -> CertificateRecord:
        return next(cert for cert in self.certificates if cert.role is CertRole.ROOT)

    @property
    def intermediate(self) -> CertificateRecord:
        return self.intermediates[0]

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "epoch": self.epoch,
            "certificates": [cert.to_dict() for cert in self.certificates],
            "digest": self.digest,
            "created_at": self.created_at,
        }

    def wire_size(self) -> int:
        return len(canonical_bytes(self.to_dict()))


def compute_chain_digest(certificates: tuple[CertificateRecord, ...] | list[CertificateRecord]) -> str:
    return digest_object(
        [
            {
                "serial": cert.serial,
                "fingerprint": cert.fingerprint,
                "role": cert.role.value,
            }
            for cert in certificates
        ]
    )


@dataclass(frozen=True)
class ResponderGeneration:
    responder_id: str
    epoch: int
    key_id: str
    cert_serial: str
    chain_epoch: int
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "responder_id": self.responder_id,
            "epoch": self.epoch,
            "key_id": self.key_id,
            "cert_serial": self.cert_serial,
            "chain_epoch": self.chain_epoch,
            "created_at": self.created_at,
        }

    def wire_size(self) -> int:
        return len(canonical_bytes(self.to_dict()))


@dataclass(frozen=True)
class OcspResult:
    response_id: str
    responder_id: str
    responder_epoch: int
    signer_key_id: str
    responder_cert_serial: str
    chain_epoch: int
    chain_digest: str
    leaf_serial: str
    issuer_key_id: str
    status: OcspStatus
    this_update: float
    next_update: float
    produced_at: float
    nonce: str | None = None
    revocation_serial: str | None = None
    signature: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "response_id": self.response_id,
            "responder_id": self.responder_id,
            "responder_epoch": self.responder_epoch,
            "signer_key_id": self.signer_key_id,
            "responder_cert_serial": self.responder_cert_serial,
            "chain_epoch": self.chain_epoch,
            "chain_digest": self.chain_digest,
            "leaf_serial": self.leaf_serial,
            "issuer_key_id": self.issuer_key_id,
            "status": self.status.value,
            "this_update": self.this_update,
            "next_update": self.next_update,
            "produced_at": self.produced_at,
            "nonce": self.nonce,
            "revocation_serial": self.revocation_serial,
            "signature": self.signature,
        }

    def signing_dict(self) -> dict[str, Any]:
        return {key: value for key, value in self.to_dict().items() if key != "signature"}

    def wire_size(self) -> int:
        return len(canonical_bytes(self.to_dict()))

    def window_valid(self, now: float, skew_seconds: float = 0.0) -> bool:
        return self.this_update - skew <= now <= self.next_update + skew

    def binding_key(self) -> tuple[int, str, int, str]:
        return (
            self.chain_epoch,
            self.chain_digest,
            self.responder_epoch,
            self.leaf_serial,
        )

    def cache_key(self) -> str:
        return ":".join(
            (
                "ocsp",
                str(self.chain_epoch),
                self.chain_digest[:16],
                str(self.responder_epoch),
                self.leaf_serial,
            )
        )


@dataclass(frozen=True)
class StapleEntry:
    response: OcspResult
    cached_at: float
    source_node: str
    region: str
    replica_version: int = 1

    def wire_size(self) -> int:
        return self.response.wire_size() + 64


@dataclass
class NonceRecord:
    nonce: str
    response_id: str
    binding_key: str
    created_at: float
    expires_at: float
    consumed_at: float | None = None

    def wire_size(self) -> int:
        return len(
            canonical_bytes(
                {
                    "nonce": self.nonce,
                    "response_id": self.response_id,
                    "binding_key": self.binding_key,
                    "created_at": self.created_at,
                    "expires_at": self.expires_at,
                    "consumed_at": self.consumed_at,
                }
            )
        )


@dataclass(frozen=True)
class SessionRecord:
    session_id: str
    client_id: str
    listener_id: str
    sni: str
    created_at: float
    expires_at: float
    chain_epoch: int
    chain_digest: str
    responder_epoch: int
    response_id: str
    leaf_serial: str
    must_staple: bool

    def wire_size(self) -> int:
        return len(canonical_bytes(self.__dict__))


@dataclass(frozen=True)
class ValidationJob:
    job_id: str
    handshake_id: str
    listener_id: str
    client_id: str
    chain_epoch: int
    responder_epoch: int
    leaf_serial: str
    created_at: float
    deadline: float
    must_staple: bool = True

    def wire_size(self) -> int:
        return len(canonical_bytes(self.__dict__))


@dataclass(frozen=True)
class HandshakeInput:
    handshake_id: str
    client_id: str
    listener_id: str
    sni: str
    now: float
    must_staple: bool = False
    client_nonce: str | None = None
    session_id: str | None = None
    chain_override: CertificateChain | None = None
    staple_override: OcspResult | None = None
    new_session_id: str | None = None


@dataclass(frozen=True)
class HandshakeOutcome:
    accepted: bool
    mode: HandshakeMode
    code: RejectCode
    message: str
    handshake_id: str
    listener_id: str
    node_id: str
    at: float
    chain_epoch: int | None = None
    chain_digest: str | None = None
    responder_epoch: int | None = None
    response_id: str | None = None
    session_id: str | None = None
    errors: tuple[str, ...] = field(default_factory=tuple)
    queued_job_id: str | None = None
    full_handshake_required: bool = False

    @property
    def safe(self) -> bool:
        return self.accepted and self.code is RejectCode.OK

    def as_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "mode": self.mode.value,
            "code": self.code.value,
            "message": self.message,
            "handshake_id": self.handshake_id,
            "listener_id": self.listener_id,
            "node_id": self.node_id,
            "at": self.at,
            "chain_epoch": self.chain_epoch,
            "chain_digest": self.chain_digest,
            "responder_epoch": self.responder_epoch,
            "response_id": self.response_id,
            "session_id": self.session_id,
            "errors": list(self.errors),
            "queued_job_id": self.queued_job_id,
            "full_handshake_required": self.full_handshake_required,
        }
