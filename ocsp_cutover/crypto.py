"""Small deterministic integrity helpers used by the simulated PKI.

The validator is not a TLS stack.  Certificates and OCSP responses are
canonical signed records; HMAC-SHA256 provides tamper evidence and key-id
binding without requiring a third-party cryptography package.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def digest_object(value: Any) -> str:
    return sha256_hex(canonical_bytes(value))


def normalize_secret(secret: str | bytes) -> bytes:
    return secret.encode("utf-8") if isinstance(secret, str) else secret


def hmac_hex(key: str | bytes, message: bytes) -> str:
    return hmac.new(normalize_secret(key), message, hashlib.sha256).hexdigest()


def sign_payload(payload: Mapping[str, Any], key_id: str, secret: str | bytes) -> dict[str, str]:
    return {
        "alg": "HMAC-SHA256",
        "key_id": key_id,
        "value": hmac_hex(secret, canonical_bytes(payload)),
    }


def verify_signature(
    payload: Mapping[str, Any],
    signature: Mapping[str, Any] | None,
    secrets: Mapping[str, str | bytes],
) -> bool:
    if not signature:
        return False
    key_id = signature.get("key_id")
    value = signature.get("value")
    if key_id is None or value is None or key_id not in secrets:
        return False
    expected = hmac_hex(secrets[key_id], canonical_bytes(payload))
    return hmac.compare_digest(str(expected), str(value))


def signed_record_dict(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return the canonical fields covered by a record signature."""
    return {key: value for key, value in record.items() if key != "signature"}
