"""Generation-fenced TLS OCSP stapling cutover validator."""

from .acceptance import AcceptanceReport, run_acceptance
from .bounded import MemoryLimitExceeded, MemoryLimits, QueueFull
from .factory import World, build_incident_world
from .guard import HandshakeOutcome, TlsListener
from .model import (
    CertificateChain,
    CertificateRecord,
    HandshakeInput,
    OcspResult,
    RejectCode,
    ResponderGeneration,
    SessionRecord,
)
from .scenario import IncidentResult, run_incident

__all__ = [
    "AcceptanceReport",
    "CertificateChain",
    "CertificateRecord",
    "HandshakeInput",
    "HandshakeOutcome",
    "IncidentResult",
    "MemoryLimitExceeded",
    "MemoryLimits",
    "OcspResult",
    "QueueFull",
    "RejectCode",
    "ResponderGeneration",
    "SessionRecord",
    "TlsListener",
    "World",
    "build_incident_world",
    "run_acceptance",
    "run_incident",
]

__version__ = "1.0.0"
