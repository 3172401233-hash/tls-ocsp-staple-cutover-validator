"""Factory for the deterministic multi-region OCSP cutover world."""

from __future__ import annotations

from dataclasses import dataclass, field

from .bounded import MemoryLimits
from .clock import VirtualClock
from .guard import TlsListener
from .model import (
    CertificateChain,
    CertRole,
    HandshakeInput,
    OcspStatus,
    ResponderGeneration,
    StapleEntry,
    compute_chain_digest,
)
from .pki import CutoverControl, PkiAuthority

API_SNI = "api.edge.test"
CONSOLE_SNI = "console.edge.test"
REGIONS = ("east", "west", "north")


@dataclass
class EdgeNode:
    node_id: str
    region: str
    api: TlsListener
    console: TlsListener


@dataclass
class World:
    clock: VirtualClock
    authority: PkiAuthority
    control: CutoverControl
    nodes: dict[str, EdgeNode] = field(default_factory=dict)
    listeners: dict[str, TlsListener] = field(default_factory=dict)
    api_chain_v1: CertificateChain | None = None
    api_chain_v2: CertificateChain | None = None
    console_chain: CertificateChain | None = None
    responder_v1: ResponderGeneration | None = None
    responder_v2: ResponderGeneration | None = None
    console_responder: ResponderGeneration | None = None
    old_staple: object | None = None
    new_staple: object | None = None
    console_staple: object | None = None
    seed: int = 81802

    @property
    def api_listeners(self) -> list[TlsListener]:
        return [node.api for node in self.nodes.values()]

    @property
    def console_listeners(self) -> list[TlsListener]:
        return [node.console for node in self.nodes.values()]

    def listener(self, listener_id: str) -> TlsListener:
        return self.listeners[listener_id]

    def node(self, node_id: str) -> EdgeNode:
        return self.nodes[node_id]

    def memory_report(self) -> dict[str, object]:
        return {
            listener_id: listener.memory_report()
            for listener_id, listener in self.listeners.items()
        }

    def memory_violations(self) -> list[str]:
        violations: list[str] = []
        for listener_id, report in self.memory_report().items():
            for store_name, stats in report.items():  # type: ignore[union-attr]
                if int(stats["entries"]) > int(stats["max_entries"]):
                    violations.append(
                        f"{listener_id}/{store_name}: entries {stats['entries']} > {stats['max_entries']}"
                    )
                if int(stats["used_bytes"]) > int(stats["max_bytes"]):
                    violations.append(
                        f"{listener_id}/{store_name}: bytes {stats['used_bytes']} > {stats['max_bytes']}"
                    )
        return violations


def _secret(seed: int, key_id: str) -> str:
    return f"deterministic-hmac-secret:{seed}:{key_id}"


def build_incident_world(
    *,
    seed: int = 81802,
    nodes_per_region: int = 2,
    limits: MemoryLimits | None = None,
) -> World:
    limits = limits or MemoryLimits()
    clock = VirtualClock(0.0)
    authority = PkiAuthority()
    control = CutoverControl(convergence_budget_seconds=3.0)

    key_ids = [
        "root-ca-key",
        "int-old-key",
        "int-new-key",
        "int-console-key",
        "leaf-old-key",
        "leaf-new-key",
        "leaf-console-key",
        "ocsp-r1-key",
        "ocsp-r2-key",
        "ocsp-console-key",
    ]
    for key_id in key_ids:
        authority.add_signing_key(key_id, _secret(seed, key_id))

    valid_from = -3600.0
    valid_to = 10_000.0

    root = authority.issue_certificate(
        serial="ROOT-CA-001",
        subject="Root CA",
        issuer="Root CA",
        role=CertRole.ROOT,
        key_id="root-ca-key",
        signer_key_id="root-ca-key",
        valid_from=valid_from,
        valid_to=valid_to,
    )

    old_intermediate = authority.issue_certificate(
        serial="INT-OLD-001",
        subject="Intermediate Old CA",
        issuer=root.subject,
        role=CertRole.INTERMEDIATE,
        key_id="int-old-key",
        signer_key_id=root.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=1,
    )
    old_leaf = authority.issue_certificate(
        serial="LEAF-OLD-001",
        subject=API_SNI,
        issuer=old_intermediate.subject,
        role=CertRole.LEAF,
        key_id="leaf-old-key",
        signer_key_id=old_intermediate.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=1,
    )
    api_chain_v1 = CertificateChain(
        chain_id=API_SNI,
        epoch=1,
        certificates=(old_leaf, old_intermediate, root),
        digest=compute_chain_digest((old_leaf, old_intermediate, root)),
        created_at=-10.0,
    )
    authority.register_chain(api_chain_v1)

    old_responder_cert = authority.issue_certificate(
        serial="OCSP-R1-CERT-001",
        subject="OCSP Responder Old",
        issuer=old_intermediate.subject,
        role=CertRole.OCSP_RESPONDER,
        key_id="ocsp-r1-key",
        signer_key_id=old_intermediate.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=1,
    )
    responder_v1 = ResponderGeneration(
        responder_id="ocsp-api",
        epoch=1,
        key_id="ocsp-r1-key",
        cert_serial=old_responder_cert.serial,
        chain_epoch=1,
        created_at=-10.0,
    )
    authority.register_responder(responder_v1)
    old_staple = authority.issue_ocsp(
        response_id="OCSP-OLD-GOOD-001",
        responder=responder_v1,
        chain=api_chain_v1,
        status=OcspStatus.GOOD,
        this_update=-1.0,
        next_update=2.0,
        produced_at=-1.0,
    )

    new_intermediate = authority.issue_certificate(
        serial="INT-NEW-002",
        subject="Intermediate New CA",
        issuer=root.subject,
        role=CertRole.INTERMEDIATE,
        key_id="int-new-key",
        signer_key_id=root.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=2,
    )
    new_leaf = authority.issue_certificate(
        serial="LEAF-NEW-002",
        subject=API_SNI,
        issuer=new_intermediate.subject,
        role=CertRole.LEAF,
        key_id="leaf-new-key",
        signer_key_id=new_intermediate.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=2,
    )
    api_chain_v2 = CertificateChain(
        chain_id=API_SNI,
        epoch=2,
        certificates=(new_leaf, new_intermediate, root),
        digest=compute_chain_digest((new_leaf, new_intermediate, root)),
        created_at=0.0,
    )
    authority.register_chain(api_chain_v2)

    new_responder_cert = authority.issue_certificate(
        serial="OCSP-R2-CERT-002",
        subject="OCSP Responder New",
        issuer=new_intermediate.subject,
        role=CertRole.OCSP_RESPONDER,
        key_id="ocsp-r2-key",
        signer_key_id=new_intermediate.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=2,
    )
    responder_v2 = ResponderGeneration(
        responder_id="ocsp-api",
        epoch=2,
        key_id="ocsp-r2-key",
        cert_serial=new_responder_cert.serial,
        chain_epoch=2,
        created_at=0.0,
    )
    authority.register_responder(responder_v2)
    new_staple = authority.issue_ocsp(
        response_id="OCSP-NEW-GOOD-002",
        responder=responder_v2,
        chain=api_chain_v2,
        status=OcspStatus.GOOD,
        this_update=-0.1,
        next_update=30.0,
        produced_at=0.0,
    )

    console_intermediate = authority.issue_certificate(
        serial="INT-CONSOLE-000",
        subject="Console Intermediate CA",
        issuer=root.subject,
        role=CertRole.INTERMEDIATE,
        key_id="int-console-key",
        signer_key_id=root.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=0,
    )
    console_leaf = authority.issue_certificate(
        serial="LEAF-CONSOLE-000",
        subject=CONSOLE_SNI,
        issuer=console_intermediate.subject,
        role=CertRole.LEAF,
        key_id="leaf-console-key",
        signer_key_id=console_intermediate.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=0,
    )
    console_chain = CertificateChain(
        chain_id=CONSOLE_SNI,
        epoch=0,
        certificates=(console_leaf, console_intermediate, root),
        digest=compute_chain_digest((console_leaf, console_intermediate, root)),
        created_at=-10.0,
    )
    authority.register_chain(console_chain)
    console_responder_cert = authority.issue_certificate(
        serial="OCSP-CONSOLE-CERT-000",
        subject="OCSP Console Responder",
        issuer=console_intermediate.subject,
        role=CertRole.OCSP_RESPONDER,
        key_id="ocsp-console-key",
        signer_key_id=console_intermediate.key_id,
        valid_from=valid_from,
        valid_to=valid_to,
        chain_epoch=0,
    )
    console_responder = ResponderGeneration(
        responder_id="ocsp-console",
        epoch=1,
        key_id="ocsp-console-key",
        cert_serial=console_responder_cert.serial,
        chain_epoch=0,
        created_at=-10.0,
    )
    authority.register_responder(console_responder)
    console_staple = authority.issue_ocsp(
        response_id="OCSP-CONSOLE-GOOD-000",
        responder=console_responder,
        chain=console_chain,
        status=OcspStatus.GOOD,
        this_update=-1.0,
        next_update=100.0,
        produced_at=-1.0,
    )

    world = World(
        clock=clock,
        authority=authority,
        control=control,
        api_chain_v1=api_chain_v1,
        api_chain_v2=api_chain_v2,
        console_chain=console_chain,
        responder_v1=responder_v1,
        responder_v2=responder_v2,
        console_responder=console_responder,
        old_staple=old_staple,
        new_staple=new_staple,
        console_staple=console_staple,
        seed=seed,
    )

    node_index = 0
    for region in REGIONS:
        for local_index in range(1, nodes_per_region + 1):
            node_index += 1
            node_id = f"edge-{region}-{local_index}"
            api_listener = TlsListener(
                listener_id=f"api@{node_id}",
                sni=API_SNI,
                node_id=node_id,
                region=region,
                authority=authority,
                control=control,
                clock=clock,
                limits=limits,
            )
            console_listener = TlsListener(
                listener_id=f"console@{node_id}",
                sni=CONSOLE_SNI,
                node_id=node_id,
                region=region,
                authority=authority,
                control=control,
                clock=clock,
                limits=limits,
            )

            api_listener.install_chain(api_chain_v1)
            api_listener.install_responder(responder_v1)
            api_listener.store_staple(
                StapleEntry(
                    response=old_staple,
                    cached_at=-0.5,
                    source_node="ocsp-fetcher",
                    region=region,
                    replica_version=1,
                )
            )
            console_listener.install_chain(console_chain)
            console_listener.install_responder(console_responder)
            console_listener.store_staple(
                StapleEntry(
                    response=console_staple,
                    cached_at=-0.5,
                    source_node="ocsp-fetcher",
                    region=region,
                )
            )

            boot_api = HandshakeInput(
                handshake_id=f"boot-api-{node_id}",
                client_id=f"boot-client-{node_id}",
                listener_id=api_listener.listener_id,
                sni=API_SNI,
                now=-0.5,
                must_staple=True,
                new_session_id=f"sess-boot-api-{node_id}",
            )
            boot_result = api_listener.handle(boot_api)
            if not boot_result.accepted:
                raise RuntimeError(f"bootstrap API handshake failed: {boot_result.as_dict()}")

            boot_console = HandshakeInput(
                handshake_id=f"boot-console-{node_id}",
                client_id=f"boot-console-client-{node_id}",
                listener_id=console_listener.listener_id,
                sni=CONSOLE_SNI,
                now=-0.5,
                must_staple=True,
                new_session_id=f"sess-boot-console-{node_id}",
            )
            boot_console_result = console_listener.handle(boot_console)
            if not boot_console_result.accepted:
                raise RuntimeError(f"bootstrap console handshake failed: {boot_console_result.as_dict()}")

            edge_node = EdgeNode(node_id=node_id, region=region, api=api_listener, console=console_listener)
            world.nodes[node_id] = edge_node
            world.listeners[api_listener.listener_id] = api_listener
            world.listeners[console_listener.listener_id] = console_listener

    return world


def build_single_service_world(*, rotated: bool = False, seed: int = 1) -> World:
    """Small one-node world used by deterministic benchmark pairing."""
    world = build_incident_world(seed=seed, nodes_per_region=1)
    # build_incident_world creates three regional nodes; keep the first API
    # listener but benchmark callers select it directly.  Rotation state is
    # applied to every API listener so both benchmark fleets have identical
    # topology and validation work.
    if rotated:
        world.control.start_cutover(
            [API_SNI],
            now=0.0,
            target_chain_epoch=2,
            target_responder_epoch=2,
            previous_responder_epoch=1,
        )
        for listener in world.api_listeners:
            listener.install_cutover(
                world.api_chain_v2,
                world.responder_v2,
                world.new_staple,
                now=0.0,
            )
    return world
