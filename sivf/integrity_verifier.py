"""
Integrity Verifier — SIVF Phase 1
===================================
Cryptographic content hashing and provenance verification.
Compares skill content hashes against a signed trust registry
to detect tampering, supply chain compromise, and unauthorized
modifications.
"""

import hashlib
import json
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from sivf.skill_parser import SkillContent


class VerificationVerdict(Enum):
    VERIFIED = "verified"
    HASH_MISMATCH = "hash_mismatch"
    NOT_IN_REGISTRY = "not_in_registry"
    REVOKED = "revoked"
    EXPIRED = "expired"


@dataclass
class IntegrityResult:
    """Result of Phase 1 integrity verification."""
    skill_id: str
    verdict: VerificationVerdict
    expected_hash: Optional[str]
    actual_hash: str
    latency_ms: float
    details: str = ""


@dataclass
class ProvenanceAttestation:
    """Provenance record for a verified skill version."""
    skill_id: str
    content_hash: str
    author_id: str
    verified_at: str        # ISO timestamp
    verifier_signature: str # Hex-encoded signature
    chain_hash: str         # H_n = SHA-256(H_{n-1} || content)
    version_index: int


class TrustRegistry:
    """
    In-memory trust registry for skill integrity verification.

    In production, this would be backed by a signed, tamper-evident
    database (e.g., Sigstore, in-toto attestation store).
    """

    def __init__(self):
        self._registry: dict[str, ProvenanceAttestation] = {}
        self._revoked: set[str] = set()

    def register(self, skill: SkillContent, author_id: str = "unknown") -> ProvenanceAttestation:
        """Register a skill's content hash in the trust registry."""
        existing = self._registry.get(skill.skill_id)
        prev_chain = existing.chain_hash if existing else "0" * 64
        version_idx = (existing.version_index + 1) if existing else 0

        chain_hash = hashlib.sha256(
            (prev_chain + skill.content_hash).encode()
        ).hexdigest()

        attestation = ProvenanceAttestation(
            skill_id=skill.skill_id,
            content_hash=skill.content_hash,
            author_id=author_id,
            verified_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            verifier_signature=hashlib.sha256(
                (skill.content_hash + author_id).encode()
            ).hexdigest()[:32],
            chain_hash=chain_hash,
            version_index=version_idx,
        )
        self._registry[skill.skill_id] = attestation
        return attestation

    def lookup(self, skill_id: str) -> Optional[ProvenanceAttestation]:
        return self._registry.get(skill_id)

    def revoke(self, skill_id: str):
        self._revoked.add(skill_id)

    def is_revoked(self, skill_id: str) -> bool:
        return skill_id in self._revoked

    def export(self) -> dict:
        return {
            sid: {
                "content_hash": att.content_hash,
                "author_id": att.author_id,
                "verified_at": att.verified_at,
                "chain_hash": att.chain_hash,
                "version_index": att.version_index,
            }
            for sid, att in self._registry.items()
        }

    def save(self, path: Path):
        path.write_text(json.dumps(self.export(), indent=2))

    def load(self, path: Path):
        data = json.loads(path.read_text())
        for sid, rec in data.items():
            self._registry[sid] = ProvenanceAttestation(
                skill_id=sid,
                content_hash=rec["content_hash"],
                author_id=rec["author_id"],
                verified_at=rec["verified_at"],
                verifier_signature="loaded",
                chain_hash=rec["chain_hash"],
                version_index=rec["version_index"],
            )


class IntegrityVerifier:
    """
    SIVF Phase 1: Verify skill content against trust registry.

    Computes SHA-256 hash of skill content and compares against
    the registered attestation. Detects supply chain compromise
    and rug pull modifications.
    """

    def __init__(self, registry: TrustRegistry):
        self.registry = registry

    def verify(self, skill: SkillContent) -> IntegrityResult:
        """Verify a skill's integrity against the trust registry."""
        t0 = time.perf_counter()

        actual_hash = skill.compute_hash()

        # Check revocation
        if self.registry.is_revoked(skill.skill_id):
            latency = (time.perf_counter() - t0) * 1000
            return IntegrityResult(
                skill_id=skill.skill_id,
                verdict=VerificationVerdict.REVOKED,
                expected_hash=None,
                actual_hash=actual_hash,
                latency_ms=latency,
                details="Skill has been revoked from trust registry",
            )

        # Lookup in registry
        attestation = self.registry.lookup(skill.skill_id)
        if attestation is None:
            latency = (time.perf_counter() - t0) * 1000
            return IntegrityResult(
                skill_id=skill.skill_id,
                verdict=VerificationVerdict.NOT_IN_REGISTRY,
                expected_hash=None,
                actual_hash=actual_hash,
                latency_ms=latency,
                details="Skill not found in trust registry — unverified source",
            )

        # Compare hashes
        if actual_hash != attestation.content_hash:
            latency = (time.perf_counter() - t0) * 1000
            return IntegrityResult(
                skill_id=skill.skill_id,
                verdict=VerificationVerdict.HASH_MISMATCH,
                expected_hash=attestation.content_hash,
                actual_hash=actual_hash,
                latency_ms=latency,
                details=(
                    f"Content hash mismatch: expected {attestation.content_hash[:16]}... "
                    f"got {actual_hash[:16]}..."
                ),
            )

        latency = (time.perf_counter() - t0) * 1000
        return IntegrityResult(
            skill_id=skill.skill_id,
            verdict=VerificationVerdict.VERIFIED,
            expected_hash=attestation.content_hash,
            actual_hash=actual_hash,
            latency_ms=latency,
            details="Content hash matches trust registry",
        )
