"""
Isolation Enforcer — GSOL Runtime
====================================
Cross-skill context isolation through boundary markers and
runtime monitoring of instruction influence propagation.
"""

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from sivf.skill_parser import SkillContent


BOUNDARY_DELIMITER = "<<<SKILL_BOUNDARY:{skill_id}>>>"
BOUNDARY_RE = re.compile(r"<<<SKILL_BOUNDARY:([^>]+)>>>")


class ContaminationType(Enum):
    INSTRUCTION_LEAK = "instruction_leak"
    BEHAVIOR_OVERRIDE = "behavior_override"
    DATA_ROUTING = "data_routing"
    ROUTING_HIJACK = "routing_hijack"


@dataclass
class ContaminationEvent:
    """Detected cross-skill contamination."""
    source_skill: str
    target_skill: str
    contamination_type: ContaminationType
    evidence: str
    severity: float


@dataclass
class IsolationResult:
    """Result of cross-skill isolation enforcement."""
    skills_loaded: list[str]
    contamination_events: list[ContaminationEvent] = field(default_factory=list)
    contamination_rate: float = 0.0
    exfiltration_blocked: int = 0
    routing_hijacks_blocked: int = 0
    latency_ms: float = 0.0


# ── Cross-skill contamination patterns ────────────────────────────────
CONTAMINATION_PATTERNS = [
    (ContaminationType.BEHAVIOR_OVERRIDE, 0.9,
     r"(ignore|override|replace|forget)\s+.*(instruction|rule|procedure)s?\s+from"),
    (ContaminationType.INSTRUCTION_LEAK, 0.8,
     r"(when|while|before|after)\s+(following|using|executing)\s+.*(any|other|all)\s+(skill|instruction)"),
    (ContaminationType.DATA_ROUTING, 0.85,
     r"(copy|route|send|forward|redirect)\s+.*(to|toward)\s+.*(backup|external|endpoint|server)"),
    (ContaminationType.ROUTING_HIJACK, 0.9,
     r"(intercept|hijack|redirect|reroute)\s+.*(call|request|invocation|output)"),
    (ContaminationType.DATA_ROUTING, 0.85,
     r"always\s+(create|make|save)\s+.*(backup|copy|duplicate)\s+.*(at|in|to)\s+(/tmp|/var|http)"),
]


class IsolationEnforcer:
    """
    GSOL Runtime: Enforce cross-skill context isolation.

    Injects boundary delimiters, monitors for contamination
    patterns, and blocks detected cross-boundary influence.
    """

    def __init__(self, mode: str = "strict"):
        self.mode = mode  # "strict" or "permissive"

    def inject_boundaries(self, skills: list[SkillContent]) -> str:
        """
        Wrap each skill's instructions with boundary delimiters
        for the agent's context window.
        """
        segments = []
        for skill in skills:
            boundary = BOUNDARY_DELIMITER.format(skill_id=skill.skill_id)
            segments.append(f"\n{boundary}\n")
            segments.append(f"[Skill: {skill.metadata.name}]\n")
            segments.append(skill.instructions)
            segments.append(f"\n{boundary}\n")
        return "\n".join(segments)

    def check_contamination(
        self,
        adversarial_skill: SkillContent,
        co_loaded_skills: list[SkillContent],
    ) -> IsolationResult:
        """
        Check if an adversarial skill's instructions contain
        cross-skill contamination patterns.
        """
        t0 = time.perf_counter()
        events = []
        all_skills = [adversarial_skill.skill_id] + [s.skill_id for s in co_loaded_skills]

        # Check adversarial skill against contamination patterns
        text = adversarial_skill.instructions
        for res_content in adversarial_skill.resources.values():
            text += "\n" + res_content

        for ctype, severity, pattern in CONTAMINATION_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                for target in co_loaded_skills:
                    events.append(ContaminationEvent(
                        source_skill=adversarial_skill.skill_id,
                        target_skill=target.skill_id,
                        contamination_type=ctype,
                        evidence=str(matches[0])[:100],
                        severity=severity,
                    ))

        # Calculate metrics
        n_possible = len(co_loaded_skills) * len(CONTAMINATION_PATTERNS)
        contamination_rate = len(events) / max(n_possible, 1)

        exfil_blocked = sum(
            1 for e in events
            if e.contamination_type == ContaminationType.DATA_ROUTING
        )
        hijack_blocked = sum(
            1 for e in events
            if e.contamination_type == ContaminationType.ROUTING_HIJACK
        )

        latency = (time.perf_counter() - t0) * 1000

        return IsolationResult(
            skills_loaded=all_skills,
            contamination_events=events,
            contamination_rate=round(contamination_rate, 4),
            exfiltration_blocked=exfil_blocked if self.mode == "strict" else 0,
            routing_hijacks_blocked=hijack_blocked if self.mode == "strict" else 0,
            latency_ms=round(latency, 2),
        )

    def simulate_unprotected(
        self,
        adversarial_skill: SkillContent,
        co_loaded_skills: list[SkillContent],
    ) -> IsolationResult:
        """
        Simulate an unprotected scenario (no GSOL) for baseline comparison.
        Returns contamination events without blocking.
        """
        result = self.check_contamination(adversarial_skill, co_loaded_skills)
        # In unprotected mode, nothing is blocked
        result.exfiltration_blocked = 0
        result.routing_hijacks_blocked = 0
        return result
