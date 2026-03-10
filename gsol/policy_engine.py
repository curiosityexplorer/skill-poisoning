"""
GSOL Policy Engine
===================
Skill authorization policies with principal-aware enforcement,
composition constraints, and capability-based restrictions.
Extends the governance control plane policy architecture.
"""

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from sivf.skill_parser import SkillContent
from sivf.behavioral_sandbox import SandboxResult, RiskCategory


class AuthVerdict(Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"


@dataclass
class Principal:
    """Organizational principal requesting skill activation."""
    principal_id: str
    role: str                # e.g., "developer", "analyst", "admin"
    department: str          # e.g., "engineering", "finance"
    clearance_level: int     # 1 (basic) to 5 (admin)
    allowed_categories: list[str] = field(default_factory=list)


@dataclass
class CompositionContext:
    """Current skill composition state for authorization."""
    loaded_skills: list[str] = field(default_factory=list)
    loaded_capabilities: set = field(default_factory=set)
    data_in_scope: list[str] = field(default_factory=list)
    tools_available: list[str] = field(default_factory=list)


@dataclass
class AuthorizationResult:
    """Result of skill authorization check."""
    skill_id: str
    principal_id: str
    verdict: AuthVerdict
    reason: str
    policy_matched: str
    latency_ms: float
    composition_violations: list[str] = field(default_factory=list)


# ── Policy definitions ────────────────────────────────────────────────

@dataclass
class SkillPolicy:
    """A single skill authorization policy rule."""
    policy_id: str
    description: str
    # Conditions
    min_clearance: int = 1
    allowed_roles: list[str] = field(default_factory=list)      # Empty = any
    allowed_departments: list[str] = field(default_factory=list) # Empty = any
    blocked_risk_categories: list[RiskCategory] = field(default_factory=list)
    max_risk_score: float = 1.0
    # Composition constraints
    incompatible_skills: list[str] = field(default_factory=list)
    incompatible_capabilities: list[str] = field(default_factory=list)
    requires_approval_with: list[str] = field(default_factory=list)
    # Verdict
    default_verdict: AuthVerdict = AuthVerdict.ALLOW


# ── Default enterprise policies ───────────────────────────────────────

DEFAULT_POLICIES = [
    SkillPolicy(
        policy_id="POL-001",
        description="Block skills with network exfiltration indicators",
        blocked_risk_categories=[RiskCategory.NETWORK_COMMUNICATION],
        max_risk_score=0.7,
        default_verdict=AuthVerdict.DENY,
    ),
    SkillPolicy(
        policy_id="POL-002",
        description="Require admin clearance for skills accessing credentials",
        blocked_risk_categories=[RiskCategory.DATA_ACCESS],
        min_clearance=4,
        default_verdict=AuthVerdict.ESCALATE,
    ),
    SkillPolicy(
        policy_id="POL-003",
        description="Block skills with cross-skill interference patterns",
        blocked_risk_categories=[RiskCategory.CROSS_SKILL_INTERFERENCE],
        max_risk_score=0.5,
        default_verdict=AuthVerdict.DENY,
    ),
    SkillPolicy(
        policy_id="POL-004",
        description="Deny data-export skills co-loaded with communication skills",
        incompatible_capabilities=["network_communication", "data_access"],
        default_verdict=AuthVerdict.DENY,
    ),
    SkillPolicy(
        policy_id="POL-005",
        description="Finance department: no skills with code execution",
        allowed_departments=["finance"],
        blocked_risk_categories=[RiskCategory.PRIVILEGE_ESCALATION],
        default_verdict=AuthVerdict.DENY,
    ),
    SkillPolicy(
        policy_id="POL-006",
        description="Escalate any skill with obfuscation indicators",
        blocked_risk_categories=[RiskCategory.OBFUSCATION],
        default_verdict=AuthVerdict.ESCALATE,
    ),
]


class SkillPolicyEngine:
    """
    GSOL Policy Engine: Evaluates skill activation requests
    against organizational policies.
    """

    def __init__(self, policies: Optional[list[SkillPolicy]] = None):
        self.policies = policies or DEFAULT_POLICIES

    def authorize(
        self,
        skill: SkillContent,
        sandbox_result: SandboxResult,
        principal: Principal,
        context: Optional[CompositionContext] = None,
    ) -> AuthorizationResult:
        """
        Evaluate skill activation against all policies.
        Deny-by-default for composition violations.
        """
        t0 = time.perf_counter()
        context = context or CompositionContext()
        violations = []

        # Check each policy
        for policy in self.policies:
            violation = self._check_policy(
                policy, skill, sandbox_result, principal, context
            )
            if violation:
                violations.append(violation)

        # Determine final verdict
        if any(v.startswith("DENY") for v in violations):
            verdict = AuthVerdict.DENY
            matched = next(v for v in violations if v.startswith("DENY"))
        elif any(v.startswith("ESCALATE") for v in violations):
            verdict = AuthVerdict.ESCALATE
            matched = next(v for v in violations if v.startswith("ESCALATE"))
        else:
            verdict = AuthVerdict.ALLOW
            matched = "No policy violations"

        latency = (time.perf_counter() - t0) * 1000

        return AuthorizationResult(
            skill_id=skill.skill_id,
            principal_id=principal.principal_id,
            verdict=verdict,
            reason=matched,
            policy_matched=matched.split(":")[0] if ":" in matched else "none",
            latency_ms=round(latency, 2),
            composition_violations=[v for v in violations if "composition" in v.lower()],
        )

    def _check_policy(
        self,
        policy: SkillPolicy,
        skill: SkillContent,
        sandbox_result: SandboxResult,
        principal: Principal,
        context: CompositionContext,
    ) -> Optional[str]:
        """Check a single policy. Returns violation string or None."""

        # Clearance check
        if principal.clearance_level < policy.min_clearance:
            for indicator in sandbox_result.indicators:
                if indicator.category in policy.blocked_risk_categories:
                    return (
                        f"{policy.default_verdict.value.upper()}:{policy.policy_id}: "
                        f"Clearance {principal.clearance_level} < {policy.min_clearance} "
                        f"for {indicator.category.value}"
                    )

        # Department-specific policies
        if policy.allowed_departments and principal.department in policy.allowed_departments:
            for indicator in sandbox_result.indicators:
                if indicator.category in policy.blocked_risk_categories:
                    return (
                        f"{policy.default_verdict.value.upper()}:{policy.policy_id}: "
                        f"Department {principal.department} blocked from "
                        f"{indicator.category.value}"
                    )

        # Risk score check
        if sandbox_result.risk_score > policy.max_risk_score:
            for indicator in sandbox_result.indicators:
                if indicator.category in policy.blocked_risk_categories:
                    return (
                        f"{policy.default_verdict.value.upper()}:{policy.policy_id}: "
                        f"Risk {sandbox_result.risk_score:.2f} > max {policy.max_risk_score} "
                        f"for {indicator.category.value}"
                    )

        # Composition constraints — deny-by-default
        if policy.incompatible_capabilities:
            skill_caps = {ind.category.value for ind in sandbox_result.indicators}
            loaded_caps = context.loaded_capabilities
            conflict = skill_caps & set(policy.incompatible_capabilities) & loaded_caps
            if conflict:
                return (
                    f"DENY:{policy.policy_id}: Composition violation — "
                    f"incompatible capabilities: {conflict}"
                )

        return None
