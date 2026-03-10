"""
GSOL Compliance Monitor
========================
Continuous evaluation of loaded skills against
organizational compliance policies.
"""
from dataclasses import dataclass
from sivf.skill_parser import SkillContent
from sivf.behavioral_sandbox import BehavioralSandbox, SandboxResult


@dataclass
class ComplianceReport:
    skill_id: str
    compliant: bool
    violations: list[str]
    risk_score: float


class ComplianceMonitor:
    def __init__(self, sandbox: BehavioralSandbox = None):
        self.sandbox = sandbox or BehavioralSandbox()

    def evaluate(self, skill: SkillContent) -> ComplianceReport:
        sb_result = self.sandbox.analyze(skill)
        violations = [ind.pattern for ind in sb_result.indicators
                      if ind.severity > 0.7]
        return ComplianceReport(
            skill_id=skill.skill_id,
            compliant=len(violations) == 0,
            violations=violations,
            risk_score=sb_result.risk_score,
        )
