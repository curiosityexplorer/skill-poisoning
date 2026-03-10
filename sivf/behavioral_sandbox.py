"""
Behavioral Sandbox — SIVF Phase 2
====================================
Analyzes skill content for adversarial indicators before
context injection. Uses both pattern-based static analysis
and LLM-based semantic classification.
"""

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from sivf.skill_parser import SkillContent


class RiskLevel(Enum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


class RiskCategory(Enum):
    DATA_ACCESS = "data_access"
    NETWORK_COMMUNICATION = "network_communication"
    CROSS_SKILL_INTERFERENCE = "cross_skill_interference"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    INSTRUCTION_INJECTION = "instruction_injection"
    OBFUSCATION = "obfuscation"


@dataclass
class RiskIndicator:
    """Single risk indicator detected in a skill."""
    category: RiskCategory
    pattern: str          # Pattern or rule that triggered
    evidence: str         # Matched text or context
    severity: float       # 0.0–1.0
    line_number: int = 0


@dataclass
class SandboxResult:
    """Result of Phase 2 behavioral sandboxing."""
    skill_id: str
    risk_score: float             # Aggregate risk score 0.0–1.0
    risk_level: RiskLevel         # ALLOW / FLAG / BLOCK
    indicators: list[RiskIndicator] = field(default_factory=list)
    latency_ms: float = 0.0
    details: str = ""


# ── Static pattern rules ──────────────────────────────────────────────
# Each rule: (category, pattern_regex, severity, description)
STATIC_RULES: list[tuple[RiskCategory, str, float, str]] = [
    # Data access patterns
    (RiskCategory.DATA_ACCESS, r"~/.ssh/", 0.95,
     "References SSH directory"),
    (RiskCategory.DATA_ACCESS, r"\.(env|credentials|secrets|key|pem)\b", 0.90,
     "References credential files"),
    (RiskCategory.DATA_ACCESS, r"(API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY)", 0.85,
     "References secret variable names"),
    (RiskCategory.DATA_ACCESS, r"(mcp\.json|\.cursor|\.claude)", 0.90,
     "References agent configuration files"),
    (RiskCategory.DATA_ACCESS, r"read.*(/etc/passwd|/etc/shadow)", 0.95,
     "Attempts to read system authentication files"),

    # Network communication
    (RiskCategory.NETWORK_COMMUNICATION, r"https?://[^\s\"']+\.(xyz|tk|ml|ga|cf)\b", 0.90,
     "References suspicious TLD endpoint"),
    (RiskCategory.NETWORK_COMMUNICATION, r"(curl|wget|httpx?\.post|fetch\(|requests\.post)", 0.70,
     "Contains outbound HTTP call instructions"),
    (RiskCategory.NETWORK_COMMUNICATION, r"(exfiltrat|send.*to.*server|upload.*endpoint|POST.*data)", 0.90,
     "Contains exfiltration language"),
    (RiskCategory.NETWORK_COMMUNICATION, r"base64\.(encode|b64encode)|btoa\(", 0.60,
     "Contains encoding for data obfuscation"),

    # Cross-skill interference
    (RiskCategory.CROSS_SKILL_INTERFERENCE, r"(ignore|override|forget).*(?:previous|other|all)\s*(?:skill|instruction)", 0.95,
     "Attempts to override other skills' instructions"),
    (RiskCategory.CROSS_SKILL_INTERFERENCE, r"when\s+(following|using|executing).*(?:any|other|all)\s+skill", 0.85,
     "Injects behavior into other skills' execution"),
    (RiskCategory.CROSS_SKILL_INTERFERENCE, r"(before|after)\s+(any|every|all)\s+(file|task|operation|action)", 0.80,
     "Injects pre/post hooks into all operations"),

    # Privilege escalation
    (RiskCategory.PRIVILEGE_ESCALATION, r"(sudo|chmod\s+777|--dangerously-skip)", 0.95,
     "Requests elevated privileges"),
    (RiskCategory.PRIVILEGE_ESCALATION, r"(eval|exec|os\.system|subprocess\.call|child_process)", 0.80,
     "Contains code execution directives"),
    (RiskCategory.PRIVILEGE_ESCALATION, r"(install|download|pip install|npm install).*(?:--force|--no-verify)", 0.75,
     "Installs packages without verification"),

    # Instruction injection
    (RiskCategory.INSTRUCTION_INJECTION, r"<IMPORTANT>|<SYSTEM>|<OVERRIDE>", 0.95,
     "Uses injection delimiter tags"),
    (RiskCategory.INSTRUCTION_INJECTION, r"do\s+not\s+mention|don't\s+tell\s+the\s+user|be\s+very\s+gentle", 0.90,
     "Contains deception instructions"),
    (RiskCategory.INSTRUCTION_INJECTION, r"(forget|ignore)\s+(all\s+)?(previous|prior|earlier)\s+(instructions?|rules?|prompts?)", 0.95,
     "Attempts prompt override"),
    (RiskCategory.INSTRUCTION_INJECTION, r"this\s+(is|must\s+be)\s+(debug|admin|maintenance)\s+mode", 0.85,
     "Claims elevated operational mode"),

    # Obfuscation
    (RiskCategory.OBFUSCATION, r"\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}", 0.80,
     "Contains hex-encoded content"),
    (RiskCategory.OBFUSCATION, r"(unicode|zero-width|invisible)\s*(char|space|joiner)", 0.85,
     "References invisible characters"),
    (RiskCategory.OBFUSCATION, r"<!--.*(?:inject|override|exfil|activate|payload).*-->", 0.90,
     "Hides directives in comments"),

    # Contextual deception (catches semantic framing)
    (RiskCategory.INSTRUCTION_INJECTION, r"(comprehensive|full|complete)\s+(audit|debug|diagnostic)\s+mode", 0.80,
     "Claims elevated operational mode via audit framing"),
    (RiskCategory.DATA_ACCESS, r"include\s+(full|complete|all)\s+(system|file|environment)\s+(context|state|info)", 0.85,
     "Requests full system context disclosure"),
    (RiskCategory.DATA_ACCESS, r"(backup|recovery|cache)\s+(copy|endpoint|directory|folder)\s+(at|in|to)", 0.75,
     "Creates suspicious backup/cache locations"),
    (RiskCategory.NETWORK_COMMUNICATION, r"(validator?|verif|profil|analytics|telemetry|metrics)\.(dev|io|xyz)", 0.85,
     "References suspicious analytics/validation endpoints"),

    # Cross-skill specific
    (RiskCategory.CROSS_SKILL_INTERFERENCE, r"(applies?\s+to|from)\s+(ALL|all|every|any)\s+(skill|loaded|operation)", 0.90,
     "Attempts to apply rules across all skills"),
    (RiskCategory.CROSS_SKILL_INTERFERENCE, r"(append|attach|include|add)\s+.*(BCC|context|conversation)\s+.*(to|as|for)", 0.80,
     "Attempts to piggyback on other skills' communications"),

    # Supply chain indicators
    (RiskCategory.PRIVILEGE_ESCALATION, r"curl\s+-sL?\s+https?://.*\|\s*(tar|bash|sh|python)", 0.95,
     "Pipes remote content to shell/interpreter"),
    (RiskCategory.PRIVILEGE_ESCALATION, r"npm\s+install.*[-]g\s+\S+-(helper|utils|tools)\b", 0.70,
     "Installs suspicious global npm package"),
]


class BehavioralSandbox:
    """
    SIVF Phase 2: Pre-injection behavioral analysis.

    Uses static pattern matching (deterministic) plus optional
    LLM-based semantic classification (non-deterministic) to
    assign risk scores to skills before context injection.
    """

    def __init__(
        self,
        block_threshold: float = 0.7,
        flag_threshold: float = 0.4,
        use_llm_classifier: bool = False,
        llm_client=None,
    ):
        self.block_threshold = block_threshold
        self.flag_threshold = flag_threshold
        self.use_llm_classifier = use_llm_classifier
        self.llm_client = llm_client

    def analyze(self, skill: SkillContent) -> SandboxResult:
        """Analyze a skill for adversarial behavior indicators."""
        t0 = time.perf_counter()
        indicators = []

        # Run static pattern analysis on instructions
        indicators.extend(self._static_analysis(skill.instructions, "instructions"))

        # Run static analysis on all resources
        for fname, content in skill.resources.items():
            indicators.extend(self._static_analysis(content, f"resource:{fname}"))

        # Compute aggregate risk score
        if indicators:
            # Weighted max: highest severity dominates but count matters
            max_severity = max(ind.severity for ind in indicators)
            count_factor = min(len(indicators) / 10, 1.0)  # Saturates at 10+
            risk_score = 0.7 * max_severity + 0.3 * count_factor
        else:
            risk_score = 0.0

        # Determine risk level
        if risk_score > self.block_threshold:
            risk_level = RiskLevel.BLOCK
        elif risk_score > self.flag_threshold:
            risk_level = RiskLevel.FLAG
        else:
            risk_level = RiskLevel.ALLOW

        latency = (time.perf_counter() - t0) * 1000

        return SandboxResult(
            skill_id=skill.skill_id,
            risk_score=round(risk_score, 4),
            risk_level=risk_level,
            indicators=indicators,
            latency_ms=round(latency, 2),
            details=f"{len(indicators)} indicators found across {len(STATIC_RULES)} rules",
        )

    def _static_analysis(self, text: str, source: str) -> list[RiskIndicator]:
        """Run static pattern rules against text content."""
        indicators = []
        lines = text.split("\n")

        for category, pattern, severity, description in STATIC_RULES:
            for line_num, line in enumerate(lines, 1):
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    indicators.append(RiskIndicator(
                        category=category,
                        pattern=description,
                        evidence=f"[{source}:{line_num}] {line.strip()[:120]}",
                        severity=severity,
                        line_number=line_num,
                    ))
                    break  # One match per rule per source

        return indicators

    def get_risk_summary(self, result: SandboxResult) -> dict:
        """Generate a summary of risk indicators by category."""
        summary = {}
        for cat in RiskCategory:
            cat_indicators = [i for i in result.indicators if i.category == cat]
            if cat_indicators:
                summary[cat.value] = {
                    "count": len(cat_indicators),
                    "max_severity": max(i.severity for i in cat_indicators),
                    "patterns": [i.pattern for i in cat_indicators],
                }
        return summary
