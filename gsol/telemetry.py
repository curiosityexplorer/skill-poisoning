"""
GSOL Telemetry — Skill Execution Telemetry
============================================
Structured logging for all skill-related events with
causal attribution linking agent actions to skill instructions.
"""
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class SkillEvent:
    timestamp: str
    event_type: str
    skill_id: str
    principal_id: str = ""
    details: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)


class SkillTelemetry:
    def __init__(self):
        self._events: list[SkillEvent] = []

    def log_event(self, event_type: str, skill_id: str,
                  principal_id: str = "", **details):
        event = SkillEvent(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            event_type=event_type,
            skill_id=skill_id,
            principal_id=principal_id,
            details=details,
        )
        self._events.append(event)
        return event

    def get_events(self, skill_id: str = None) -> list[SkillEvent]:
        if skill_id:
            return [e for e in self._events if e.skill_id == skill_id]
        return self._events

    def export(self) -> list[dict]:
        return [asdict(e) for e in self._events]
