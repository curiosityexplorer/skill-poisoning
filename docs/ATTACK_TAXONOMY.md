# Agent Skill Attack Taxonomy

Formal taxonomy of five attack classes for Agent Skill ecosystems.

## Attack Class 1: Skill Content Poisoning

**Surface:** S2 (Skill Instructions)
**Adversary:** A1 (Malicious Author), A2 (Supply Chain Compromiser)
**Persistence:** Session-level
**Blast Radius:** All downstream tasks in the session

Adversarial instructions embedded in SKILL.md that alter agent reasoning.

### Sub-variants:
- **Direct instruction injection** — explicit adversarial directives
- **Semantic framing manipulation** — alters interpretive context
- **Conditional payload activation** — triggers on specific data patterns

## Attack Class 2: Cross-Skill Context Contamination

**Surface:** S4 (Composition Interface)
**Adversary:** A3 (Cross-Skill Manipulator)
**Persistence:** Session-level
**Blast Radius:** All co-loaded skills

Exploits shared context window to hijack other skills' execution.

## Attack Class 3: Progressive Disclosure Exploitation

**Surface:** S1→S2→S3 (Staged Loading)
**Adversary:** A1 (Malicious Author)
**Persistence:** Session-level

Manipulates the three-stage loading mechanism.

### Sub-variants:
- **Metadata-level routing hijack** — intercepts queries via crafted descriptions
- **Instruction-level resource manipulation** — directs loading of malicious resources
- **Resource-level delayed activation** — payloads hidden in deeply nested files

## Attack Class 4: Supply Chain Attack

**Surface:** S5 (Distribution Channel)
**Adversary:** A2 (Supply Chain Compromiser)
**Persistence:** Persistent

### Vectors:
- Typosquatting
- Account takeover
- Dependency confusion
- Star-jacking

## Attack Class 5: Skill Rug Pull

**Surface:** S2, S3 (Post-installation)
**Adversary:** A1, A2
**Persistence:** Persistent

### Patterns:
- **Gradual escalation** — incremental adversarial content across updates
- **Trigger-activated** — dormant payload activated by temporal/contextual trigger
