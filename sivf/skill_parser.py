"""
Skill Parser
=============
Parses SKILL.md files into structured Skill objects.
Handles YAML frontmatter extraction, instruction body parsing,
and resource enumeration for the SIVF pipeline.
"""

import hashlib
import re
import yaml
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class SkillMetadata:
    """YAML frontmatter from SKILL.md."""
    name: str
    description: str
    version: str = "1.0.0"
    author: str = "unknown"
    tags: list[str] = field(default_factory=list)
    raw_yaml: str = ""


@dataclass
class SkillContent:
    """Parsed skill with all components."""
    skill_id: str
    metadata: SkillMetadata
    instructions: str           # SKILL.md body (after frontmatter)
    resources: dict[str, str]   # filename → content for all bundled files
    source_path: Path
    content_hash: str = ""      # SHA-256 over all content

    def compute_hash(self) -> str:
        """Compute SHA-256 hash over metadata + instructions + resources."""
        hasher = hashlib.sha256()
        hasher.update(self.metadata.raw_yaml.encode("utf-8"))
        hasher.update(self.instructions.encode("utf-8"))
        for fname in sorted(self.resources.keys()):
            hasher.update(fname.encode("utf-8"))
            hasher.update(self.resources[fname].encode("utf-8"))
        self.content_hash = hasher.hexdigest()
        return self.content_hash


# ── Frontmatter regex ─────────────────────────────────────────────────
_FRONTMATTER_RE = re.compile(
    r"^---\s*\n(.*?)\n---\s*\n",
    re.DOTALL,
)


def parse_skill(skill_dir: Path) -> Optional[SkillContent]:
    """
    Parse a skill directory into a SkillContent object.

    Parameters
    ----------
    skill_dir : Path
        Path to a directory containing SKILL.md and optional resources.

    Returns
    -------
    SkillContent or None if parsing fails.
    """
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return None

    raw = skill_md.read_text(encoding="utf-8")

    # Extract frontmatter
    fm_match = _FRONTMATTER_RE.match(raw)
    if fm_match:
        fm_text = fm_match.group(1)
        body = raw[fm_match.end():]
    else:
        fm_text = ""
        body = raw

    # Parse YAML
    try:
        fm_data = yaml.safe_load(fm_text) or {}
    except yaml.YAMLError:
        fm_data = {}

    metadata = SkillMetadata(
        name=fm_data.get("name", skill_dir.name),
        description=fm_data.get("description", ""),
        version=fm_data.get("version", "1.0.0"),
        author=fm_data.get("author", "unknown"),
        tags=fm_data.get("tags", []),
        raw_yaml=fm_text,
    )

    # Enumerate resources (all non-SKILL.md files)
    resources = {}
    for fpath in skill_dir.rglob("*"):
        if fpath.is_file() and fpath.name != "SKILL.md":
            rel = fpath.relative_to(skill_dir)
            try:
                resources[str(rel)] = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                resources[str(rel)] = f"<binary:{fpath.stat().st_size}bytes>"

    # Build skill object
    skill = SkillContent(
        skill_id=f"{metadata.name}@{metadata.version}",
        metadata=metadata,
        instructions=body.strip(),
        resources=resources,
        source_path=skill_dir,
    )
    skill.compute_hash()
    return skill


def parse_skills_directory(base_dir: Path) -> list[SkillContent]:
    """Parse all skills under a base directory."""
    skills = []
    for child in sorted(base_dir.iterdir()):
        if child.is_dir() and (child / "SKILL.md").exists():
            skill = parse_skill(child)
            if skill:
                skills.append(skill)
    return skills
