import os
from typing import List

from models.artifacts import CollectedArtifacts
from models.findings import Finding, create_finding


def _is_high_risk(binary: str) -> bool:
    name = binary.lower()
    exact = {
        "bash",
        "sh",
        "dash",
        "zsh",
        "ksh",
        "busybox",
        "find",
        "vim",
        "vi",
        "nvim",
        "less",
        "more",
        "nano",
        "tar",
        "nmap",
    }
    prefixes = {"python", "perl", "ruby", "lua", "node", "php"}
    if name in exact:
        return True
    return any(name.startswith(prefix) for prefix in prefixes)


def detect_high_risk_suid(data: CollectedArtifacts) -> List[Finding]:
    matches = []
    for meta in data.suid.suid_files:
        base = os.path.basename(meta.path)
        if _is_high_risk(base):
            matches.append(meta)
    if not matches:
        return []
    evidence = [f"{m.path} | {m.permissions} | {m.owner_user}:{m.owner_group}" for m in matches]
    metadata = {"binaries": [m.path for m in matches], "count": len(matches)}
    return [
        create_finding(
            category="SUID",
            severity="HIGH",
            title="High-risk SUID binaries",
            description="SUID binaries with elevated exploitation potential are present.",
            evidence=evidence,
            risk="SUID binaries may allow privilege escalation if misused or vulnerable.",
            mitigation="Review necessity of SUID bits and remove or restrict where possible.",
            confidence="MEDIUM",
            metadata=metadata,
        )
    ]
