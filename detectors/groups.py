from typing import List

from models.artifacts import CollectedArtifacts
from models.findings import Finding, create_finding


def detect_privileged_groups(data: CollectedArtifacts) -> List[Finding]:
    privileged = {
        "sudo",
        "wheel",
        "docker",
        "adm",
        "lxd",
        "disk",
        "shadow",
        "root",
        "systemd-journal",
        "lpadmin",
    }
    high_risk = {"sudo", "wheel", "docker", "lxd", "disk", "shadow", "root"}
    matches = []
    for group in data.user.groups:
        if group.name.lower() in privileged:
            matches.append(group)
    if not matches:
        return []
    severity = "HIGH" if any(g.name.lower() in high_risk for g in matches) else "MEDIUM"
    evidence = [f"{g.name}({g.gid})" for g in matches]
    metadata = {"groups": [{"name": g.name, "gid": g.gid} for g in matches], "count": len(matches)}
    return [
        create_finding(
            category="GROUPS",
            severity=severity,
            title="Privileged group membership",
            description="User belongs to groups that commonly grant elevated access.",
            evidence=evidence,
            risk="Group membership can permit administrative actions or access to sensitive resources.",
            mitigation="Review and remove unnecessary privileged group memberships.",
            confidence="HIGH",
            metadata=metadata,
        )
    ]
