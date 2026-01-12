from typing import List

from models.artifacts import CollectedArtifacts
from models.findings import Finding

from .cron import detect_dangerous_permissions, detect_world_writable_cron
from .groups import detect_privileged_groups
from .path import detect_writable_path
from .sudo import detect_sudo_privileges
from .suid import detect_high_risk_suid


def run_detectors(data: CollectedArtifacts) -> List[Finding]:
    findings = []
    findings.extend(detect_writable_path(data))
    findings.extend(detect_privileged_groups(data))
    findings.extend(detect_sudo_privileges(data))
    findings.extend(detect_world_writable_cron(data))
    findings.extend(detect_high_risk_suid(data))
    findings.extend(detect_dangerous_permissions(data))
    return findings


__all__ = ["run_detectors"]
