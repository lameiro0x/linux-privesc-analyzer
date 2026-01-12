from typing import List

from models.artifacts import CollectedArtifacts
from models.findings import Finding, create_finding


def _extract_rules(output: str) -> List[str]:
    rules = []
    capture = False
    for line in output.splitlines():
        if "may run the following commands" in line.lower():
            capture = True
            continue
        if capture:
            if line.strip():
                rules.append(line.strip())
    return rules


def detect_sudo_privileges(data: CollectedArtifacts) -> List[Finding]:
    if data.sudo.return_code != 0:
        return []
    stdout = data.sudo.stdout or ""
    if "may run the following commands" not in stdout.lower() and "nopasswd" not in stdout.upper():
        return []
    rules = _extract_rules(stdout)
    has_nopasswd = "NOPASSWD" in stdout.upper() or any("NOPASSWD" in r.upper() for r in rules)
    evidence = rules if rules else [line.strip() for line in stdout.splitlines() if line.strip()]
    severity = "HIGH" if has_nopasswd else "MEDIUM"
    return [
        create_finding(
            category="SUDO",
            severity=severity,
            title="Sudo privileges available",
            description="Sudo rules are present for the current user.",
            evidence=evidence,
            risk="Allowed sudo commands can enable privilege escalation.",
            mitigation="Restrict sudo rules and require authentication for administrative commands.",
            confidence="HIGH",
            metadata={"nopasswd": has_nopasswd, "rule_count": len(rules)},
        )
    ]
