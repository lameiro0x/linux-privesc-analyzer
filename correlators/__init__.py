import os
from typing import List, Optional

from models.artifacts import CollectedArtifacts, FileMetadata
from models.findings import Finding, create_finding


def run_correlations(data: CollectedArtifacts, findings: List[Finding]) -> List[Finding]:
    correlated = []
    correlated.extend(_correlate_writable_path_suid(data, findings))
    correlated.extend(_correlate_privileged_group_sudo(data, findings))
    correlated.extend(_correlate_docker_group_binary(data, findings))
    correlated.extend(_correlate_writable_cron_dirs(data, findings))
    return correlated


def _correlate_writable_path_suid(data: CollectedArtifacts, findings: List[Finding]) -> List[Finding]:
    path_finding = _first_finding(findings, category="PATH", title="Writable PATH directory")
    if path_finding is None:
        return []
    if not data.suid.suid_files:
        return []
    writable = sorted(set(data.env.writable_path_entries))
    suid_paths = [meta.path for meta in data.suid.suid_files]
    sample = _limit_list(suid_paths, 5)
    evidence = [f"PATH writable: {entry}" for entry in writable]
    evidence.append(f"SUID count: {len(suid_paths)}")
    evidence.extend([f"SUID: {path}" for path in sample])
    components = _component_ids([path_finding] + _findings_by_category(findings, "SUID"))
    return [
        create_finding(
            category="CORRELATED",
            severity="HIGH",
            title="Writable PATH with SUID binaries present",
            description="Writable PATH entries combined with SUID binaries increase the impact of path hijacking.",
            evidence=evidence,
            risk="A writable PATH can allow execution of attacker-controlled binaries in the presence of privileged SUID programs.",
            mitigation="Remove write access from PATH entries and reduce unnecessary SUID binaries.",
            confidence="MEDIUM",
            metadata={
                "correlated": True,
                "rule": "writable_path_and_suid",
                "components": components,
                "writable_entries": writable,
                "suid_count": len(suid_paths),
            },
        )
    ]


def _correlate_privileged_group_sudo(
    data: CollectedArtifacts, findings: List[Finding]
) -> List[Finding]:
    group_finding = _first_finding(findings, category="GROUPS", title="Privileged group membership")
    if group_finding is None:
        return []
    if not _sudo_installed(data):
        return []
    evidence = [f"Group: {entry}" for entry in group_finding.evidence]
    evidence.append("Sudo: installed")
    components = _component_ids([group_finding] + _findings_by_category(findings, "SUDO"))
    return [
        create_finding(
            category="CORRELATED",
            severity="HIGH",
            title="Privileged groups with sudo available",
            description="Privileged group membership combined with sudo availability increases escalation risk.",
            evidence=evidence,
            risk="Privileged group access and sudo availability can enable administrative actions if misconfigured.",
            mitigation="Restrict privileged group membership and review sudo configuration.",
            confidence="MEDIUM",
            metadata={
                "correlated": True,
                "rule": "privileged_groups_and_sudo",
                "components": components,
                "sudo_return_code": data.sudo.return_code,
            },
        )
    ]


def _correlate_docker_group_binary(
    data: CollectedArtifacts, findings: List[Finding]
) -> List[Finding]:
    group_finding = _first_finding(findings, category="GROUPS", title="Privileged group membership")
    if group_finding is None:
        return []
    docker_group = _find_group(data, "docker")
    if docker_group is None:
        return []
    docker_path = _find_binary_in_paths("docker", data.env.path_entries)
    if docker_path is None:
        return []
    evidence = [f"Group: docker({docker_group.gid})", f"Docker binary: {docker_path}"]
    components = _component_ids([group_finding])
    return [
        create_finding(
            category="CORRELATED",
            severity="HIGH",
            title="Docker group with docker binary present",
            description="Docker group membership with the docker binary present can enable container-based privilege escalation.",
            evidence=evidence,
            risk="Docker access often allows host-level control through privileged containers or mounted filesystems.",
            mitigation="Remove unnecessary docker group membership and restrict docker usage.",
            confidence="HIGH",
            metadata={
                "correlated": True,
                "rule": "docker_group_and_binary",
                "components": components,
                "docker_path": docker_path,
            },
        )
    ]


def _correlate_writable_cron_dirs(
    data: CollectedArtifacts, findings: List[Finding]
) -> List[Finding]:
    cron_related = _cron_related_findings(findings)
    writable_dirs = _writable_cron_dirs_with_jobs(data)
    if not cron_related:
        return []
    if not writable_dirs:
        return []
    components = _component_ids(cron_related)
    evidence = []
    for meta, jobs in writable_dirs:
        evidence.append(f"Cron dir: {_format_meta(meta)}")
        job_paths = [entry.path for entry in jobs]
        sample = _limit_list(job_paths, 5)
        evidence.append(f"Cron jobs: {', '.join(sample)}")
    return [
        create_finding(
            category="CORRELATED",
            severity="HIGH",
            title="Writable cron directories with jobs present",
            description="Writable cron directories that contain jobs increase the risk of cron-based escalation.",
            evidence=evidence,
            risk="Writable cron directories can allow insertion or modification of scheduled tasks.",
            mitigation="Harden cron directory permissions and validate cron job ownership.",
            confidence="MEDIUM",
            metadata={
                "correlated": True,
                "rule": "writable_cron_dirs_with_jobs",
                "components": components,
                "cron_dirs": [meta.path for meta, _ in writable_dirs],
            },
        )
    ]


def _sudo_installed(data: CollectedArtifacts) -> bool:
    if data.sudo.return_code == -1 and "not found" in (data.sudo.stderr or "").lower():
        return False
    return True


def _find_binary_in_paths(name: str, paths: List[str]) -> Optional[str]:
    for entry in paths:
        if not entry:
            continue
        candidate = os.path.join(entry, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _find_group(data: CollectedArtifacts, group_name: str):
    for group in data.user.groups:
        if group.name.lower() == group_name.lower():
            return group
    return None


def _cron_related_findings(findings: List[Finding]) -> List[Finding]:
    matches = []
    for finding in findings:
        if finding.category == "CRON":
            matches.append(finding)
            continue
        if finding.category == "PERMISSIONS":
            if any(evidence.startswith("cron:") for evidence in finding.evidence):
                matches.append(finding)
    return matches


def _writable_cron_dirs_with_jobs(data: CollectedArtifacts):
    user_uid = data.user.uid
    user_gids = {g.gid for g in data.user.groups}
    results = []
    for cron_dir in data.cron.cron_dirs:
        meta = cron_dir.metadata
        if meta is None or meta.type != "dir":
            continue
        if not _user_can_write(meta, user_uid, user_gids):
            continue
        jobs = [entry for entry in cron_dir.entries if entry.type == "file"]
        if not jobs:
            continue
        results.append((meta, jobs))
    return results


def _user_can_write(meta: FileMetadata, user_uid: int, user_gids) -> bool:
    mode = _parse_mode(meta.permissions)
    if meta.owner_uid == user_uid and (mode & 0o200):
        return True
    if meta.owner_gid in user_gids and (mode & 0o020):
        return True
    if mode & 0o002:
        return True
    return False


def _parse_mode(perm: str) -> int:
    try:
        return int(perm, 8)
    except Exception:
        return 0


def _format_meta(meta: FileMetadata) -> str:
    return f"{meta.path} | {meta.permissions} | {meta.owner_user}:{meta.owner_group}"


def _limit_list(items: List[str], limit: int) -> List[str]:
    if len(items) <= limit:
        return list(items)
    return list(items[:limit]) + [f"... ({len(items) - limit} more)"]


def _first_finding(findings: List[Finding], category: str, title: str) -> Optional[Finding]:
    for finding in findings:
        if finding.category == category and finding.title == title:
            return finding
    return None


def _findings_by_category(findings: List[Finding], category: str) -> List[Finding]:
    return [finding for finding in findings if finding.category == category]


def _component_ids(findings: List[Finding]) -> List[str]:
    ids = sorted({finding.id for finding in findings})
    return ids


__all__ = ["run_correlations"]
