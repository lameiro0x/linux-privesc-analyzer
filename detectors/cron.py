from typing import List, Set

from models.artifacts import CollectedArtifacts, FileMetadata
from models.findings import Finding, create_finding

from .path import collect_path_files


def _parse_mode(perm: str) -> int:
    try:
        return int(perm, 8)
    except Exception:
        return 0


def _is_world_writable(meta: FileMetadata) -> bool:
    return (_parse_mode(meta.permissions) & 0o002) != 0


def _user_can_write(meta: FileMetadata, user_uid: int, user_gids: Set[int]) -> bool:
    mode = _parse_mode(meta.permissions)
    if meta.owner_uid == user_uid and (mode & 0o200):
        return True
    if meta.owner_gid in user_gids and (mode & 0o020):
        return True
    if mode & 0o002:
        return True
    return False


def _format_meta(meta: FileMetadata) -> str:
    return f"{meta.path} | {meta.permissions} | {meta.owner_user}:{meta.owner_group}"


def detect_world_writable_cron(data: CollectedArtifacts) -> List[Finding]:
    matches = []
    crontab = data.cron.crontab
    if crontab.metadata and crontab.metadata.type == "file" and _is_world_writable(crontab.metadata):
        matches.append(crontab.metadata)
    for cron_dir in data.cron.cron_dirs:
        if cron_dir.metadata and cron_dir.metadata.type == "dir" and _is_world_writable(cron_dir.metadata):
            matches.append(cron_dir.metadata)
        for entry in cron_dir.entries:
            if entry.type == "file" and _is_world_writable(entry):
                matches.append(entry)
    if not matches:
        return []
    evidence = [_format_meta(meta) for meta in matches]
    return [
        create_finding(
            category="CRON",
            severity="HIGH",
            title="World-writable cron content",
            description="Cron files or directories are writable by any user.",
            evidence=evidence,
            risk="World-writable cron entries can be modified to run attacker-controlled commands.",
            mitigation="Remove world-write permissions and validate cron ownership.",
            confidence="HIGH",
            metadata={"paths": [m.path for m in matches], "count": len(matches)},
        )
    ]


def detect_dangerous_permissions(data: CollectedArtifacts) -> List[Finding]:
    user_uid = data.user.uid
    user_gids = {g.gid for g in data.user.groups}
    cron_items = []
    crontab = data.cron.crontab
    if crontab.metadata and crontab.metadata.type == "file":
        if _user_can_write(crontab.metadata, user_uid, user_gids) and not _is_world_writable(
            crontab.metadata
        ):
            cron_items.append(crontab.metadata)
    for cron_dir in data.cron.cron_dirs:
        for entry in cron_dir.entries:
            if entry.type != "file":
                continue
            if _user_can_write(entry, user_uid, user_gids) and not _is_world_writable(entry):
                cron_items.append(entry)
    path_items = []
    for entry in collect_path_files(data):
        if not _user_can_write(entry, user_uid, user_gids):
            continue
        if entry.owner_uid == user_uid and not _is_world_writable(entry):
            continue
        path_items.append(entry)
    if not cron_items and not path_items:
        return []
    evidence = [f"cron: {_format_meta(m)}" for m in cron_items] + [
        f"path: {_format_meta(m)}" for m in path_items
    ]
    return [
        create_finding(
            category="PERMISSIONS",
            severity="MEDIUM",
            title="Writable files under cron or PATH directories",
            description="Files within cron or PATH directories are writable by the current user.",
            evidence=evidence,
            risk="Writable files in execution paths can be modified to execute attacker-controlled code.",
            mitigation="Fix ownership and permissions for cron and PATH files.",
            confidence="MEDIUM",
            metadata={
                "cron_paths": [m.path for m in cron_items],
                "path_paths": [m.path for m in path_items],
                "count": len(cron_items) + len(path_items),
            },
        )
    ]
