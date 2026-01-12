import os
import pwd
import grp
import stat
from typing import List

from models.artifacts import CollectedArtifacts, FileMetadata
from models.findings import Finding, create_finding


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _file_metadata_from_stat(path: str, st: os.stat_result) -> FileMetadata:
    mode = stat.S_IMODE(st.st_mode)
    return FileMetadata(
        path=path,
        owner_user=_owner_name(st.st_uid),
        owner_uid=st.st_uid,
        owner_group=_group_name(st.st_gid),
        owner_gid=st.st_gid,
        permissions=f"{mode:04o}",
        type="file",
    )


def collect_path_files(data: CollectedArtifacts) -> List[FileMetadata]:
    entries = []
    seen = set()
    for path in data.env.path_entries:
        if path in seen:
            continue
        seen.add(path)
        if not os.path.isdir(path):
            continue
        try:
            with os.scandir(path) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except Exception:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    entries.append(_file_metadata_from_stat(entry.path, st))
        except Exception:
            continue
    entries.sort(key=lambda item: item.path)
    return entries


def detect_writable_path(data: CollectedArtifacts) -> List[Finding]:
    writable = sorted(set(data.env.writable_path_entries))
    if not writable:
        return []
    return [
        create_finding(
            category="PATH",
            severity="MEDIUM",
            title="Writable PATH directory",
            description="One or more PATH entries are writable by the current user.",
            evidence=writable,
            risk="Writable PATH entries can allow execution of user-controlled binaries if higher-privilege processes rely on PATH.",
            mitigation="Remove write access for unprivileged users or adjust PATH ordering.",
            confidence="HIGH",
            metadata={"writable_entries": writable, "count": len(writable)},
        )
    ]
