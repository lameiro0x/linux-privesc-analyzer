from dataclasses import dataclass
from typing import List, Optional


@dataclass
class GroupInfo:
    name: str
    gid: int

    def to_dict(self) -> dict:
        return {"name": self.name, "gid": self.gid}


@dataclass
class UserContext:
    username: str
    uid: int
    euid: int
    home: str
    groups: List[GroupInfo]

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "uid": self.uid,
            "euid": self.euid,
            "home": self.home,
            "groups": [g.to_dict() for g in self.groups],
        }


@dataclass
class EnvContext:
    path_entries: List[str]
    writable_path_entries: List[str]

    def to_dict(self) -> dict:
        return {
            "path_entries": list(self.path_entries),
            "writable_path_entries": list(self.writable_path_entries),
        }


@dataclass
class CommandResult:
    command: List[str]
    stdout: str
    stderr: str
    return_code: int

    def to_dict(self) -> dict:
        return {
            "command": list(self.command),
            "stdout": self.stdout,
            "stderr": self.stderr,
            "return_code": self.return_code,
        }


@dataclass
class FileMetadata:
    path: str
    owner_user: str
    owner_uid: int
    owner_group: str
    owner_gid: int
    permissions: str
    type: str

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "owner_user": self.owner_user,
            "owner_uid": self.owner_uid,
            "owner_group": self.owner_group,
            "owner_gid": self.owner_gid,
            "permissions": self.permissions,
            "type": self.type,
        }


@dataclass
class FileArtifact:
    path: str
    present: bool
    metadata: Optional[FileMetadata]
    error: Optional[str]

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "present": self.present,
            "metadata": self.metadata.to_dict() if self.metadata else None,
            "error": self.error,
        }


@dataclass
class CronDirectory:
    path: str
    present: bool
    metadata: Optional[FileMetadata]
    entries: List[FileMetadata]
    error: Optional[str]

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "present": self.present,
            "metadata": self.metadata.to_dict() if self.metadata else None,
            "entries": [e.to_dict() for e in self.entries],
            "error": self.error,
        }


@dataclass
class CronArtifacts:
    crontab: FileArtifact
    cron_dirs: List[CronDirectory]

    def to_dict(self) -> dict:
        return {
            "crontab": self.crontab.to_dict(),
            "cron_dirs": [d.to_dict() for d in self.cron_dirs],
        }


@dataclass
class ScanPath:
    path: str
    present: bool
    error: Optional[str]

    def to_dict(self) -> dict:
        return {"path": self.path, "present": self.present, "error": self.error}


@dataclass
class SuidArtifacts:
    scan_paths: List[ScanPath]
    suid_files: List[FileMetadata]
    sgid_files: List[FileMetadata]

    def to_dict(self) -> dict:
        return {
            "scan_paths": [p.to_dict() for p in self.scan_paths],
            "suid_files": [f.to_dict() for f in self.suid_files],
            "sgid_files": [f.to_dict() for f in self.sgid_files],
        }


@dataclass
class CollectedArtifacts:
    user: UserContext
    env: EnvContext
    sudo: CommandResult
    cron: CronArtifacts
    suid: SuidArtifacts

    def to_dict(self) -> dict:
        return {
            "user": self.user.to_dict(),
            "env": self.env.to_dict(),
            "sudo": self.sudo.to_dict(),
            "cron": self.cron.to_dict(),
            "suid": self.suid.to_dict(),
        }
