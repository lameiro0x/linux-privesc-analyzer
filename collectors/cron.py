import os
import stat
import pwd
import grp

from models.artifacts import CronArtifacts, CronDirectory, FileArtifact, FileMetadata


def _file_type(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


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


def _file_metadata(path: str) -> FileMetadata:
    st = os.lstat(path)
    mode = stat.S_IMODE(st.st_mode)
    return FileMetadata(
        path=path,
        owner_user=_owner_name(st.st_uid),
        owner_uid=st.st_uid,
        owner_group=_group_name(st.st_gid),
        owner_gid=st.st_gid,
        permissions=f"{mode:04o}",
        type=_file_type(st.st_mode),
    )


def _file_artifact(path: str) -> FileArtifact:
    try:
        metadata = _file_metadata(path)
        return FileArtifact(path=path, present=True, metadata=metadata, error=None)
    except FileNotFoundError:
        return FileArtifact(path=path, present=False, metadata=None, error="not found")
    except PermissionError:
        return FileArtifact(path=path, present=True, metadata=None, error="permission denied")
    except Exception as e:
        return FileArtifact(path=path, present=False, metadata=None, error=str(e))


def _cron_directory(path: str) -> CronDirectory:
    try:
        metadata = _file_metadata(path)
    except FileNotFoundError:
        return CronDirectory(path=path, present=False, metadata=None, entries=[], error="not found")
    except PermissionError:
        return CronDirectory(path=path, present=True, metadata=None, entries=[], error="permission denied")
    except Exception as e:
        return CronDirectory(path=path, present=False, metadata=None, entries=[], error=str(e))
    if metadata.type != "dir":
        return CronDirectory(path=path, present=True, metadata=metadata, entries=[], error="not a directory")
    try:
        names = sorted(os.listdir(path))
    except PermissionError:
        return CronDirectory(path=path, present=True, metadata=metadata, entries=[], error="permission denied")
    except Exception as e:
        return CronDirectory(path=path, present=True, metadata=metadata, entries=[], error=str(e))
    entries = []
    for name in names:
        entry_path = os.path.join(path, name)
        try:
            entries.append(_file_metadata(entry_path))
        except Exception:
            continue
    return CronDirectory(path=path, present=True, metadata=metadata, entries=entries, error=None)


def collect_cron() -> CronArtifacts:
    crontab = _file_artifact("/etc/crontab")
    cron_dirs = []
    for path in [
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
    ]:
        cron_dirs.append(_cron_directory(path))
    return CronArtifacts(crontab=crontab, cron_dirs=cron_dirs)
