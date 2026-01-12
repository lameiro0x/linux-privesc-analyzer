import os
import stat
import pwd
import grp

from models.artifacts import FileMetadata, ScanPath, SuidArtifacts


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


def _file_metadata_from_stat(path: str, st: os.stat_result) -> FileMetadata:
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


def collect_suid() -> SuidArtifacts:
    scan_paths = []
    suid_files = []
    sgid_files = []
    for base in ["/bin", "/usr/bin", "/usr/local/bin"]:
        if not os.path.exists(base):
            scan_paths.append(ScanPath(path=base, present=False, error="not found"))
            continue
        if not os.path.isdir(base):
            scan_paths.append(ScanPath(path=base, present=False, error="not a directory"))
            continue
        scan_paths.append(ScanPath(path=base, present=True, error=None))
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs.sort()
            files.sort()
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except Exception:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                is_suid = (st.st_mode & stat.S_ISUID) != 0
                is_sgid = (st.st_mode & stat.S_ISGID) != 0
                if not is_suid and not is_sgid:
                    continue
                metadata = _file_metadata_from_stat(path, st)
                if is_suid:
                    suid_files.append(metadata)
                if is_sgid:
                    sgid_files.append(metadata)
    suid_files.sort(key=lambda f: f.path)
    sgid_files.sort(key=lambda f: f.path)
    return SuidArtifacts(scan_paths=scan_paths, suid_files=suid_files, sgid_files=sgid_files)
