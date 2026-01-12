import os

from models.artifacts import EnvContext


def _normalize_path_entry(entry: str) -> str:
    if entry == "":
        return "."
    return os.path.normpath(entry)


def collect_env_context() -> EnvContext:
    path_value = os.environ.get("PATH", "")
    raw_entries = path_value.split(os.pathsep) if path_value else []
    path_entries = [_normalize_path_entry(e) for e in raw_entries]
    writable = []
    for entry in path_entries:
        if os.path.isdir(entry) and os.access(entry, os.W_OK):
            writable.append(entry)
    return EnvContext(path_entries=path_entries, writable_path_entries=writable)
