import os
import pwd
import grp

from models.artifacts import GroupInfo, UserContext


def collect_user_context() -> UserContext:
    uid = os.getuid()
    euid = os.geteuid()
    primary_gid = None
    try:
        pw = pwd.getpwuid(uid)
        username = pw.pw_name
        home = pw.pw_dir
        primary_gid = pw.pw_gid
    except KeyError:
        username = str(uid)
        home = os.path.expanduser("~")
    gids = set(os.getgroups())
    if primary_gid is not None:
        gids.add(primary_gid)
    groups = []
    for gid in sorted(gids):
        try:
            name = grp.getgrgid(gid).gr_name
        except KeyError:
            name = str(gid)
        groups.append(GroupInfo(name=name, gid=gid))
    return UserContext(username=username, uid=uid, euid=euid, home=home, groups=groups)
