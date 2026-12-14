"""Standalone archive entry: delegate only to existing Probe CLIs."""
import argparse
import os
import pwd
import grp
import sys
import stat
from pathlib import Path

SERVICE_CONFIG = Path("/etc/mini-siem-probe/config.json")
SERVICE_ENV = Path("/etc/mini-siem-probe/service.env")
SERVICE_QUEUE = Path("/var/lib/mini-siem-probe/queue")
SERVICE_CONTROL = Path("/var/lib/mini-siem-probe/control")
SERVICE_CA = "/etc/mini-siem-probe/ca.pem"
CAP_NET_BIND_SERVICE = 1 << 10


def require_service_capabilities(cfg):
    """Match the local listener ceiling to the actual Linux privilege boundary."""
    threshold = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text())
    if not 0 <= threshold <= 65535:
        raise ValueError("invalid privileged port threshold")
    required = CAP_NET_BIND_SERVICE if any(x.port < threshold for x in cfg.listeners) else 0
    fields = {}
    keys = {"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs"}
    for line in Path("/proc/self/status").read_text().splitlines():
        key, sep, value = line.partition(":")
        if sep and key in keys:
            if key in fields:
                raise ValueError("duplicate process status field")
            fields[key] = value.strip()
    if (set(fields) != keys or fields["NoNewPrivs"] != "1"
            or any(int(fields[key], 16) != required for key in keys - {"NoNewPrivs"})):
        raise ValueError("managed service capability profile mismatch")



def require_root_parent(path):
    """Root-managed base and trusted, non-symlink ancestors (no writes by service)."""
    for parent in (path, *path.parents):
        st = parent.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != 0
                or st.st_mode & 0o022 or not st.st_mode & 0o001):
            raise ValueError('untrusted managed parent')
    st = path.lstat()
    if ((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o755)
            or {'system.posix_acl_access', 'system.posix_acl_default'} & set(os.listxattr(path))):
        raise ValueError('unsafe managed base directory')


def require_managed_layout(ca):
    """Check deployment metadata, then reuse the existing private-state guard.

    Config/CA contents and credential/queue formats remain owned by their
    existing validators. Root-controlled ancestors are an operator prerequisite.
    """
    from sensor_probe.queue import secure_dir
    for base in (SERVICE_CONFIG.parent, SERVICE_QUEUE.parent):
        require_root_parent(base)
    for path in (SERVICE_CONFIG, SERVICE_ENV, *((Path(ca),) if ca else ())):
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, os.getegid(), 0o640)
                or 'system.posix_acl_access' in os.listxattr(path, follow_symlinks=False)):
            raise ValueError('unsafe managed configuration file')
    for path in (SERVICE_QUEUE, SERVICE_CONTROL):
        st = path.lstat()
        if ((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (os.geteuid(), os.getegid(), 0o700)
                or {'system.posix_acl_access', 'system.posix_acl_default'} & set(os.listxattr(path, follow_symlinks=False))):
            raise ValueError('unsafe managed private directory')
        secure_dir(path)

def service_arguments():
    """Reuse the existing control CLI, without starting a second collector."""
    from sensor_probe.config import Config
    from sensor_probe.enrollment import origin
    ca = os.environ.get("PROBE_CA_FILE", "")
    if ca not in ("", SERVICE_CA):
        raise ValueError("managed service CA path mismatch")
    require_managed_layout(ca)
    cfg = Config.load(SERVICE_CONFIG)
    if cfg.queue_dir != SERVICE_QUEUE:
        raise ValueError("managed service queue path mismatch")
    require_service_capabilities(cfg)
    central = origin(os.environ.get("PROBE_CENTRAL", ""))
    args = ["--config", str(SERVICE_CONFIG), "--state-dir", str(SERVICE_CONTROL),
            "--central", central]
    if ca:
        args.extend(["--ca-file", ca])
    return args


def upgrade_check():
    """Offline compatibility only; caller holds existing writer fence.

    Do not open a writable Queue, run setup/bind/prepare, or contact Central.
    Immutable SQLite is allowed only for cleanly closed, sidecar-free queues.
    """
    import sqlite3
    import ssl
    from types import SimpleNamespace
    from sensor_probe.config import Config
    from sensor_probe.control import ControlLoop
    from sensor_probe.queue import DB_NAME, BOUND_SCHEMAS, verify
    from sensor_probe.transport import pending
    ca = os.environ.get('PROBE_CA_FILE', '')
    if ca not in ('', SERVICE_CA):
        raise ValueError('managed service CA path mismatch')
    require_managed_layout(ca)
    cfg = Config.load(SERVICE_CONFIG)
    if cfg.queue_dir != SERVICE_QUEUE:
        raise ValueError('managed service queue path mismatch')
    ssl.create_default_context(cafile=ca or None)
    loop = ControlLoop(cfg, SERVICE_CONTROL, os.environ.get('PROBE_CENTRAL', ''), ca or None)
    path = SERVICE_QUEUE / DB_NAME
    for suffix in ('-wal', '-shm', '-journal'):
        if os.path.lexists(str(path) + suffix):
            raise ValueError('queue sidecar exists')
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError('existing queue required')
    conn = sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA query_only=ON')
        verify(conn)
        if conn.execute('PRAGMA user_version').fetchone()[0] in BOUND_SCHEMAS:
            state = conn.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
            if (state['central'] != loop.central or [state['probe'], state['site']] != loop.state['identity']):
                raise ValueError('outbox identity mismatch')
            if state['batch_id'] is not None:
                pending(SimpleNamespace(conn=conn), state)
    finally:
        conn.close()
    print('UPGRADE_COMPATIBLE_READ_ONLY')
    return 0


def require_managed_identity():
    """Enforce the dedicated service identity for future managed Unit invocation."""
    user = pwd.getpwnam('minisiem-probe')
    group = grp.getgrnam('minisiem-probe')
    if (user.pw_uid <= 0 or group.gr_gid <= 0 or user.pw_gid != group.gr_gid
            or user.pw_shell not in ('/usr/sbin/nologin', '/sbin/nologin', '/bin/false')
            or user.pw_dir != '/nonexistent'
            or os.getuid() != user.pw_uid or os.geteuid() != user.pw_uid
            or os.getgid() != group.gr_gid or os.getegid() != group.gr_gid
            or set(os.getgroups()) - {group.gr_gid}
            or set(os.getgrouplist(user.pw_name, group.gr_gid)) != {group.gr_gid}
            or set(group.gr_mem) - {user.pw_name}):
        raise ValueError('dedicated Probe identity required')


def main():
    if sys.platform != 'linux' or sys.version_info < (3, 10) or not sys.flags.isolated or not sys.flags.no_site:
        print('Use Linux Python 3.10+ with -I -S -B.', file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--managed', action='store_true', help='require the dedicated deployment identity')
    parser.add_argument('mode', choices=('collector', 'enrollment', 'control', 'service', 'upgrade-check'))
    # Only parse the dispatcher mode; all remaining args belong to the existing CLI.
    offset = 2 if sys.argv[1:2] == ['--managed'] else 1
    args = parser.parse_args(sys.argv[1:offset + 1])
    if os.geteuid() == 0:
        print('Probe runtime requires a non-root account.', file=sys.stderr)
        return 2
    if args.managed:
        try:
            require_managed_identity()
        except (KeyError, ValueError, OSError):
            print('Managed Probe requires the dedicated non-login identity.', file=sys.stderr)
            return 2
    if args.mode == 'upgrade-check':
        if not args.managed or sys.argv[offset + 1:]:
            return 2
        try:
            return upgrade_check()
        except Exception:
            # No credential, config, event contents or paths in the receipt.
            print('Offline upgrade compatibility refused.', file=sys.stderr)
            return 2
    if args.mode == 'service':
        if not args.managed or sys.argv[offset + 1:]:
            print('Service mode requires --managed and no additional arguments.', file=sys.stderr)
            return 2
        try:
            service_args = service_arguments()
        except (OSError, ValueError, TypeError, KeyError):
            print('Managed service configuration or capability profile refused.', file=sys.stderr)
            return 2
        from sensor_probe.control import main as run
        return run(service_args)
    if args.mode == 'collector':
        from sensor_probe.__main__ import main as run
    elif args.mode == 'enrollment':
        from sensor_probe.enrollment import main as run
    else:
        from sensor_probe.control import main as run
    return run(sys.argv[offset + 1:])


if __name__ == '__main__':
    raise SystemExit(main())
