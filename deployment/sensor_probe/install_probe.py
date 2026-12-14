#!/usr/bin/env python3
"""SP-07.1–07.8: pinned Probe code, managed identity, layout and offline lifecycle."""
import argparse
import fcntl
import contextlib
import hashlib
import grp
import pwd
import subprocess
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid
import zipfile

APP_NAME = 'mini-siem-probe.pyz'
SERVICE_ACCOUNT = 'minisiem-probe'
SERVICE_HOME = '/nonexistent'
NONLOGIN_SHELLS = ('/usr/sbin/nologin', '/sbin/nologin', '/bin/false')
USERADD = '/usr/sbin/useradd'
CONFIG_ROOT = Path('/etc/mini-siem-probe')
STATE_ROOT = Path('/var/lib/mini-siem-probe')
APP_ROOT = Path('/opt/mini-siem-probe')
PREVIOUS_APP = 'mini-siem-probe.previous.pyz'
ROLLBACK_FROM_APP = 'mini-siem-probe.rollback-from.pyz'
# Exact shipped SP-07.4/07.5 application predates upgrade-check.
LEGACY_CHECKLESS_SHA256 = 'cb34c24f049961c3caeec766df5b3327aae0c6163f5af0f5a9a991467644c134'
SERVICE_UNIT = 'mini-siem-probe.service'
VENDOR_UNIT_ROOT = Path('/usr/lib/systemd/system')
MASK_ROOT = Path('/etc/systemd/system')
SHIPPED_UNIT_SHA256 = '528919b7b2365b8ebcfad970e0367ae2a142830b0b830e4703d159874e48fc4a'
# A code-only upgrade cannot silently change persistent state or wire contracts.
# The only reviewed state-contract transition is the complete R1/R2 runtime
# inventory below. Hash every member (including the dispatcher), not just the
# changed state modules. The independently supplied whole-archive pins remain
# mandatory; member fingerprints allow deterministic content built with a
# different ZIP compressor. No wildcard schema/version claims are trusted.
POLICY_B_R1_MEMBERS = '0f02c20cd4f951cb1a0fe460281360447ab19e488f251b6feb90f1d9814aeb51'
POLICY_B_R2_MEMBERS = '654ceceb2e335f05f9bdd4dde531d6e3b77afe8ebbec6cbcaea522b2bced09ce'
STATE_MODULES = ('config', 'queue', 'enrollment', 'control', 'control_contract',
                 'transport', 'transport_contract')
MAX_APP = 2 * 1024 * 1024
MODULES = ('__init__', '__main__', 'collector', 'config', 'control',
           'control_contract', 'enrollment', 'framing', 'queue', 'telemetry',
           'transport', 'transport_contract')
APP_FILES = {'__main__.py'} | {'sensor_probe/' + x + '.py' for x in MODULES}


def verify_payload(path, expected):
    if not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise ValueError('explicit lowercase SHA-256 required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_APP:
            raise ValueError('invalid payload file')
        data = stream.read(MAX_APP + 1)
    if len(data) > MAX_APP or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('payload digest mismatch')
    validate_archive(data)
    return data


def validate_archive(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if (len(entries) != len(APP_FILES) or set(archive.namelist()) != APP_FILES
                or sum(e.file_size for e in entries) > MAX_APP
                or any(stat.S_IFMT(e.external_attr >> 16) != stat.S_IFREG for e in entries)
                or archive.testzip() is not None):
            raise ValueError('invalid application inventory')


def open_trusted_parent(path, *, managed=False):
    """Walk existing directories without symlinks or untrusted writers."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or path.anchor != '/' or path == Path('/'):
        raise ValueError('absolute existing destination directory required')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in (None, *path.parts[1:]):
            if part is not None:
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            st = os.fstat(fd)
            if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
                raise ValueError('destination ancestor not trusted')
            if managed and (st.st_uid != 0 or not st.st_mode & 0o001):
                raise ValueError('managed destination requires root-owned traversable ancestors')
        # An inherited default ACL could grant additional named readers when
        # the temporary file is changed from 0600 to 0640. Fail before account
        # preparation rather than silently rewriting administrator ACLs.
        if managed and 'system.posix_acl_default' in os.listxattr(fd):
            raise ValueError('managed destination has a default ACL')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _lookup(function, name):
    try:
        return function(name)
    except KeyError:
        return None


def _local_entry(path, name):
    # Do not rely on an NSS lookup alone to adopt a remote account. Never log
    # passwd/shadow contents, including on refusal.
    with open(path, encoding='utf-8') as stream:
        matches = [line.rstrip('\n').split(':') for line in stream
                   if line.split(':', 1)[0] == name]
    if len(matches) != 1:
        raise ValueError('expected one local account record')
    return matches[0]


def inspect_service_account(*, reuse=False):
    """Read-only validation of the reserved dedicated identity, or absence.

    Reuse the Central non-login/system-account/private-group policy, but never
    repurpose an existing user or add the shared Central/Agent groups.
    """
    if os.geteuid() != 0:
        raise PermissionError('managed deployment requires root')
    user = _lookup(pwd.getpwnam, SERVICE_ACCOUNT)
    group = _lookup(grp.getgrnam, SERVICE_ACCOUNT)
    if user is None and group is None:
        if reuse:
            raise ValueError('requested existing identity is absent')
        if not os.access(USERADD, os.X_OK):
            raise ValueError('local useradd unavailable')
        if not any(os.access(shell, os.X_OK) for shell in NONLOGIN_SHELLS):
            raise ValueError('no supported non-login shell')
        if os.path.lexists(SERVICE_HOME):
            raise ValueError('reserved non-login home exists')
        return None
    if not reuse or user is None or group is None:
        raise ValueError('existing or incomplete identity; explicit validated reuse required')
    if (user.pw_uid <= 0 or group.gr_gid <= 0 or user.pw_gid != group.gr_gid
            or user.pw_shell not in NONLOGIN_SHELLS or user.pw_dir != SERVICE_HOME
            or os.path.lexists(SERVICE_HOME) or not os.access(user.pw_shell, os.X_OK)):
        raise ValueError('unsafe service account identity')
    local_user = _local_entry('/etc/passwd', SERVICE_ACCOUNT)
    local_group = _local_entry('/etc/group', SERVICE_ACCOUNT)
    shadow = _local_entry('/etc/shadow', SERVICE_ACCOUNT)
    gshadow = _local_entry('/etc/gshadow', SERVICE_ACCOUNT)
    if (len(local_user) != 7 or local_user[2:4] != [str(user.pw_uid), str(user.pw_gid)]
            or local_user[5:] != [user.pw_dir, user.pw_shell]
            or len(local_group) != 4 or local_group[2] != str(group.gr_gid)
            or set(filter(None, local_group[3].split(','))) - {SERVICE_ACCOUNT}
            or len(shadow) != 9 or not shadow[1].startswith(('!', '*'))
            or len(gshadow) != 4 or not gshadow[1].startswith(('!', '*'))
            or gshadow[2] or set(filter(None, gshadow[3].split(','))) - {SERVICE_ACCOUNT}):
        raise ValueError('local identity or password lock invalid')
    if (any(p.pw_name != SERVICE_ACCOUNT and (p.pw_uid == user.pw_uid or p.pw_gid == group.gr_gid)
            for p in pwd.getpwall())
            or any(g.gr_name != SERVICE_ACCOUNT and (g.gr_gid == group.gr_gid or SERVICE_ACCOUNT in g.gr_mem)
                   for g in grp.getgrall())
            or set(group.gr_mem) - {SERVICE_ACCOUNT}
            or set(os.getgrouplist(SERVICE_ACCOUNT, group.gr_gid)) != {group.gr_gid}):
        raise ValueError('service account or group is shared')
    return (user.pw_uid, group.gr_gid)


def prepare_service_account(identity):
    """Only called after explicit managed install and full read-only preflight.

    No usermod, groupmod, removal or automatic recovery of a partial identity.
    """
    if identity is None:
        shell = next(shell for shell in NONLOGIN_SHELLS if os.access(shell, os.X_OK))
        subprocess.run([USERADD, '--system', '--user-group', '--no-create-home',
                        '--home-dir', SERVICE_HOME, '--shell', shell,
                        '--password', '!', SERVICE_ACCOUNT], check=True, timeout=30,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    checked = inspect_service_account(reuse=True)
    if checked is None or (identity is not None and checked != identity):
        raise ValueError('service identity changed')
    return checked


def require_absent(fd):
    try:
        os.stat(APP_NAME, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise FileExistsError('existing code; upgrade is not supported')


def publish(fd, data, *, service_gid=None, target=APP_NAME):
    """No overwrite, including concurrent publication; no other paths modified."""
    if target not in (APP_NAME, SERVICE_UNIT) or (target == SERVICE_UNIT and service_gid is not None):
        raise ValueError('unsupported publication target')
    name = '.' + target + '.' + uuid.uuid4().hex + '.tmp'
    tmp = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                  0o600, dir_fd=fd)
    try:
        with os.fdopen(tmp, 'wb') as stream:
            stream.write(data)
            stream.flush()
            if service_gid is not None:
                os.fchown(stream.fileno(), 0, service_gid)
            elif target == SERVICE_UNIT:
                os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o640 if service_gid is not None else 0o644)
            os.fsync(stream.fileno())
        # A hard link publishes the fully written bytes atomically without replacement.
        os.link(name, target, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(name, dir_fd=fd)
    os.fsync(fd)



def _no_acl(target):
    if {'system.posix_acl_access', 'system.posix_acl_default'} & set(os.listxattr(target)):
        raise ValueError('managed directory has a POSIX ACL')


def layout_directory(parent_fd, name, uid, gid, mode, *, create=False):
    """Inspect a single child of a trusted root parent; create only if absent.

    Never chmod/chown an existing directory or descend into service-owned state.
    If interrupted, retain partial directories for explicit operator inspection.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            return None
        # Existing parent is root-controlled and has no default ACL. An
        # exclusive mkdir must succeed; do not adopt a concurrent creation.
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        fd = os.open(name, flags, dir_fd=parent_fd)
        try:
            _no_acl(fd)
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
            os.fsync(parent_fd)
        except BaseException:
            os.close(fd)
            raise
    try:
        st = os.fstat(fd)
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, mode):
            raise ValueError('managed directory ownership or mode mismatch')
        _no_acl(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def inspect_config_files(base, fd, gid):
    """Metadata only; no config/CA contents or credentials read as root."""
    missing = []
    for name in ('config.json', 'service.env', 'ca.pem'):
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if name != 'ca.pem':
                missing.append(str(base / name))
            continue
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, gid, 0o640)
                or 'system.posix_acl_access' in os.listxattr(base / name, follow_symlinks=False)):
            raise ValueError('unsafe managed configuration file')
    return missing


def managed_layout(identity, *, create=False):
    """Fixed SP-07.3 paths. Check all before creating any missing directories."""
    uid, gid = identity
    if uid <= 0 or gid <= 0 or os.geteuid() != 0:
        raise ValueError('dedicated non-root identity and root provisioner required')
    missing = []
    for base, children in ((CONFIG_ROOT, ()), (STATE_ROOT, ('queue', 'control'))):
        parent = open_trusted_parent(base.parent, managed=True)
        try:
            fd = layout_directory(parent, base.name, 0, 0, 0o755, create=create)
            if fd is None:
                missing.extend([str(base), *(str(base / n) for n in children)])
                if not children:
                    missing.extend(str(base / n) for n in ('config.json', 'service.env'))
                continue
            try:
                if not children:
                    missing.extend(inspect_config_files(base, fd, gid))
                for name in children:
                    child = layout_directory(fd, name, uid, gid, 0o700, create=create)
                    if child is None:
                        missing.append(str(base / name))
                    else:
                        os.close(child)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
    return missing


def require_stopped_service():
    """Read-only query; administrator must persistently mask and stop the unit.

    Never stop/start/mask/unmask on behalf of this code-only operation. Root
    must exclude other manual launchers and lifecycle operations during cutover.
    """
    keys = {'LoadState': 'masked', 'UnitFileState': 'masked',
            'ActiveState': 'inactive', 'SubState': 'dead', 'MainPID': '0',
            'ControlPID': '0', 'Job': ''}
    result = subprocess.run(['/usr/bin/systemctl', 'show', '--no-pager', '--all',
                             *('--property=' + k for k in keys), SERVICE_UNIT],
                            check=True, timeout=15, capture_output=True, text=True,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    fields = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition('=')
        if not sep or key in fields:
            raise ValueError('unexpected service state')
        fields[key] = value
    # systemctl omits empty properties unless --all is supplied; require all.
    if fields.get('Job') == '0':
        fields['Job'] = ''
    if fields != keys:
        raise ValueError('service must be persistently masked, stopped and job-free')


def read_managed_app(fd, name, gid, expected):
    if not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise ValueError('explicit installed SHA-256 required')
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_APP
                or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, gid, 0o640)):
            raise ValueError('unsafe installed application')
        _no_acl(stream.fileno())
        data = stream.read(MAX_APP + 1)
    if len(data) > MAX_APP or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('installed application digest mismatch')
    validate_archive(data)
    return data


def read_installed(fd, gid, expected):
    return read_managed_app(fd, APP_NAME, gid, expected)


def application_member_fingerprint(data):
    validate_archive(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = {name: hashlib.sha256(archive.read(name)).hexdigest()
                   for name in sorted(APP_FILES)}
    return hashlib.sha256(json.dumps(members, sort_keys=True,
                                    separators=(',', ':')).encode('ascii')).hexdigest()


def require_code_compatibility(old, new):
    """Return True only for the reviewed cross-state contract pair.

    This is code admission, not state admission. Callers changing active code
    must validate the actual current state under the existing writer fence.
    Retained-code archiving only preserves bytes and does not admit old code.
    """
    if old == new:
        raise ValueError('identical application; no upgrade needed')
    validate_archive(old)
    validate_archive(new)
    with zipfile.ZipFile(io.BytesIO(old)) as a, zipfile.ZipFile(io.BytesIO(new)) as b:
        changed = any(a.read('sensor_probe/' + name + '.py') != b.read('sensor_probe/' + name + '.py')
                      for name in STATE_MODULES)
    if not changed:
        return False
    if {application_member_fingerprint(old), application_member_fingerprint(new)} == {
            POLICY_B_R1_MEMBERS, POLICY_B_R2_MEMBERS}:
        return True
    raise ValueError('state/contract change requires separate migration review')


def upgrade_environment():
    # Intentionally limited subset of EnvironmentFile syntax. Do not source it
    # or accept shell expansion; existing managed config file metadata checked.
    with (CONFIG_ROOT / 'service.env').open('rb') as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError('service environment too large')
    values = {}
    for line in raw.decode('ascii').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if (not sep or key not in ('PROBE_CENTRAL', 'PROBE_CA_FILE') or key in values
                or (not value and key != 'PROBE_CA_FILE')
                or (value and not re.fullmatch(r'[A-Za-z0-9:/._%\[\]-]+', value))):
            raise ValueError('unsupported managed service environment')
        values[key] = value
    if 'PROBE_CENTRAL' not in values or values.get('PROBE_CA_FILE', '') not in ('', str(CONFIG_ROOT / 'ca.pem')):
        raise ValueError('managed service environment invalid')
    return {'PATH': '/usr/bin:/bin', 'HOME': SERVICE_HOME, 'LC_ALL': 'C', **values}


@contextlib.contextmanager
def existing_private_lock(directory, name, identity):
    # No creation or mutation of existing private state. Root-controlled parent
    # and metadata validated by managed_layout first.
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ds = os.fstat(dfd)
        if (ds.st_uid, ds.st_gid, stat.S_IMODE(ds.st_mode)) != (*identity, 0o700):
            raise ValueError('private directory identity changed')
        _no_acl(dfd)
        lock = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        try:
            st = os.fstat(lock)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                    or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (*identity, 0o600)):
                raise ValueError('unsafe existing private lock')
            _no_acl(lock)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            def recheck():
                now = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                current = directory.lstat()
                if ((now.st_dev, now.st_ino, now.st_uid, now.st_gid, now.st_mode, now.st_nlink)
                        != (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode, 1)
                        or (current.st_dev, current.st_ino, current.st_uid, current.st_gid, current.st_mode)
                        != (ds.st_dev, ds.st_ino, ds.st_uid, ds.st_gid, ds.st_mode)):
                    raise ValueError('private lock identity changed')
                _no_acl(lock)
                _no_acl(dfd)
                if name == 'writer.lock':
                    for suffix in ('-wal', '-shm', '-journal'):
                        try:
                            os.stat('queue.sqlite3' + suffix, dir_fd=dfd, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        raise ValueError('queue must be cleanly closed without sidecars')
            recheck()
            yield recheck
        finally:
            os.close(lock)
    finally:
        os.close(dfd)


@contextlib.contextmanager
def existing_writer_fence(identity):
    # Same lock order as Control CLI -> Collector. Never manufacture a lock.
    with existing_private_lock(STATE_ROOT / 'control', 'control.lock', identity) as control:
        with existing_private_lock(STATE_ROOT / 'queue', 'writer.lock', identity) as writer:
            def recheck():
                control()
                writer()
            yield recheck


def configuration_fingerprint(env):
    # Only root-managed configuration and selected CA, never private state.
    paths = [CONFIG_ROOT / 'config.json', CONFIG_ROOT / 'service.env']
    if env.get('PROBE_CA_FILE'):
        paths.append(Path(env['PROBE_CA_FILE']))
    result = []
    for path in paths:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != 0:
                raise ValueError('configuration identity changed')
            h = hashlib.sha256()
            for block in iter(lambda: stream.read(65536), b''):
                h.update(block)
            result.append((st.st_dev, st.st_ino, h.hexdigest()))
    return tuple(result)


def write_upgrade_file(fd, name, data, gid):
    # Root-owned, exclusive, fully fsynced file. Never touch state or replace
    # an existing backup. Incomplete artifacts remain for operator review.
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    with os.fdopen(handle, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fchown(stream.fileno(), 0, gid)
        os.fchmod(stream.fileno(), 0o640)
        os.fsync(stream.fileno())
    os.fsync(fd)


def candidate_compatibility(path, identity, env):
    result = subprocess.run(['/usr/bin/python3', '-I', '-S', '-B', str(path),
                             '--managed', 'upgrade-check'],
                            user=identity[0], group=identity[1], extra_groups=[],
                            env=env, cwd='/', stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=120, check=True, umask=0o077)
    if result.stdout != b'UPGRADE_COMPATIBLE_READ_ONLY\n':
        raise ValueError('candidate compatibility receipt missing')


def upgrade_code(data, expected_old, *, apply=False):
    identity = inspect_service_account(reuse=True)
    if managed_layout(identity):
        raise ValueError('managed layout incomplete')
    env = upgrade_environment()
    config_pin = configuration_fingerprint(env)
    new_pin = hashlib.sha256(data).hexdigest()
    fd = open_trusted_parent(APP_ROOT, managed=True)
    try:
        _no_acl(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = read_installed(fd, identity[1], expected_old)
        state_transition = require_code_compatibility(old, data)
        for retained in (PREVIOUS_APP, ROLLBACK_FROM_APP):
            try:
                os.stat(retained, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError('previous or rollback application retained; recovery review required')
        require_persistent_mask()
        with existing_writer_fence(identity) as recheck:
            # Both exact readers must accept the same CURRENT closed queue.
            # R2 migrates lazily on eligible rejection; never edit user_version
            # here. R1 rejects schema 3 even with no quarantined events yet.
            if state_transition:
                candidate_compatibility(APP_ROOT / APP_NAME, identity, env)
                recheck()
            stage = '.' + APP_NAME + '.upgrade-' + uuid.uuid4().hex
            write_upgrade_file(fd, stage, data, identity[1])
            try:
                read_managed_app(fd, stage, identity[1], new_pin)
                candidate_compatibility(APP_ROOT / stage, identity, env)
                require_persistent_mask()
                recheck()
                if (inspect_service_account(reuse=True) != identity or managed_layout(identity)
                        or upgrade_environment() != env or configuration_fingerprint(env) != config_pin
                        or read_installed(fd, identity[1], expected_old) != old):
                    raise ValueError('upgrade prerequisites changed')
                if apply:
                    # Independent previous-code copy (not a hardlink), durable
                    # before the atomic cutover. No automatic rollback/restart.
                    write_upgrade_file(fd, PREVIOUS_APP, old, identity[1])
                    read_managed_app(fd, PREVIOUS_APP, identity[1], expected_old)
                    read_managed_app(fd, stage, identity[1], new_pin)
                    recheck()
                    require_persistent_mask()
                    if configuration_fingerprint(env) != config_pin:
                        raise ValueError('configuration changed before cutover')
                    os.replace(stage, APP_NAME, src_dir_fd=fd, dst_dir_fd=fd)
                    os.fsync(fd)
                    read_installed(fd, identity[1], new_pin)
            finally:
                try:
                    os.unlink(stage, dir_fd=fd)
                except FileNotFoundError:
                    pass
                os.fsync(fd)
    finally:
        os.close(fd)


def rollback_inventory(fd, gid, source_pin, previous_pin):
    """Classify observed bytes, not inferred historical transaction phases.

    Both pins are operator supplied from trusted artifacts. A partial or
    foreign artifact must never be treated as absent. The retained previous
    application is mandatory; no fallback to a fresh install or backup restore.
    """
    if (not all(re.fullmatch(r'[0-9a-f]{64}', pin) for pin in (source_pin, previous_pin))
            or source_pin == previous_pin):
        raise ValueError('distinct pinned source and previous application required')
    previous = read_managed_app(fd, PREVIOUS_APP, gid, previous_pin)
    try:
        retained = read_managed_app(fd, ROLLBACK_FROM_APP, gid, source_pin)
    except FileNotFoundError:
        retained = None
    try:
        active = read_installed(fd, gid, source_pin)
    except ValueError:
        active = read_installed(fd, gid, previous_pin)
        if active != previous:
            raise ValueError('previous application bytes changed')
        if retained is not None:
            require_code_compatibility(previous, retained)
        return ('PREVIOUS_ACTIVE_WITH_RETAINED_SOURCE' if retained is not None
                else 'PREVIOUS_ACTIVE_NO_RETAINED_SOURCE'), active, previous, retained
    require_code_compatibility(active, previous)
    if retained is not None and retained != active:
        raise ValueError('rollback source changed')
    return ('SOURCE_ACTIVE_WITH_RETAINED_SOURCE' if retained is not None
            else 'SOURCE_ACTIVE'), active, previous, retained


def rollback_compatibility(active, previous, identity, env, previous_pin):
    # Current SP-07.6+ validator examines the CURRENT state, never a snapshot.
    candidate_compatibility(APP_ROOT / APP_NAME, identity, env)
    if previous_pin == LEGACY_CHECKLESS_SHA256:
        # Only the exact shipped legacy app is eligible for this exception.
        # Require ALL runtime modules identical, not just state contracts.
        with zipfile.ZipFile(io.BytesIO(active)) as a, zipfile.ZipFile(io.BytesIO(previous)) as b:
            if any(a.read(name) != b.read(name) for name in APP_FILES - {'__main__.py'}):
                raise ValueError('legacy rollback requires identical runtime modules')
    else:
        candidate_compatibility(APP_ROOT / PREVIOUS_APP, identity, env)


def rollback_code(source_pin, previous_pin, *, apply=False):
    """Offline code-only rollback, with idempotent observation/retry.

    Keep both independently verified versions. No state restore, service
    activation, evidence disposal, or guessed recovery of incomplete files.
    """
    identity = inspect_service_account(reuse=True)
    if managed_layout(identity):
        raise ValueError('managed layout incomplete')
    env = upgrade_environment()
    config_pin = configuration_fingerprint(env)
    fd = open_trusted_parent(APP_ROOT, managed=True)
    try:
        _no_acl(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_persistent_mask()
        with existing_writer_fence(identity) as recheck:
            observed = rollback_inventory(fd, identity[1], source_pin, previous_pin)
            status, active, previous, retained = observed

            def prerequisites(expected):
                require_persistent_mask()
                recheck()
                if (inspect_service_account(reuse=True) != identity or managed_layout(identity)
                        or upgrade_environment() != env or configuration_fingerprint(env) != config_pin
                        or rollback_inventory(fd, identity[1], source_pin, previous_pin) != expected):
                    raise ValueError('rollback prerequisites changed')

            if status.startswith('PREVIOUS_ACTIVE'):
                # Observation only, not a compatibility or service-readiness
                # receipt. Older dispatcher may lack upgrade-check entirely.
                prerequisites(observed)
                return status + '_NO_CUTOVER'
            rollback_compatibility(active, previous, identity, env, previous_pin)
            prerequisites(observed)
            if not apply:
                return 'ROLLBACK_CHECK_OK_NO_CUTOVER'
            if retained is None:
                # Durable independent source copy before replacing live code.
                # A partial write is retained and blocks retry; never overwrite.
                write_upgrade_file(fd, ROLLBACK_FROM_APP, active, identity[1])
            retained_state = ('SOURCE_ACTIVE_WITH_RETAINED_SOURCE', active, previous, active)
            prerequisites(retained_state)
            stage = '.' + APP_NAME + '.rollback-' + uuid.uuid4().hex
            write_upgrade_file(fd, stage, previous, identity[1])
            try:
                read_managed_app(fd, stage, identity[1], previous_pin)
                prerequisites(retained_state)
                os.replace(stage, APP_NAME, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
                if rollback_inventory(fd, identity[1], source_pin, previous_pin) != (
                        'PREVIOUS_ACTIVE_WITH_RETAINED_SOURCE', previous, previous, active):
                    raise ValueError('rollback readback mismatch')
            finally:
                try:
                    os.unlink(stage, dir_fd=fd)
                except FileNotFoundError:
                    pass
                os.fsync(fd)
            return 'CODE_ROLLED_BACK_SERVICE_REMAINS_MASKED'
    finally:
        os.close(fd)


# SP-07.8: remove only the pinned active application and, when explicitly
# authorized, the exact shipped vendor unit. Preserve the persistent mask,
# configuration, private state, accounts and every recovery artifact.
_QUEUE_SUMMARY = """import json, os, sqlite3, sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from sensor_probe import queue as queue_module
from sensor_probe.transport import pending
q = Path(sys.argv[2])
queue_module.secure_dir(q)
path = q / queue_module.DB_NAME
if any(os.path.lexists(str(path) + s) for s in ('-wal', '-shm', '-journal')):
    raise ValueError('queue not closed')
c = sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)
try:
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA query_only=ON')
    queue_module.verify(c)
    version = c.execute('PRAGMA user_version').fetchone()[0]
    count, size = c.execute('SELECT count(*),coalesce(sum(raw_bytes),0) FROM events').fetchone()
    batch_count = 0
    if version in getattr(queue_module, 'BOUND_SCHEMAS', (queue_module.TRANSPORT_SCHEMA,)):
        state = c.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
        if state['batch_id'] is not None:
            _, rows = pending(SimpleNamespace(conn=c), state)
            batch_count = len(rows)
    summary=dict(queued_events=count, queued_raw_bytes=size, pending_batch_events=batch_count)
    if version == getattr(queue_module, 'QUARANTINE_SCHEMA', None):
        summary['quarantined_events'],summary['quarantined_raw_bytes']=queue_module.quarantine_totals(c)
    print(json.dumps(summary))
finally:
    c.close()
"""


def uninstall_queue_summary(identity):
    # The caller holds existing locks and has verified the trusted application
    # bytes. Reuse its queue/accounting and durable-prefix validators as its UID,
    # not root; emit only aggregate counts, never event/credential content.
    result = subprocess.run(['/usr/bin/python3', '-I', '-S', '-B', '-c',
                             _QUEUE_SUMMARY, str(APP_ROOT / APP_NAME),
                             str(STATE_ROOT / 'queue')],
                            user=identity[0], group=identity[1], extra_groups=[],
                            env={'PATH': '/usr/bin:/bin', 'HOME': SERVICE_HOME, 'LC_ALL': 'C'},
                            cwd='/', stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=120, check=True, umask=0o077)
    if len(result.stdout) > 1024:
        raise ValueError('invalid queue summary')
    summary = json.loads(result.stdout)
    if (not isinstance(summary, dict)
            or set(summary) not in ({'queued_events', 'queued_raw_bytes', 'pending_batch_events'},
                                    {'queued_events', 'queued_raw_bytes', 'pending_batch_events','quarantined_events','quarantined_raw_bytes'})
            or any(type(n) is not int or n < 0 for n in summary.values())
            or summary['pending_batch_events'] > summary['queued_events']):
        raise ValueError('invalid queue summary')
    return summary


def require_persistent_mask():
    require_stopped_service()
    fd = open_trusted_parent(MASK_ROOT, managed=True)
    try:
        _no_acl(fd)
        st = os.stat(SERVICE_UNIT, dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISLNK(st.st_mode) or st.st_uid != 0
                or os.readlink(SERVICE_UNIT, dir_fd=fd) != '/dev/null'):
            raise ValueError('persistent /etc mask required')
    finally:
        os.close(fd)


def uninstall_vendor_unit(fd, pin):
    # No discovery or removal from arbitrary unit locations. The mask in /etc
    # and all drop-ins/enablement links are retained, not silently rewritten.
    if pin is not None and pin != SHIPPED_UNIT_SHA256:
        raise ValueError('only exact shipped vendor unit is supported')
    try:
        handle = os.open(SERVICE_UNIT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(handle, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if (pin is None or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o644)
                or st.st_size > 65536):
            raise ValueError('vendor unit requires explicit verified shipped pin')
        _no_acl(stream.fileno())
        data = stream.read(65537)
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError('vendor unit digest mismatch')
    return (st.st_dev, st.st_ino, data)


def verify_unit_payload(path, pin):
    """Only the independently pinned exact shipped vendor Unit is accepted."""
    if pin != SHIPPED_UNIT_SHA256:
        raise ValueError('only exact shipped vendor unit is supported')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
            raise ValueError('invalid unit payload')
        data = stream.read(65537)
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError('unit payload digest mismatch')
    return data


def prepare_vendor_unit(active_pin, data, pin, *, apply=False):
    """Stage only the fixed vendor Unit while the service is stopped/masked.

    Not service admission: no state adoption, initialization, daemon reload,
    enablement or activation. The root operator owns configuration, drop-ins,
    and exclusion of concurrent manual launchers. No private locks are created
    or needed for this root-owned file-only operation (fresh queue/control
    need not have been initialized yet).
    """
    if pin != SHIPPED_UNIT_SHA256 or hashlib.sha256(data).hexdigest() != pin:
        raise ValueError('unit digest mismatch')
    identity = inspect_service_account(reuse=True)
    if managed_layout(identity):
        raise ValueError('managed layout incomplete')
    env = upgrade_environment()
    config_pin = configuration_fingerprint(env)
    with contextlib.ExitStack() as stack:
        appfd = open_trusted_parent(APP_ROOT, managed=True)
        stack.callback(os.close, appfd)
        _no_acl(appfd)
        fcntl.flock(appfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        vendorfd = open_trusted_parent(VENDOR_UNIT_ROOT, managed=True)
        stack.callback(os.close, vendorfd)
        _no_acl(vendorfd)
        active = read_installed(appfd, identity[1], active_pin)
        current = uninstall_vendor_unit(vendorfd, pin)
        def recheck():
            require_persistent_mask()
            for path, fd in ((APP_ROOT, appfd), (VENDOR_UNIT_ROOT, vendorfd)):
                a, b = path.lstat(), os.fstat(fd)
                if (a.st_dev, a.st_ino, a.st_mode, a.st_uid, a.st_gid) != (b.st_dev, b.st_ino, b.st_mode, b.st_uid, b.st_gid):
                    raise ValueError('unit preparation directory identity changed')
                _no_acl(fd)
            if (inspect_service_account(reuse=True) != identity or managed_layout(identity)
                    or upgrade_environment() != env or configuration_fingerprint(env) != config_pin
                    or read_installed(appfd, identity[1], active_pin) != active):
                raise ValueError('unit preparation prerequisites changed')
        recheck()
        if uninstall_vendor_unit(vendorfd, pin) != current:
            raise ValueError('vendor unit inventory changed')
        if current is not None and current[2] != data:
            raise ValueError('vendor unit bytes differ')
        if not apply:
            return 'UNIT_CHECK_OK_NOT_SERVICE_READY'
        if current is None:
            publish(vendorfd, data, target=SERVICE_UNIT)
        else:
            # Explicit retry after a publication/fsync interruption. Do not
            # rewrite exact existing bytes. Ensure the verified inode is synced.
            with os.fdopen(os.open(SERVICE_UNIT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                  dir_fd=vendorfd), 'rb') as stream:
                st = os.fstat(stream.fileno())
                if (st.st_dev, st.st_ino) != current[:2] or stream.read(65537) != data:
                    raise ValueError('vendor unit changed before sync')
                os.fsync(stream.fileno())
            os.fsync(vendorfd)
        actual = uninstall_vendor_unit(vendorfd, pin)
        if actual is None or actual[2] != data or (current is not None and actual != current):
            raise ValueError('unit publication readback mismatch')
        recheck()
        return ('UNIT_STAGED_SERVICE_REMAINS_MASKED' if current is None
                else 'UNIT_ALREADY_STAGED_SERVICE_REMAINS_MASKED')


def uninstall_active(fd, gid, pin):
    if not re.fullmatch(r'[0-9a-f]{64}', pin):
        raise ValueError('explicit active application pin required')
    try:
        st = os.stat(APP_NAME, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino, read_installed(fd, gid, pin))


def uninstall_code(active_pin, unit_pin=None, *, apply=False):
    """Offline, narrow removal, never purge or claim data delivery.

    Initialized, cleanly stopped managed deployments only. Administrator
    excludes other privileged/manual launchers and keeps the persistent mask.
    Unit removal precedes code removal so explicit retry can still validate
    the queue. No automatic recovery of partial/untrusted layouts.
    """
    identity = inspect_service_account(reuse=True)
    if managed_layout(identity):
        raise ValueError('managed layout incomplete')
    with contextlib.ExitStack() as stack:
        app_fd = open_trusted_parent(APP_ROOT, managed=True)
        stack.callback(os.close, app_fd)
        _no_acl(app_fd)
        fcntl.flock(app_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        unit_fd = open_trusted_parent(VENDOR_UNIT_ROOT, managed=True)
        stack.callback(os.close, unit_fd)
        _no_acl(unit_fd)
        require_persistent_mask()
        recheck = stack.enter_context(existing_writer_fence(identity))
        active = uninstall_active(app_fd, identity[1], active_pin)
        vendor = uninstall_vendor_unit(unit_fd, unit_pin)

        def prerequisites(expected_active, expected_vendor):
            require_persistent_mask()
            recheck()
            if inspect_service_account(reuse=True) != identity or managed_layout(identity):
                raise ValueError('uninstall identity or layout changed')
            for path, fd in ((APP_ROOT, app_fd), (VENDOR_UNIT_ROOT, unit_fd)):
                now, opened = path.lstat(), os.fstat(fd)
                if (now.st_dev, now.st_ino, now.st_mode, now.st_uid, now.st_gid) != (
                        opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid, opened.st_gid):
                    raise ValueError('uninstall directory identity changed')
                _no_acl(fd)
            if (uninstall_active(app_fd, identity[1], active_pin) != expected_active
                    or uninstall_vendor_unit(unit_fd, unit_pin) != expected_vendor):
                raise ValueError('uninstall inventory changed')

        # Code absence is only an observation, not proof of completed removal
        # or an empty/delivered queue. Never remove more files in this state.
        if active is None:
            if vendor is not None:
                raise ValueError('active code absent with vendor unit remaining; review required')
            prerequisites(None, None)
            return {'status': 'CODE_ABSENT_NO_REMOVAL', 'queue': 'UNKNOWN',
                    'data_policy': 'RETAINED_NOT_DRAINED', 'service': 'MASKED'}
        summary = uninstall_queue_summary(identity)
        prerequisites(active, vendor)
        if apply:
            if vendor is not None:
                os.unlink(SERVICE_UNIT, dir_fd=unit_fd)
                os.fsync(unit_fd)
                prerequisites(active, None)
            os.unlink(APP_NAME, dir_fd=app_fd)
            os.fsync(app_fd)
            prerequisites(None, None)
        return {'status': 'CODE_REMOVED_SERVICE_REMAINS_MASKED' if apply else 'UNINSTALL_CHECK_OK_NO_REMOVAL',
                'queue': summary, 'data_policy': 'RETAINED_NOT_DRAINED',
                'service': 'MASKED', 'vendor_unit_removed': bool(apply and vendor is not None)}


# P7-O01/O02: reuse the offline lifecycle prerequisites; no new state engine.
def require_fresh_managed(fd):
    # Normal managed install is code publication BEFORE layout preparation.
    # Even an empty pre-existing state root is ambiguous; do not adopt it.
    if os.path.lexists(STATE_ROOT) or os.path.lexists(MASK_ROOT / SERVICE_UNIT):
        raise ValueError('existing managed state or mask; reinstall review required')
    # The fresh contract publishes code before the vendor Unit. Any existing
    # Unit (including a dangling symlink) is an ambiguous partial deployment.
    try:
        (VENDOR_UNIT_ROOT / SERVICE_UNIT).lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError('existing vendor unit; deployment review required')
    if any(n in (PREVIOUS_APP, ROLLBACK_FROM_APP) or n.startswith('retained-')
           for n in os.listdir(fd)):
        raise ValueError('retained application evidence; reinstall review required')


@contextlib.contextmanager
def residual_lifecycle():
    identity = inspect_service_account(reuse=True)
    if managed_layout(identity):
        raise ValueError('managed layout incomplete')
    env = upgrade_environment()
    config_pin = configuration_fingerprint(env)
    fd = open_trusted_parent(APP_ROOT, managed=True)
    try:
        _no_acl(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_persistent_mask()
        with existing_writer_fence(identity) as recheck:
            def prerequisites():
                require_persistent_mask()
                recheck()
                if (inspect_service_account(reuse=True) != identity or managed_layout(identity)
                        or upgrade_environment() != env or configuration_fingerprint(env) != config_pin):
                    raise ValueError('lifecycle prerequisites changed')
                now, opened = APP_ROOT.lstat(), os.fstat(fd)
                if (now.st_dev, now.st_ino, now.st_mode, now.st_uid, now.st_gid) != (
                        opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid, opened.st_gid):
                    raise ValueError('application directory identity changed')
                _no_acl(fd)
            prerequisites()
            yield fd, identity, env, prerequisites
    finally:
        os.close(fd)


def reinstall_code(data, reference, *, apply=False):
    """Adopt only initialized, stopped state with a pinned former application.

    Caller supplies trusted reference bytes from the last deployed version.
    This does not infer provenance from mutable state or restore any state.
    """
    validate_archive(data)
    validate_archive(reference)
    state_transition = data != reference and require_code_compatibility(reference, data)
    new_pin = hashlib.sha256(data).hexdigest()
    with residual_lifecycle() as (fd, identity, env, prerequisites):
        require_absent(fd)
        if state_transition:
            # The active code is absent. Validate the pinned former reader as
            # well, with an independent temporary copy, before admitting a
            # cross-contract candidate. In particular R2 -> R1 cannot hide
            # quarantine tables behind a legacy user_version.
            reference_stage = '.' + APP_NAME + '.reinstall-reference-' + uuid.uuid4().hex
            write_upgrade_file(fd, reference_stage, reference, identity[1])
            try:
                read_managed_app(fd, reference_stage, identity[1], hashlib.sha256(reference).hexdigest())
                candidate_compatibility(APP_ROOT / reference_stage, identity, env)
                prerequisites()
                require_absent(fd)
            finally:
                os.unlink(reference_stage, dir_fd=fd)
                os.fsync(fd)
        stage = '.' + APP_NAME + '.reinstall-' + uuid.uuid4().hex
        write_upgrade_file(fd, stage, data, identity[1])
        try:
            read_managed_app(fd, stage, identity[1], new_pin)
            candidate_compatibility(APP_ROOT / stage, identity, env)
            prerequisites()
            require_absent(fd)
            if read_managed_app(fd, stage, identity[1], new_pin) != data:
                raise ValueError('candidate changed')
            if apply:
                publish(fd, data, service_gid=identity[1])
                read_installed(fd, identity[1], new_pin)
                prerequisites()
        finally:
            os.unlink(stage, dir_fd=fd)
            os.fsync(fd)
    return ('CODE_REINSTALLED_STATE_RETAINED_SERVICE_MASKED' if apply
            else 'REINSTALL_CHECK_OK_NO_PUBLICATION')


def retained_archive_name(name, pin):
    if name not in (PREVIOUS_APP, ROLLBACK_FROM_APP) or not re.fullmatch(r'[0-9a-f]{64}', pin):
        raise ValueError('invalid retained code pin')
    return 'retained-' + name.removesuffix('.pyz') + '-' + pin + '.pyz'


def retained_inventory(fd, gid, name, pin):
    """A missing fixed name is acceptable only with the exact archived copy.

    Never interpret a partial file as absent or overwrite an archive.
    """
    if pin is None:
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        raise ValueError('every fixed retained application needs an explicit pin')
    archive = retained_archive_name(name, pin)
    try:
        fixed = read_managed_app(fd, name, gid, pin)
    except FileNotFoundError:
        fixed = None
    try:
        saved = read_managed_app(fd, archive, gid, pin)
    except FileNotFoundError:
        saved = None
    if fixed is None and saved is None:
        raise ValueError('pinned retained application absent')
    if fixed is not None and saved is not None and fixed != saved:
        raise ValueError('retained evidence mismatch')
    return (name, archive, pin, fixed, saved)


def archive_retained_code(active_pin, previous_pin, rollback_pin=None, *, apply=False, checker=None):
    """Explicitly retire the fixed rollback slots, not their evidence bytes.

    Independent fsynced copies are verified before fixed names are removed.
    A retry may use a matching archive after an interrupted copy/unlink.
    Keep the service masked; no upgrade or restart is implicit.
    """
    if rollback_pin is not None and rollback_pin == previous_pin:
        raise ValueError('distinct previous and rollback source pins required')
    with residual_lifecycle() as (fd, identity, env, prerequisites):
        gid = identity[1]
        active = read_installed(fd, gid, active_pin)
        specs = ((PREVIOUS_APP, previous_pin), (ROLLBACK_FROM_APP, rollback_pin))
        def inventory():
            return tuple(retained_inventory(fd, gid, name, pin) for name, pin in specs)
        observed = inventory()
        if observed[0] is None:
            raise ValueError('explicit previous application pin required')
        for item in observed:
            if item is not None:
                data = item[3] if item[3] is not None else item[4]
                if data != active:
                    require_code_compatibility(active, data)
        # Reinstallation may have introduced a third compatible application.
        # Archive is byte preservation, not an assertion of rollback lineage.
        # The exact fixed pins and current-state compatibility remain mandatory.
        if active_pin == LEGACY_CHECKLESS_SHA256:
            # Same narrow known legacy exception used for rollback. If a
            # cutover was interrupted before the newer code became active,
            # accept an explicitly pinned candidate solely as the checker.
            source = observed[1]
            if source is None and checker is None:
                raise ValueError('legacy active requires a pinned compatible checker')
            if source is not None and checker is not None:
                raise ValueError('ambiguous legacy checker')
            if source is None:
                data = checker
                validate_archive(data)
            else:
                data = source[3] if source[3] is not None else source[4]
            with zipfile.ZipFile(io.BytesIO(active)) as a, zipfile.ZipFile(io.BytesIO(data)) as b:
                if any(a.read(n) != b.read(n) for n in APP_FILES - {'__main__.py'}):
                    raise ValueError('legacy archive requires identical runtime modules')
            if source is not None:
                candidate_compatibility(APP_ROOT / (source[0] if source[3] is not None else source[1]), identity, env)
            else:
                stage = '.' + APP_NAME + '.archive-check-' + uuid.uuid4().hex
                write_upgrade_file(fd, stage, data, gid)
                try:
                    read_managed_app(fd, stage, gid, hashlib.sha256(data).hexdigest())
                    candidate_compatibility(APP_ROOT / stage, identity, env)
                finally:
                    os.unlink(stage, dir_fd=fd)
                    os.fsync(fd)
        else:
            if checker is not None:
                raise ValueError('external checker only for exact known legacy active')
            candidate_compatibility(APP_ROOT / APP_NAME, identity, env)
        def verify_current(expected):
            prerequisites()
            if read_installed(fd, gid, active_pin) != active or inventory() != tuple(expected):
                raise ValueError('retained inventory changed')
        expected = list(observed)
        verify_current(expected)
        if apply:
            for i, item in enumerate(expected):
                if item is None or item[3] is None:
                    continue
                name, archive, pin, fixed, saved = item
                if saved is None:
                    write_upgrade_file(fd, archive, fixed, gid)
                    saved = read_managed_app(fd, archive, gid, pin)
                    expected[i] = (name, archive, pin, fixed, saved)
                verify_current(expected)
                # Also fsync an already-present exact copy on interrupted retry.
                handle = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    os.fsync(handle)
                finally:
                    os.close(handle)
                os.fsync(fd)
                verify_current(expected)
                os.unlink(name, dir_fd=fd)
                os.fsync(fd)
                expected[i] = (name, archive, pin, None, saved)
                verify_current(expected)
        return {'status': ('RETAINED_CODE_ARCHIVED_SERVICE_MASKED' if apply else
                           'RETAINED_CODE_CHECK_OK_NO_ARCHIVE'),
                'archives': [item[1] for item in observed if item is not None],
                'active_sha256': active_pin, 'service': 'MASKED'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true')
    action.add_argument('--install', action='store_true')
    action.add_argument('--check-reinstall', action='store_true')
    action.add_argument('--reinstall', action='store_true')
    action.add_argument('--check-archive-retained', action='store_true')
    action.add_argument('--archive-retained', action='store_true')
    action.add_argument('--check-upgrade', action='store_true')
    action.add_argument('--upgrade', action='store_true')
    action.add_argument('--check-rollback', action='store_true')
    action.add_argument('--rollback', action='store_true')
    action.add_argument('--check-uninstall', action='store_true', help='inspect stopped managed code and queue without removal')
    action.add_argument('--uninstall', action='store_true', help='remove pinned code only; retain all data and persistent mask')
    action.add_argument('--check-unit', action='store_true', help='inspect fixed vendor unit publication only')
    action.add_argument('--prepare-unit', action='store_true', help='publish exact vendor unit; keep service masked')
    action.add_argument('--check-layout', action='store_true', help='read-only managed layout metadata check')
    action.add_argument('--prepare-layout', action='store_true', help='explicitly create missing managed directories only')
    parser.add_argument('--managed', action='store_true', help='explicit dedicated service account deployment')
    parser.add_argument('--reuse-service-account', action='store_true', help='explicitly reuse an existing validated reserved identity')
    parser.add_argument('--payload', type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--installed-sha256')
    parser.add_argument('--previous-sha256')
    parser.add_argument('--reference-payload', type=Path)
    parser.add_argument('--reference-sha256')
    parser.add_argument('--rollback-from-sha256')
    parser.add_argument('--unit-sha256', help='explicit pin of exact shipped vendor unit to stage or remove')
    parser.add_argument('--unit-payload', type=Path, help='exact shipped vendor unit source for unit preparation')
    parser.add_argument('--destination-dir', type=Path)
    args = parser.parse_args(argv)
    if (args.check or args.install) and any(x is None for x in (args.payload, args.sha256, args.destination_dir)):
        parser.error('code operation requires --payload, --sha256 and --destination-dir')
    try:
        if sys.platform != 'linux' or sys.version_info < (3, 10):
            raise ValueError('Linux and Python 3.10+ required')
        import sqlite3, ssl, fcntl  # standard-library prerequisites, no state created
        if args.reuse_service_account and not args.managed:
            raise ValueError('account reuse requires managed deployment')
        if args.managed and os.geteuid() != 0:
            raise PermissionError('managed deployment requires root')
        if args.check_unit or args.prepare_unit:
            if (not args.managed or not args.reuse_service_account
                    or any(x is None for x in (args.installed_sha256, args.unit_sha256, args.unit_payload))
                    or any(x is not None for x in (args.payload, args.sha256, args.destination_dir,
                                                   args.previous_sha256, args.reference_payload,
                                                   args.reference_sha256, args.rollback_from_sha256))):
                raise ValueError('unit preparation requires managed reuse, active and unit pins; fixed paths')
            data = verify_unit_payload(args.unit_payload, args.unit_sha256)
            print(prepare_vendor_unit(args.installed_sha256, data, args.unit_sha256, apply=args.prepare_unit))
            return 0
        if args.unit_payload is not None:
            raise ValueError('unit payload only valid for unit preparation')
        if args.check_reinstall or args.reinstall:
            if (not args.managed or not args.reuse_service_account
                    or any(x is None for x in (args.payload, args.sha256, args.reference_payload, args.reference_sha256))
                    or any(x is not None for x in (args.destination_dir, args.installed_sha256, args.previous_sha256,
                                                   args.rollback_from_sha256, args.unit_sha256))):
                raise ValueError('reinstall requires managed reuse, candidate and former-code reference pins; fixed paths')
            data = verify_payload(args.payload, args.sha256)
            reference = verify_payload(args.reference_payload, args.reference_sha256)
            print(reinstall_code(data, reference, apply=args.reinstall))
            return 0
        if args.reference_payload is not None or args.reference_sha256 is not None:
            raise ValueError('reference only valid for reinstall')
        if args.check_archive_retained or args.archive_retained:
            if (not args.managed or not args.reuse_service_account
                    or any(x is None for x in (args.installed_sha256, args.previous_sha256))
                    or any(x is not None for x in (args.destination_dir, args.unit_sha256))
                    or (args.payload is None) != (args.sha256 is None)):
                raise ValueError('archive requires managed reuse and active/previous pins; fixed paths')
            checker = verify_payload(args.payload, args.sha256) if args.payload is not None else None
            print(json.dumps(archive_retained_code(args.installed_sha256, args.previous_sha256,
                                                  args.rollback_from_sha256, apply=args.archive_retained,
                                                  checker=checker), sort_keys=True))
            return 0
        if args.rollback_from_sha256 is not None:
            raise ValueError('rollback source digest only valid for retained archive')
        if args.check_uninstall or args.uninstall:
            if (not args.managed or not args.reuse_service_account or args.installed_sha256 is None
                    or any(x is not None for x in (args.payload, args.sha256, args.destination_dir, args.previous_sha256))):
                raise ValueError('uninstall requires managed reuse and active pin; fixed paths, no payload or purge')
            print(json.dumps(uninstall_code(args.installed_sha256, args.unit_sha256, apply=args.uninstall), sort_keys=True))
            return 0
        if args.unit_sha256 is not None:
            raise ValueError('unit digest only valid for uninstall')
        if args.check_rollback or args.rollback:
            if (not args.managed or not args.reuse_service_account
                    or any(x is not None for x in (args.payload, args.sha256, args.destination_dir))
                    or any(x is None for x in (args.installed_sha256, args.previous_sha256))):
                raise ValueError('rollback requires explicit source/previous pins and managed reuse; fixed paths')
            print(rollback_code(args.installed_sha256, args.previous_sha256, apply=args.rollback))
            return 0
        if args.previous_sha256 is not None:
            raise ValueError('previous digest only valid for rollback')
        if args.check_upgrade or args.upgrade:
            if (not args.managed or not args.reuse_service_account or args.destination_dir is not None
                    or any(x is None for x in (args.payload, args.sha256, args.installed_sha256))):
                raise ValueError('upgrade requires managed identity reuse and both pinned digests; fixed destination')
            data = verify_payload(args.payload, args.sha256)
            upgrade_code(data, args.installed_sha256, apply=args.upgrade)
            print('CODE_UPGRADED_SERVICE_REMAINS_MASKED' if args.upgrade else 'UPGRADE_CHECK_OK_NO_CUTOVER')
            return 0
        if args.check_layout or args.prepare_layout:
            if (not args.managed or not args.reuse_service_account
                    or any(x is not None for x in (args.payload, args.sha256, args.destination_dir))
                    or (args.prepare_layout and args.installed_sha256 is None)
                    or (args.check_layout and args.installed_sha256 is not None)):
                raise ValueError('layout requires managed reuse; preparation requires active application pin; check is metadata-only')
            identity = inspect_service_account(reuse=True)
            missing = managed_layout(identity)
            if args.prepare_layout:
                # Fresh code must be published first. Reuse the same app lock
                # and exact installed payload validator as the offline lifecycle.
                fd = open_trusted_parent(APP_ROOT, managed=True)
                try:
                    _no_acl(fd)
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    active = read_installed(fd, identity[1], args.installed_sha256)
                    if inspect_service_account(reuse=True) != identity:
                        raise ValueError('service identity changed')
                    a, b = APP_ROOT.lstat(), os.fstat(fd)
                    if (a.st_dev, a.st_ino, a.st_mode, a.st_uid, a.st_gid) != (b.st_dev, b.st_ino, b.st_mode, b.st_uid, b.st_gid):
                        raise ValueError('application directory identity changed')
                    _no_acl(fd)
                    if read_installed(fd, identity[1], args.installed_sha256) != active:
                        raise ValueError('application changed before layout preparation')
                    missing = managed_layout(identity, create=True)
                finally:
                    os.close(fd)
            for path in missing:
                print('MISSING ' + path)
            print('LAYOUT_METADATA_CHECK_ONLY' if args.check_layout else 'LAYOUT_PREPARED_NO_STATE_INITIALIZED')
            return 0
        if args.installed_sha256 is not None:
            raise ValueError('installed digest only valid for managed lifecycle operations')
        if args.managed and args.destination_dir != APP_ROOT:
            raise ValueError('managed code publication requires fixed application directory')
        if not args.managed and args.destination_dir == APP_ROOT:
            raise ValueError('fixed managed destination requires managed lifecycle operation')
        data = verify_payload(args.payload, args.sha256)
        fd = (open_trusted_parent(args.destination_dir, managed=True) if args.managed
              else open_trusted_parent(args.destination_dir))
        try:
            require_absent(fd)
            if args.managed:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                require_absent(fd)
                require_fresh_managed(fd)
                identity = inspect_service_account(reuse=args.reuse_service_account)
                if args.install:
                    identity = prepare_service_account(identity)
                    require_fresh_managed(fd)
                    publish(fd, data, service_gid=identity[1])
            elif args.install:
                publish(fd, data)
        finally:
            os.close(fd)
        if args.managed:
            print('MANAGED_CODE_PUBLISHED_NO_SERVICE_STARTED' if args.install else
                  'MANAGED_CHECK_OK_ACCOUNT_' + ('CREATE_REQUIRED' if identity is None else 'REUSE_VALIDATED'))
        else:
            print('CODE_PUBLISHED_NO_SERVICE_STARTED' if args.install else 'PACKAGE_CHECK_OK_NOT_INSTALLED')
        return 0
    except (OSError, ValueError, ImportError, zipfile.BadZipFile, RuntimeError, subprocess.SubprocessError, StopIteration):
        # A failure after publication (e.g. fsync) may leave code; never auto-delete it.
        if args.check_unit or args.prepare_unit:
            print('Probe unit preparation refused or incomplete; inspect actual vendor unit and keep service masked; no activation.', file=sys.stderr)
        elif args.check_reinstall or args.reinstall or args.check_archive_retained or args.archive_retained:
            print('Probe lifecycle operation refused or incomplete; retain state and code evidence; keep service masked.', file=sys.stderr)
        elif args.check_uninstall or args.uninstall:
            print('Probe uninstall refused or incomplete; keep service masked and inspect actual code and unit; no data purge or service activation.', file=sys.stderr)
        elif args.check_rollback or args.rollback:
            print('Probe rollback refused or incomplete; retain all code and inspect actual digests; no service started.', file=sys.stderr)
        elif args.check_upgrade or args.upgrade:
            print('Probe upgrade refused or incomplete; retain previous code and inspect actual digests; no service started.', file=sys.stderr)
        elif args.check_layout or args.prepare_layout:
            print('Probe layout operation refused or incomplete; inspect actual directories; no state initialized or service started.', file=sys.stderr)
        else:
            print('Probe package operation refused or incomplete; inspect destination and any partial account; no service started.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    if not sys.flags.isolated or not sys.flags.no_site:
        print('Invoke the installer with python3 -I -S -B.', file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main())
