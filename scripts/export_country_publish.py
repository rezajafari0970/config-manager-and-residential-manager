"""Expose only pinned public country databases to the unprivileged export reader."""
import contextlib
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import time

EXPORT_DIR = Path('/var/lib/config-repair-export-country')
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
FICLONE = 0x40049409
DATASET = re.compile(r'(dbip|iplocate)-[0-9a-f]{64}\.sqlite')


def trusted(fd, directory=False):
    info = os.fstat(fd)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    # The system service runs as root. Using euid also lets isolated test
    # installs validate resources they own without changing account ownership.
    if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not kind(info.st_mode):
        raise ValueError('untrusted_export_source')
    return info


def read_manifest(config):
    with os.fdopen(os.open(config, READ_FLAGS), 'rb') as manifest:
        trusted(manifest.fileno())
        raw = manifest.read(65537)
    if len(raw) > 65536:
        raise ValueError('country_manifest_size')
    parsed = json.loads(raw)
    if parsed.get('version') != 'ads-country.v2':
        raise ValueError('country_manifest_version')
    return parsed


@contextlib.contextmanager
def open_directory(path):
    fd = os.open(path, DIR_FLAGS)
    try:
        trusted(fd, directory=True)
        yield fd
    finally:
        os.close(fd)


def copy_dataset(in_fd, out_fd, entry, lineage):
    digest = entry['sha256']
    if not re.fullmatch('[a-f0-9]{64}', digest):
        raise ValueError('dataset_digest')
    src = Path(entry['path']).name
    expected = r'dbip-\d{4}-\d{2}-' if lineage == 'dbip' else 'iplocate-'
    if not re.fullmatch(expected + digest[:16] + r'\.sqlite', src):
        raise ValueError('dataset_source')
    published = f'{lineage}-{digest}.sqlite'
    with os.fdopen(os.open(src, READ_FLAGS, dir_fd=in_fd), 'rb') as source:
        origin = trusted(source.fileno())
        try:
            existing = os.open(published, READ_FLAGS, dir_fd=out_fd)
        except FileNotFoundError:
            pass
        else:
            with os.fdopen(existing, 'rb') as previous:
                old = trusted(previous.fileno())
                # Already pinned and atomically published in a root-owned
                # directory. Repeated refreshes cost no full-file copy or hash.
                if old.st_size == origin.st_size and old.st_mode & 0o777 == 0o444:
                    return published
        temp = '.geo-' + secrets.token_hex(12)
        try:
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(temp, flags, 0o600, dir_fd=out_fd), 'w+b') as target:
                try:
                    fcntl.ioctl(target.fileno(), FICLONE, source.fileno())
                except OSError as exc:
                    if exc.errno not in (errno.EOPNOTSUPP, errno.ENOTTY, errno.EXDEV, errno.EINVAL, errno.ENOSYS):
                        raise
                    shutil.copyfileobj(source, target, 1024 * 1024)
                target.flush()
                target.seek(0)
                if hashlib.file_digest(target, 'sha256').hexdigest() != digest:
                    raise ValueError('export_checksum')
                os.fchmod(target.fileno(), 0o444)
                os.fsync(target.fileno())
            os.replace(temp, published, src_dir_fd=out_fd, dst_dir_fd=out_fd)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp, dir_fd=out_fd)
    return published


def selected_providers(directory, config):
    providers = read_manifest(config)['providers']
    selected = []
    for name, lineage in [('dbip-country-lite', 'dbip'), ('iplocate-country', 'iplocate')]:
        matches = [p for p in providers if p.get('name') == name and p.get('lineage') == lineage
                   and p.get('driver') == 'sqlite-ranges']
        if len(matches) != 1 or Path(matches[0]['path']).parent != directory or type(matches[0].get('released_at')) is not int:
            raise ValueError('missing_independent_dataset')
        selected.append((matches[0], lineage))
    return selected


def retire_old_generation(target, keep):
    # Start the grace period at deactivation, even for an old monthly database.
    try:
        fd = os.open('manifest.json', READ_FLAGS, dir_fd=target)
    except FileNotFoundError:
        return
    with os.fdopen(fd, 'rb') as manifest:
        trusted(manifest.fileno())
        raw = manifest.read(8193)
    try:
        previous = json.loads(raw) if len(raw) <= 8192 else {}
    except ValueError:
        return
    for row in previous.get('providers', []):
        name = row.get('file', '')
        if DATASET.fullmatch(name) and name not in keep:
            with contextlib.suppress(FileNotFoundError):
                os.utime(name, dir_fd=target, follow_symlinks=False)


def publish(directory, config, output=EXPORT_DIR):
    directory = Path(directory)
    # An incomplete source installation does not create a public registry.
    selected_providers(directory, config)
    output = Path(output)
    # The default parent /var/lib is root-owned. Do not traverse symlinks or
    # accept writable source/destination directories from the panel account.
    with open_directory(output.parent) as parent:
        try:
            os.mkdir(output.name, mode=0o755, dir_fd=parent)
        except FileExistsError:
            pass
    with open_directory(directory) as source, open_directory(output) as target:
        os.fchmod(target, 0o755)
        # Serialize the export-only bootstrap with the daily updater.
        lock = os.open('.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=target)
        with os.fdopen(lock, 'r+b') as guard:
            trusted(guard.fileno())
            fcntl.flock(guard, fcntl.LOCK_EX)
            rows = []
            for entry, lineage in selected_providers(directory, config):
                name = copy_dataset(source, target, entry, lineage)
                rows.append(dict(lineage=lineage, file=name, sha256=entry['sha256'], released_at=entry['released_at']))
            keep = {row['file'] for row in rows}
            retire_old_generation(target, keep)
            raw = json.dumps(dict(version='export-country.v1', providers=rows), sort_keys=True).encode()
            temp = '.manifest-' + secrets.token_hex(12)
            try:
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(temp, flags, 0o600, dir_fd=target), 'wb') as f:
                    f.write(raw)
                    f.flush()
                    os.fchmod(f.fileno(), 0o444)
                    os.fsync(f.fileno())
                os.replace(temp, 'manifest.json', src_dir_fd=target, dst_dir_fd=target)
                os.fsync(target)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temp, dir_fd=target)
            # In-flight exports can finish against the previous generation.
            for name in os.listdir(target):
                if name not in keep and DATASET.fullmatch(name):
                    st = os.stat(name, dir_fd=target, follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode) and st.st_mtime < time.time() - 86400:
                        os.unlink(name, dir_fd=target)
