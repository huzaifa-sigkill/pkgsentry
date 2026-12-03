"""Safe unpacking of package archives.

Package archives are untrusted input. This module never executes anything from
them and refuses entries that could escape the extraction directory (absolute
paths, ``..`` components, symlinks, hard links, device files). It also caps the
number of members and the total uncompressed size to defend against archive bombs.
"""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path, PurePosixPath

MAX_MEMBERS = 20_000
MAX_TOTAL_BYTES = 250 * 1024 * 1024  # 250 MB uncompressed
MAX_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MB per file

ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")


class UnsafeArchiveError(Exception):
    """Raised when an archive contains entries we refuse to extract."""


def is_archive(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(s) for s in ARCHIVE_SUFFIXES)


def _check_member_name(name: str) -> PurePosixPath:
    # Normalise Windows separators that some zip tools write.
    pure = PurePosixPath(name.replace("\\", "/"))
    if pure.is_absolute() or (pure.parts and pure.parts[0].endswith(":")):
        raise UnsafeArchiveError(f"absolute path in archive: {name!r}")
    if ".." in pure.parts:
        raise UnsafeArchiveError(f"path traversal in archive: {name!r}")
    return pure


def _safe_target(dest: Path, member: PurePosixPath) -> Path:
    target = (dest / member).resolve()
    if dest.resolve() not in target.parents and target != dest.resolve():
        raise UnsafeArchiveError(f"entry escapes extraction directory: {member}")
    return target


def _extract_zip(archive: Path, dest: Path) -> list[str]:
    skipped: list[str] = []
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise UnsafeArchiveError(f"archive has too many members ({len(infos)})")
        total = sum(i.file_size for i in infos)
        if total > MAX_TOTAL_BYTES:
            raise UnsafeArchiveError(f"archive expands to {total} bytes, limit is {MAX_TOTAL_BYTES}")
        for info in infos:
            member = _check_member_name(info.filename)
            # Unix mode lives in the high 16 bits of external_attr; 0o120000 = symlink.
            mode = info.external_attr >> 16
            if (mode & 0o170000) == 0o120000:
                skipped.append(f"skipped symlink: {info.filename}")
                continue
            if info.is_dir():
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                skipped.append(f"skipped oversized file: {info.filename}")
                continue
            target = _safe_target(dest, member)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                # Read with a hard cap in case the header lies about the size.
                data = src.read(MAX_MEMBER_BYTES + 1)
                if len(data) > MAX_MEMBER_BYTES:
                    raise UnsafeArchiveError(f"member larger than declared: {info.filename}")
                out.write(data)
    return skipped


def _extract_tar(archive: Path, dest: Path) -> list[str]:
    skipped: list[str] = []
    with tarfile.open(archive, mode="r:*") as tf:
        members = tf.getmembers()
        if len(members) > MAX_MEMBERS:
            raise UnsafeArchiveError(f"archive has too many members ({len(members)})")
        total = sum(m.size for m in members if m.isfile())
        if total > MAX_TOTAL_BYTES:
            raise UnsafeArchiveError(f"archive expands to {total} bytes, limit is {MAX_TOTAL_BYTES}")
        for m in members:
            member = _check_member_name(m.name)
            if m.issym() or m.islnk():
                skipped.append(f"skipped link: {m.name}")
                continue
            if m.isdir():
                continue
            if not m.isfile():
                skipped.append(f"skipped special file: {m.name}")
                continue
            if m.size > MAX_MEMBER_BYTES:
                skipped.append(f"skipped oversized file: {m.name}")
                continue
            target = _safe_target(dest, member)
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            if src is None:
                continue
            with src, open(target, "wb") as out:
                out.write(src.read(MAX_MEMBER_BYTES))
    return skipped


def extract(archive: Path, dest: Path) -> list[str]:
    """Extract ``archive`` into ``dest``. Returns notes about skipped entries."""
    dest.mkdir(parents=True, exist_ok=True)
    name = archive.name.lower()
    if name.endswith((".whl", ".zip")):
        if not zipfile.is_zipfile(archive):
            raise UnsafeArchiveError(f"not a valid zip archive: {archive.name}")
        return _extract_zip(archive, dest)
    try:
        return _extract_tar(archive, dest)
    except tarfile.TarError as exc:
        raise UnsafeArchiveError(f"not a valid tar archive: {archive.name} ({exc})") from exc
