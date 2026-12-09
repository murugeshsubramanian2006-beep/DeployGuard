"""SHA-256 hashing, exclusion matching, and safe directory traversal for DeployGuard.

Design rules:
- File content is the only input to integrity hashing (never names, sizes or times).
- Files are read in fixed-size chunks so large files do not exhaust memory.
- Symbolic links and Windows junctions are never followed.
- Every visited path is verified to remain inside the registered root directory.
- Unreadable, disappearing or changing files are recorded as failures, never fatal.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatch
from typing import BinaryIO

CHUNK_SIZE = 64 * 1024


class FileHashError(Exception):
    """Raised when a single file cannot be hashed safely."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class FileRecord:
    relative_path: str
    file_name: str
    sha256_hash: str
    file_size: int
    file_mtime: str

    def as_dict(self) -> dict:
        return {
            "relative_path": self.relative_path,
            "file_name": self.file_name,
            "sha256_hash": self.sha256_hash,
            "file_size": self.file_size,
            "file_mtime": self.file_mtime,
        }


@dataclass
class FileFailure:
    relative_path: str
    reason: str


@dataclass
class CollectionResult:
    files: list[FileRecord] = field(default_factory=list)
    failures: list[FileFailure] = field(default_factory=list)
    excluded_files: int = 0
    excluded_dirs: int = 0
    skipped_links: int = 0
    oversized_files: int = 0

    @property
    def hashed_count(self) -> int:
        return len(self.files)

    @property
    def failed_count(self) -> int:
        return len(self.failures)

    @property
    def included_count(self) -> int:
        """Eligible files after exclusion (successfully hashed plus failed)."""
        return self.hashed_count + self.failed_count

    @property
    def excluded_count(self) -> int:
        return (
            self.excluded_files
            + self.excluded_dirs
            + self.skipped_links
            + self.oversized_files
        )


def sha256_of_stream(stream: BinaryIO, chunk_size: int = CHUNK_SIZE) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest from a binary stream."""
    digest = hashlib.sha256()
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _open_for_read(path: str) -> BinaryIO:
    """Open a file for binary reading (isolated for testability)."""
    return open(path, "rb")


def compute_sha256(path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """Compute the SHA-256 digest of a file's contents using chunked reads."""
    with _open_for_read(path) as fh:
        return sha256_of_stream(fh, chunk_size)


def _iso_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def hash_file_safely(path: str) -> tuple[str, int, str]:
    """Hash a regular file and return (sha256_hex, size_bytes, mtime_iso_utc).

    Raises FileHashError with a user-safe reason if the file is not a regular
    file, disappears, cannot be read, is swapped, or changes while being hashed.
    """
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        raise FileHashError("File disappeared before it could be hashed.") from None
    except PermissionError:
        raise FileHashError("File metadata could not be read (permission denied).") from None
    except OSError:
        raise FileHashError("File metadata could not be read.") from None

    if stat.S_ISLNK(before.st_mode):
        raise FileHashError("Symbolic links are not followed.")
    if not stat.S_ISREG(before.st_mode):
        raise FileHashError("Not a regular file.")

    try:
        with _open_for_read(path) as fh:
            opened = os.fstat(fh.fileno())
            # Detect the path being swapped for another file between lstat and open.
            if before.st_ino and opened.st_ino and (
                before.st_ino != opened.st_ino or before.st_dev != opened.st_dev
            ):
                raise FileHashError("File was replaced while being hashed.")
            digest = sha256_of_stream(fh)
            after = os.fstat(fh.fileno())
    except FileHashError:
        raise
    except FileNotFoundError:
        raise FileHashError("File disappeared before it could be hashed.") from None
    except PermissionError:
        raise FileHashError("File could not be read (permission denied).") from None
    except OSError:
        raise FileHashError("File could not be read.") from None

    if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
        raise FileHashError("File changed while being hashed.")

    return digest, int(after.st_size), _iso_utc(after.st_mtime)


def is_excluded(name: str, relative_path: str, rules: list[str]) -> bool:
    """Return True if an entry matches any configured exclusion rule.

    - Rules without a slash (for example ".git" or "*.pyc") match the entry name
      at any depth.
    - Rules containing a slash (for example "build/*.map") match the full
      relative path using forward slashes.
    Matching is case-insensitive on Windows (fnmatch uses os.path.normcase).
    """
    rel = relative_path.replace("\\", "/")
    for raw_rule in rules:
        rule = str(raw_rule).strip().replace("\\", "/").strip("/")
        if not rule:
            continue
        if "/" in rule:
            if fnmatch(rel, rule):
                return True
        elif fnmatch(name, rule):
            return True
    return False


def is_within_root(root_real: str, candidate: str) -> bool:
    """Verify that candidate resolves to a location inside root_real."""
    try:
        real = os.path.realpath(candidate)
        root_norm = os.path.normcase(root_real)
        return os.path.commonpath([root_norm, os.path.normcase(real)]) == root_norm
    except (OSError, ValueError):
        return False


def _is_link_like(entry: os.DirEntry) -> bool:
    """Return True for symbolic links and Windows directory junctions."""
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    return False


def collect_baseline_files(
    root_dir: str,
    exclusion_rules: list[str],
    max_file_size_bytes: int | None = None,
) -> CollectionResult:
    """Walk a registered directory and hash every eligible regular file."""
    result = CollectionResult()
    root_real = os.path.realpath(root_dir)
    stack: list[tuple[str, str]] = [("", root_real)]

    while stack:
        rel_dir, abs_dir = stack.pop()
        try:
            with os.scandir(abs_dir) as iterator:
                entries = sorted(iterator, key=lambda e: e.name)
        except FileNotFoundError:
            result.failures.append(
                FileFailure(rel_dir or ".", "Directory disappeared during scanning.")
            )
            continue
        except PermissionError:
            result.failures.append(
                FileFailure(rel_dir or ".", "Directory could not be read (permission denied).")
            )
            continue
        except OSError:
            result.failures.append(
                FileFailure(rel_dir or ".", "Directory could not be read.")
            )
            continue

        subdirs: list[tuple[str, str]] = []
        for entry in entries:
            rel_path = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            try:
                if _is_link_like(entry):
                    result.skipped_links += 1
                    continue
                entry_is_dir = entry.is_dir(follow_symlinks=False)
                entry_is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                result.failures.append(
                    FileFailure(rel_path, "Entry could not be inspected.")
                )
                continue

            if is_excluded(entry.name, rel_path, exclusion_rules):
                if entry_is_dir:
                    result.excluded_dirs += 1
                else:
                    result.excluded_files += 1
                continue

            if not is_within_root(root_real, entry.path):
                result.failures.append(
                    FileFailure(rel_path, "Path resolves outside the registered directory.")
                )
                continue

            if entry_is_dir:
                subdirs.append((rel_path, entry.path))
                continue

            if not entry_is_file:
                # Devices, sockets, pipes and other special entries are not hashed.
                result.excluded_files += 1
                continue

            if max_file_size_bytes is not None and max_file_size_bytes > 0:
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except FileNotFoundError:
                    result.failures.append(
                        FileFailure(rel_path, "File disappeared before it could be hashed.")
                    )
                    continue
                except OSError:
                    result.failures.append(
                        FileFailure(rel_path, "File metadata could not be read.")
                    )
                    continue
                if size > max_file_size_bytes:
                    result.oversized_files += 1
                    continue

            try:
                digest, size, mtime_iso = hash_file_safely(entry.path)
            except FileHashError as exc:
                result.failures.append(FileFailure(rel_path, exc.reason))
                continue

            result.files.append(
                FileRecord(
                    relative_path=rel_path,
                    file_name=entry.name,
                    sha256_hash=digest,
                    file_size=size,
                    file_mtime=mtime_iso,
                )
            )

        stack.extend(reversed(subdirs))

    result.files.sort(key=lambda r: r.relative_path)
    result.failures.sort(key=lambda f: f.relative_path)
    return result
