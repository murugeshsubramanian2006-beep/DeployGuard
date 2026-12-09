"""Security, password hashing, and path validation utilities for DeployGuard."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"
MIN_PASSWORD_LENGTH = 8


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with high iterations."""
    if not isinstance(plain_password, str) or not plain_password:
        raise ValueError("Password must be a non-empty string.")
    return generate_password_hash(plain_password, method=PASSWORD_HASH_METHOD)


def verify_password(password_hash: str, plain_password: str) -> bool:
    """Verify a plaintext password against a stored password hash."""
    if not password_hash or not isinstance(plain_password, str):
        return False
    return check_password_hash(password_hash, plain_password)


def validate_password_strength(plain_password: str) -> tuple[bool, str | None]:
    """Validate minimum password strength requirements for administrator accounts."""
    if not isinstance(plain_password, str) or len(plain_password) < MIN_PASSWORD_LENGTH:
        return (
            False,
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.",
        )
    return True, None


def generate_csrf_token() -> str:
    """Generate a cryptographically secure random token for CSRF protection."""
    return secrets.token_urlsafe(32)


def _is_restricted_system_directory(resolved_path: Path) -> tuple[bool, str | None]:
    """Check whether a canonical path is a drive root or critical system directory."""
    # Reject filesystem roots (e.g., C:\, A:\, /)
    if resolved_path == Path(resolved_path.anchor) or len(resolved_path.parts) <= 1:
        return True, "Drive root directories cannot be registered for monitoring."

    if os.name == "nt":
        norm = os.path.normcase(str(resolved_path))
        system_drive = os.environ.get("SystemDrive", "C:")
        system_root = os.environ.get("SystemRoot", f"{system_drive}\\Windows")

        blocked_prefixes = [
            os.path.normcase(system_root),
            os.path.normcase(f"{system_drive}\\Program Files"),
            os.path.normcase(f"{system_drive}\\Program Files (x86)"),
            os.path.normcase(f"{system_drive}\\ProgramData"),
            os.path.normcase(f"{system_drive}\\System Volume Information"),
            os.path.normcase(f"{system_drive}\\$Recycle.Bin"),
            os.path.normcase(f"{system_drive}\\Recovery"),
            os.path.normcase(f"{system_drive}\\PerfLogs"),
        ]
        # Also block drive-level recycle/system folders on any drive letter
        drive_prefix = os.path.normcase(resolved_path.drive)
        if drive_prefix:
            blocked_prefixes.extend(
                [
                    os.path.normcase(f"{drive_prefix}\\System Volume Information"),
                    os.path.normcase(f"{drive_prefix}\\$Recycle.Bin"),
                ]
            )

        for prefix in blocked_prefixes:
            if norm == prefix or norm.startswith(prefix + os.sep):
                return (
                    True,
                    "Critical system directories cannot be registered for monitoring.",
                )

        # Reject the top-level Users directory itself, while allowing specific project subfolders
        users_root = os.path.normcase(f"{system_drive}\\Users")
        if norm == users_root:
            return (
                True,
                "The system Users root directory cannot be registered. Select a specific application folder instead.",
            )
    else:
        norm = str(resolved_path)
        blocked_posix = (
            "/etc",
            "/bin",
            "/sbin",
            "/usr",
            "/var",
            "/proc",
            "/sys",
            "/dev",
            "/boot",
            "/root",
            "/lib",
            "/lib64",
        )
        for prefix in blocked_posix:
            if norm == prefix or norm.startswith(prefix + "/"):
                return (
                    True,
                    "Critical system directories cannot be registered for monitoring.",
                )

    return False, None


def validate_monitoring_directory(
    raw_path: str,
    allowed_roots: list[str] | None = None,
) -> tuple[bool, str | None, str | None]:
    """Validate and normalize a local directory path intended for monitoring.

    Rejects empty paths, symbolic links, non-existent paths, files, unreadable
    directories, drive roots, critical system directories, and paths outside
    optional allowed_roots. Returns (is_valid, normalized_path, error_message).
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False, None, "Directory path is required."

    cleaned = raw_path.strip()
    if "\x00" in cleaned:
        return False, None, "Directory path contains invalid characters."

    try:
        candidate = Path(cleaned)
    except (OSError, ValueError):
        return False, None, "Directory path syntax is invalid."

    try:
        if candidate.is_symlink():
            return (
                False,
                None,
                "Symbolic links cannot be registered as monitored root directories.",
            )
        if not candidate.exists():
            return False, None, "The specified directory does not exist."
        if not candidate.is_dir():
            return False, None, "The specified path is not a directory."

        # Reject any symlink component in the path hierarchy
        for parent in candidate.parents:
            if parent.is_symlink():
                return (
                    False,
                    None,
                    "Paths containing symbolic links cannot be registered for monitoring.",
                )

        resolved_path = candidate.resolve(strict=True)
        resolved = str(resolved_path)
    except OSError:
        return False, None, "The specified directory could not be accessed."

    restricted, restriction_error = _is_restricted_system_directory(resolved_path)
    if restricted:
        return False, None, restriction_error

    if allowed_roots:
        in_scope = False
        for root in allowed_roots:
            try:
                root_resolved = Path(root).resolve(strict=True)
                resolved_path.relative_to(root_resolved)
                in_scope = True
                break
            except (OSError, ValueError):
                continue
        if not in_scope:
            return (
                False,
                None,
                "The specified directory is outside the permitted monitoring scope.",
            )

    if not os.access(resolved, os.R_OK):
        return False, None, "The specified directory is not readable."

    try:
        # Attempt a lightweight directory listing to verify read permission on Windows
        with os.scandir(resolved) as it:
            next(it, None)
    except PermissionError:
        return False, None, "Permission denied when accessing the specified directory."
    except OSError:
        return False, None, "The specified directory could not be read."

    return True, resolved, None


def is_safe_subpath(root_dir: str, candidate_path: str) -> bool:
    """Check whether candidate_path stays within root_dir without symlink escape."""
    try:
        root_resolved = Path(root_dir).resolve(strict=True)
        cand = Path(candidate_path)
        if cand.is_symlink():
            return False
        cand_resolved = cand.resolve(strict=False)
        cand_resolved.relative_to(root_resolved)
        return True
    except (OSError, ValueError):
        return False
