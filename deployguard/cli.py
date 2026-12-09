"""Controlled CLI commands for DeployGuard administration."""

from __future__ import annotations

import sqlite3

import click
from flask import Flask

from deployguard.database import init_db, standalone_db
from deployguard.models import (
    create_admin_user,
    get_user_by_username,
    update_user_password,
)
from deployguard.security import validate_password_strength, verify_password


def register_cli(app: Flask) -> None:
    """Register controlled administrative CLI commands on the Flask app."""

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True, help="Administrator username.")
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Administrator password (minimum 8 characters).",
    )
    def create_admin_command(username: str, password: str) -> None:
        """Create an administrator account in the local SQLite database."""
        cleaned_username = username.strip()
        if not cleaned_username:
            raise click.ClickException("Username cannot be empty.")

        ok, err = validate_password_strength(password)
        if not ok:
            raise click.ClickException(err or "Password does not meet requirements.")

        db_path = app.config["DATABASE_PATH"]
        with standalone_db(db_path) as conn:
            init_db(
                conn,
                default_scan_interval=app.config.get("DEFAULT_SCAN_INTERVAL", 300),
            )
            if get_user_by_username(conn, cleaned_username) is not None:
                raise click.ClickException(
                    f"Administrator '{cleaned_username}' already exists."
                )
            try:
                user_id = create_admin_user(conn, cleaned_username, password)
            except sqlite3.IntegrityError as exc:
                raise click.ClickException(
                    f"Could not create administrator account: {exc}"
                ) from exc

        click.echo(
            f"Administrator '{cleaned_username}' created successfully (id={user_id})."
        )

    @app.cli.command("reset-admin-password")
    @click.option(
        "--username", prompt=True, help="Username of the existing administrator."
    )
    def reset_admin_password_command(username: str) -> None:
        """Reset the password of an existing administrator account.

        The new password is read only through hidden interactive prompts (never
        as a command-line argument), validated with the existing password policy,
        and stored as a Werkzeug PBKDF2 hash. Only the target user's password
        hash and updated_at timestamp are modified; no accounts, tables, or other
        records are created, deleted, or reset.
        """
        cleaned_username = username.strip()
        if not cleaned_username:
            raise click.ClickException("Username cannot be empty.")

        db_path = app.config["DATABASE_PATH"]
        with standalone_db(db_path) as conn:
            user = get_user_by_username(conn, cleaned_username)
            if user is None or user["role"] != "admin":
                raise click.ClickException(
                    f"Administrator '{cleaned_username}' was not found. "
                    "No changes were made."
                )

            new_password = click.prompt(
                "New password", hide_input=True, show_default=False
            )
            confirm_password = click.prompt(
                "Confirm new password", hide_input=True, show_default=False
            )
            if new_password != confirm_password:
                raise click.ClickException(
                    "Passwords do not match. No changes were made."
                )

            ok, err = validate_password_strength(new_password)
            if not ok:
                raise click.ClickException(
                    f"{err or 'Password does not meet requirements.'} "
                    "No changes were made."
                )

            update_user_password(conn, user["id"], new_password)

            refreshed = get_user_by_username(conn, cleaned_username)
            if refreshed is None or not verify_password(
                refreshed["password_hash"], new_password
            ):
                raise click.ClickException(
                    "Password reset could not be verified. Please try again."
                )

        click.echo(f"Password for administrator '{cleaned_username}' was reset successfully.")
