"""Legal routes for Terms of Service and Privacy Policy."""

from __future__ import annotations

from flask import Blueprint, render_template

legal_bp = Blueprint("legal", __name__)


@legal_bp.get("/terms")
def terms():
    """Render the Terms of Service page."""
    return render_template("terms.html")


@legal_bp.get("/privacy")
def privacy():
    """Render the Privacy Policy page."""
    return render_template("privacy.html")
