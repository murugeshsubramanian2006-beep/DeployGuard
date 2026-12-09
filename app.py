"""DeployGuard application entry point for local development and WSGI servers."""

from __future__ import annotations

import os

from deployguard import create_app

app = create_app(os.environ.get("FLASK_ENV"))

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=app.config.get("DEBUG", False))
