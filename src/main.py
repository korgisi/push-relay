"""Entry point: `uv run python -m src.main` starts the push relay service."""

from __future__ import annotations

import logging
import sys

import uvicorn
from pydantic import ValidationError

from src.apns import suppress_http_client_logs
from src.app import create_app
from src.settings import RelaySettings


def configure_logging(level: str) -> None:
    logging.basicConfig(level=level.upper())
    suppress_http_client_logs()


def load_settings() -> RelaySettings:
    try:
        return RelaySettings()  # type: ignore[call-arg]
    except ValidationError as error:
        lines = [
            f"  {'.'.join(str(part) for part in issue['loc']).upper() or 'settings'}: {issue['msg']}"
            for issue in error.errors()
        ]
        sys.exit("Invalid configuration:\n" + "\n".join(lines))


def main() -> None:
    settings = load_settings()
    configure_logging(settings.log_level)
    app = create_app(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level,
    )


if __name__ == "__main__":
    main()
