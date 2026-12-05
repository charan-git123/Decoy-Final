"""Entry point for running the DECOY-X monitor console locally."""
from __future__ import annotations

import logging
import os

from app import create_app, socketio

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

app = create_app()

if __name__ == "__main__":
    host = os.environ.get("MONITOR_HOST", "127.0.0.1")
    port = int(os.environ.get("MONITOR_PORT", "5000"))
    logging.getLogger(__name__).info("DECOY-X dashboard listening at http://%s:%d", host, port)
    socketio.run(app, host=host, port=port, allow_unsafe_werkzeug=True)
