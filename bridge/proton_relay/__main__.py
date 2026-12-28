"""Start the relay as the image does: the API on port 8080, and the probes alone on HEALTH_PORT when set."""

import socket
import sys

import uvicorn

from .config import HEALTH_PORT


def serve(port: int = 8080) -> None:
    ports = [port, HEALTH_PORT] if HEALTH_PORT else [port]
    server = uvicorn.Server(uvicorn.Config("proton_relay.main:app", host="0.0.0.0", port=port))
    server.run(sockets=[socket.create_server(("0.0.0.0", p)) for p in ports])
    if not server.started:
        sys.exit(3)  # startup failed: exit as the uvicorn command does


if __name__ == "__main__":
    serve()
