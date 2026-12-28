"""The web app: /secret/<key> and /fields/<key> for External Secrets Operator, and the health probes."""

import hmac
import logging
import sys
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import keys, lookup, session
from .config import BRIDGE_TOKEN, HEALTH_PORT, VAULT
from .fields import get_field, item_fields

log = logging.getLogger(__name__)


class _ProbeAccessFilter(logging.Filter):
    """Drop uvicorn access lines for successful /health and /ready probes. Failed probes still log."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args  # uvicorn: (client, method, path, http_version, status)
        if isinstance(args, tuple) and len(args) == 5 and args[2] in ("/health", "/ready"):
            return not (isinstance(args[4], int) and args[4] < 400)
        return True


# uvicorn sets up its loggers before it imports this module, so the filter stays attached.
logging.getLogger("uvicorn.access").addFilter(_ProbeAccessFilter())


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        session.prepare_dir()
    except OSError as e:
        log.error("Session directory unusable: %s", e)
        sys.exit(1)
    with session.lock:
        if failed := session.login():
            log.error("Login to Proton Pass failed: %s — exiting", failed)
            sys.exit(1)
    log.info("proton-relay ready | vault=%s", VAULT)
    yield


app = FastAPI(title="proton-relay", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
bearer = HTTPBearer()


@app.middleware("http")
async def health_port_serves_probes_only(request: Request, call_next):
    """A monitor allowed onto HEALTH_PORT gets the probes there and never reaches the secrets."""
    # The routed path. request.url.path is rebuilt from the Host header, which a client can fake.
    if request.scope["server"][1] == HEALTH_PORT and request.scope["path"] not in ("/health", "/ready"):
        return Response(status_code=404)
    return await call_next(request)


def verify_token(creds: HTTPAuthorizationCredentials = Security(bearer)) -> None:
    if not hmac.compare_digest(creds.credentials.encode(), BRIDGE_TOKEN):
        raise HTTPException(401, "Unauthorized")


def _resolve(key: str, with_field: bool) -> tuple[keys.Ref, str | None, dict]:
    """Parse the key and fetch its item. Refused requests are logged once, at WARNING."""
    try:
        ref, field = keys.parse(key, with_field)
        return ref, field, lookup.get_item(ref)
    except HTTPException as e:
        if e.status_code < 500:
            log.warning("Refused %s: %s", key, e.detail)
        raise


@app.get("/health")
def health():
    return {"status": "ok"}


# Ready once the startup login succeeded, and it stays ready. An unready pod is taken out of the Service,
# so with one replica no request would arrive to trigger the re-login that heals a broken session.
@app.get("/ready")
def ready():
    return {"ready": True}


@app.get("/secret/{key:path}", dependencies=[Depends(verify_token)])
def get_secret(key: str, response: Response):
    response.headers["Cache-Control"] = "no-store"
    ref, field, item = _resolve(key, with_field=True)
    value = get_field(item_fields(item), field)
    if value is None:
        log.warning("Refused %s: field not found", key)
        raise HTTPException(404, f"Field '{field}' not found in {ref}")
    log.info("Served %s", key)
    return {"value": value}


@app.get("/fields/{key:path}", dependencies=[Depends(verify_token)])
def list_fields(key: str):
    ref, _, item = _resolve(key, with_field=False)
    names = dict.fromkeys(name for name, _ in item_fields(item))  # each name once, in order
    return {"item": str(ref), "id": item.get("id"), "fields": list(names)}
