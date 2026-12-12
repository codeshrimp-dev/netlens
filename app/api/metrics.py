from fastapi import APIRouter, Request, Response

from app.db import opened
from app.metrics import render_metrics
from app.scanner.scans import running_scan

router = APIRouter(tags=["metrics"])


@router.get("/metrics")
def metrics(request: Request) -> Response:
    """Prometheus scrape endpoint. Needs the same token as the API (Prometheus: `authorization: credentials: <token>`)."""
    with opened(request.app.state.db_path) as conn:
        text = render_metrics(conn, scan_running=running_scan(conn) is not None, data_dir=request.app.state.settings.data_dir,
                              passive=(request.app.state.passive.status() if getattr(request.app.state, "passive", None) is not None else None))
    return Response(text, media_type="text/plain; version=0.0.4; charset=utf-8")
