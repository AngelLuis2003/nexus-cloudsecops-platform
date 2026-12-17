import json
import logging
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.database import User
from app.security import get_current_user

logger = logging.getLogger("nexus.access")
router = APIRouter(prefix="/api/v1/operations", tags=["Operations"])

_started_at = time.monotonic()
_lock = threading.Lock()
_requests_total = 0
_status_counts: Counter[str] = Counter()
_latency_samples: deque[float] = deque(maxlen=2000)


class OperationalMetrics(BaseModel):
    status: str
    generated_at: datetime
    uptime_seconds: float
    requests_total: int
    requests_in_sample_window: int
    status_counts: dict[str, int]
    average_latency_ms: float
    p95_latency_ms: float


async def observe_request(request: Request, call_next):
    """Log request metadata without recording credentials, headers, or query values."""
    global _requests_total
    request_id = uuid4().hex
    started = time.perf_counter()
    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
    except Exception:
        elapsed_ms = (time.perf_counter() - started) * 1000
        route = request.scope.get("route")
        route_template = getattr(route, "path", "unmatched")
        _record_request(status_code, elapsed_ms)
        logger.exception(
            json.dumps({
                "event": "http_request",
                "request_id": request_id,
                "method": request.method,
                "route": route_template,
                "status_code": status_code,
                "duration_ms": round(elapsed_ms, 2),
            }, separators=(",", ":"))
        )
        raise

    elapsed_ms = (time.perf_counter() - started) * 1000
    route = request.scope.get("route")
    route_template = getattr(route, "path", "unmatched")
    _record_request(status_code, elapsed_ms)
    response.headers["X-Request-ID"] = request_id
    logger.info(
        json.dumps({
            "event": "http_request",
            "request_id": request_id,
            "method": request.method,
            "route": route_template,
            "status_code": status_code,
            "duration_ms": round(elapsed_ms, 2),
        }, separators=(",", ":"))
    )
    return response


def _record_request(status_code: int, elapsed_ms: float) -> None:
    global _requests_total
    with _lock:
        _requests_total += 1
        _status_counts[str(status_code)] += 1
        _latency_samples.append(max(0.0, elapsed_ms))


def _metrics_snapshot() -> dict:
    with _lock:
        samples = sorted(_latency_samples)
        count = len(samples)
        average = sum(samples) / count if count else 0.0
        p95_index = min(count - 1, int(count * 0.95)) if count else 0
        return {
            "requests_total": _requests_total,
            "requests_in_sample_window": count,
            "status_counts": dict(_status_counts),
            "average_latency_ms": round(average, 2),
            "p95_latency_ms": round(samples[p95_index], 2) if count else 0.0,
        }


def reset_metrics() -> None:
    """Reset in-memory metrics; intended for isolated automated tests."""
    global _requests_total
    with _lock:
        _requests_total = 0
        _status_counts.clear()
        _latency_samples.clear()


@router.get("/metrics", response_model=OperationalMetrics)
def read_operational_metrics(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    metrics = _metrics_snapshot()
    return OperationalMetrics(
        status="operational",
        generated_at=datetime.now(timezone.utc),
        uptime_seconds=round(time.monotonic() - _started_at, 2),
        **metrics,
    )
