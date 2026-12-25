"""
Lightweight Redis bridge connecting Celery workers (`worker-network`, `worker-web`, `worker-cloud`)
with the main FastAPI TaskEngine for:
  - Per-process / per-step cooperative cancellation (terminates ONLY the active subprocess, zero orphans)
  - Live telemetry (real RPS, progress %, live ports/URLs/findings counts, PID)
  - Live streamed terminal log lines from inside worker containers
Falls back cleanly to no-ops when `FLAWHAWK_REDIS_URL` is unset or Redis is unreachable.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from app.config import REDIS_URL

_TTL_SEC = 7200
_MAX_LOGS = 250
_redis_lock = threading.Lock()
_redis_client: Any = None
_redis_init_attempted = False


def _get_redis() -> Any:
    global _redis_client, _redis_init_attempted
    if not REDIS_URL:
        return None
    if _redis_init_attempted and _redis_client is not None:
        return _redis_client
    with _redis_lock:
        if _redis_client is not None:
            return _redis_client
        try:
            import redis  # type: ignore

            cli = redis.Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=1.5, socket_timeout=2.0)
            cli.ping()
            _redis_client = cli
            _redis_init_attempted = True
            return cli
        except Exception:
            _redis_init_attempted = True
            return None


def set_cancel_step(celery_task_id: str) -> bool:
    if not celery_task_id:
        return False
    cli = _get_redis()
    if cli is None:
        return False
    try:
        cli.set(f"flawhawk:cancel_step:{celery_task_id}", "1", ex=_TTL_SEC)
        return True
    except Exception:
        return False


def is_cancel_step_set(celery_task_id: str) -> bool:
    if not celery_task_id:
        return False
    cli = _get_redis()
    if cli is None:
        return False
    try:
        return bool(cli.get(f"flawhawk:cancel_step:{celery_task_id}"))
    except Exception:
        return False


def clear_cancel_step(celery_task_id: str) -> None:
    if not celery_task_id:
        return
    cli = _get_redis()
    if cli is None:
        return
    try:
        cli.delete(f"flawhawk:cancel_step:{celery_task_id}")
    except Exception:
        pass


def publish_worker_telemetry(celery_task_id: str, **fields: Any) -> None:
    if not celery_task_id or not fields:
        return
    cli = _get_redis()
    if cli is None:
        return
    key = f"flawhawk:telemetry:{celery_task_id}"
    try:
        existing_raw = cli.get(key)
        payload: Dict[str, Any] = json.loads(existing_raw) if existing_raw else {}
        payload.update(fields)
        payload["updated_at"] = time.time()
        cli.set(key, json.dumps(payload), ex=_TTL_SEC)
    except Exception:
        pass


def read_worker_telemetry(celery_task_id: str) -> Dict[str, Any]:
    if not celery_task_id:
        return {}
    cli = _get_redis()
    if cli is None:
        return {}
    try:
        raw = cli.get(f"flawhawk:telemetry:{celery_task_id}")
        return json.loads(raw) if raw else {}
    except Exception:
        return {}


def append_worker_log(celery_task_id: str, level: str, message: str) -> None:
    if not celery_task_id or not message:
        return
    cli = _get_redis()
    if cli is None:
        return
    key = f"flawhawk:logs:{celery_task_id}"
    try:
        entry = json.dumps({"level": level, "message": message[:1000]})
        pipe = cli.pipeline()
        pipe.rpush(key, entry)
        pipe.ltrim(key, -_MAX_LOGS, -1)
        pipe.expire(key, _TTL_SEC)
        pipe.execute()
    except Exception:
        pass


def drain_worker_logs(celery_task_id: str, offset: int = 0) -> Tuple[List[Dict[str, str]], int]:
    if not celery_task_id:
        return [], offset
    cli = _get_redis()
    if cli is None:
        return [], offset
    try:
        items = cli.lrange(f"flawhawk:logs:{celery_task_id}", offset, -1) or []
        out: List[Dict[str, str]] = []
        for raw in items:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict) and obj.get("message"):
                    out.append({"level": str(obj.get("level", "INFO")), "message": str(obj["message"])})
            except Exception:
                continue
        return out, offset + len(items)
    except Exception:
        return [], offset


class RemoteTaskContext:
    """
    Drop-in duck-typed TaskContext for Celery worker adapters so subprocesses stream real
    logs, RPS/progress telemetry, and honor per-process user cancellation without orphans.
    """

    def __init__(self, celery_task_id: str, tool_name: str = "") -> None:
        self.task_id = celery_task_id or ""
        self.celery_task_id = celery_task_id or ""
        self.tool_name = tool_name
        self._proc: Any = None
        if self.celery_task_id:
            publish_worker_telemetry(self.celery_task_id, tool=tool_name)

    def log(self, message: str, level: str = "INFO") -> None:
        append_worker_log(self.celery_task_id, level, message)

    def update(self, **fields: Any) -> None:
        publish_worker_telemetry(self.celery_task_id, **fields)

    def register_process(self, proc: Any) -> None:
        self._proc = proc
        pid = getattr(proc, "pid", None)
        if pid:
            publish_worker_telemetry(self.celery_task_id, pid=int(pid))

    def unregister_process(self, proc: Any) -> None:
        if self._proc is proc:
            self._proc = None
        publish_worker_telemetry(self.celery_task_id, pid=None)

    def is_step_cancelled(self) -> bool:
        return is_cancel_step_set(self.celery_task_id)

    @property
    def step_cancelled(self) -> bool:
        return self.is_step_cancelled()
