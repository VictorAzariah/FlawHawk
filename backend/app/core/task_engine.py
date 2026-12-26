"""Async bounded task execution engine with pause, cancel, emergency stop, checkpoints, and RAM-aware scheduling."""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Set

import psutil

from app.config import LOGS_DIR, ensure_data_directories
from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.rate_limiter import HostRateGovernor
from app.core.security import redact_secrets
from app.core.worker_bridge import set_cancel_step


@dataclass
class TaskContext:
    task_id: str
    project_id: str
    target: str
    engine: "TaskEngine"
    pause_event: asyncio.Event = field(default_factory=asyncio.Event)
    cancelled: bool = False
    step_cancelled: bool = False
    active_tool: str = ""
    active_celery_task_id: str = ""
    active_step_started_at: str = ""

    def __post_init__(self) -> None:
        self.pause_event.set()

    def begin_step(self, tool_name: str, celery_task_id: str = "") -> None:
        self.step_cancelled = False
        self.active_tool = tool_name
        self.active_celery_task_id = celery_task_id
        self.active_step_started_at = utcnow_iso()
        self.engine._emit({
            "type": "task_updated",
            "task_id": self.task_id,
            "updates": {
                "active_tool": tool_name,
                "active_remote_task_id": celery_task_id,
                "active_step_started_at": self.active_step_started_at,
                "can_cancel_process": True,
            },
        })

    def end_step(self) -> None:
        self.active_tool = ""
        self.active_celery_task_id = ""
        self.active_step_started_at = ""
        self.step_cancelled = False
        self.engine._emit({
            "type": "task_updated",
            "task_id": self.task_id,
            "updates": {
                "active_tool": "",
                "active_remote_task_id": "",
                "active_step_started_at": "",
                "can_cancel_process": False,
            },
        })

    def is_step_cancelled(self) -> bool:
        return bool(self.step_cancelled or self.cancelled or self.engine.emergency_stopped)

    async def checkpoint(self, state_data: Optional[Dict[str, Any]] = None) -> None:
        """Honor pause, cancellation, memory pressure, and optionally persist checkpoint state."""
        if state_data is not None:
            self.engine.save_checkpoint(self.task_id, state_data)
        if self.cancelled or self.engine.emergency_stopped:
            raise asyncio.CancelledError("Task cancelled or emergency stopped.")
        while not self.pause_event.is_set() or self.engine.global_paused:
            if self.cancelled or self.engine.emergency_stopped:
                raise asyncio.CancelledError("Task cancelled while paused.")
            await asyncio.sleep(0.2)

    def log(self, message: str, level: str = "INFO") -> None:
        self.engine.append_log(self.task_id, message, level=level)

    def update(self, **fields: Any) -> None:
        self.engine.update_task_fields(self.task_id, **fields)

    def register_process(self, proc: asyncio.subprocess.Process) -> None:
        self.engine.register_process(self.task_id, proc)

    def unregister_process(self, proc: asyncio.subprocess.Process) -> None:
        self.engine.unregister_process(self.task_id, proc)


TaskRunnerFn = Callable[[TaskContext], Awaitable[Dict[str, Any]]]


class TaskEngine:
    """Manages bounded scan jobs, memory-aware scheduling, live progress, process trees, and emergency stop."""

    def __init__(
        self,
        db: Database,
        rate_governor: HostRateGovernor,
        max_concurrent_tasks: int = 2,
        max_ram_percent: float = 94.0,
        logs_dir: Optional[Path] = None,
    ) -> None:
        self.db = db
        self.rate_governor = rate_governor
        self.max_concurrent_tasks = max(1, int(max_concurrent_tasks))
        self.max_ram_percent = float(max_ram_percent)
        self.logs_dir = logs_dir or (db.db_path.parent / "task_logs" if not db.is_postgres else LOGS_DIR)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self._semaphore = asyncio.Semaphore(self.max_concurrent_tasks)
        self._contexts: Dict[str, TaskContext] = {}
        self._asyncio_tasks: Dict[str, asyncio.Task[Any]] = {}
        self._processes: Dict[str, List[asyncio.subprocess.Process]] = {}
        self._subscribers: Set[asyncio.Queue[Dict[str, Any]]] = set()
        self.global_paused: bool = False
        self.emergency_stopped: bool = False

    def set_max_concurrency(self, limit: int) -> None:
        self.max_concurrent_tasks = max(1, int(limit))
        self._semaphore = asyncio.Semaphore(self.max_concurrent_tasks)

    def set_max_ram_threshold(self, pct: float) -> None:
        self.max_ram_percent = max(50.0, min(float(pct), 98.0))

    async def _wait_for_resource_headroom(self, ctx: TaskContext) -> None:
        """Pause new job acquisition briefly if system memory exceeds threshold on 16GB hosts."""
        waited = 0
        while psutil.virtual_memory().percent > self.max_ram_percent and waited < 4:
            if ctx.cancelled or self.emergency_stopped:
                raise asyncio.CancelledError("Task cancelled during memory backoff.")
            if waited == 0:
                ctx.log(
                    f"System RAM usage at {psutil.virtual_memory().percent:.1f}% (>{self.max_ram_percent}%); briefly throttling worker start.",
                    level="WARN",
                )
            await asyncio.sleep(1.0)
            waited += 1

    def create_task_record(
        self,
        *,
        project_id: str,
        mode: str,
        target: str,
        tool: str,
        operation: str,
        status: str = "queued",
        parent_task_id: Optional[str] = None,
        scan_config: Optional[Dict[str, Any]] = None,
        phase: str = "queued",
        risk_level: str = "medium",
        module: str = "",
    ) -> str:
        task_id = f"task-{uuid.uuid4().hex[:12]}"
        now = utcnow_iso()
        log_path = str((self.logs_dir / f"{task_id}.log").resolve())
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    id, project_id, parent_task_id, mode, phase, target, tool, operation,
                    status, progress, progress_indeterminate, scan_config_json, log_file_path,
                    risk_level, module, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    project_id,
                    parent_task_id,
                    mode,
                    phase,
                    target,
                    tool,
                    operation,
                    status,
                    json.dumps(scan_config or {}),
                    log_path,
                    risk_level or "medium",
                    module or mode,
                    now,
                ),
            )
        self._emit({"type": "task_created", "task_id": task_id, "project_id": project_id, "status": status, "risk_level": risk_level, "module": module or mode})
        return task_id

    def submit_task(
        self,
        *,
        project_id: str,
        mode: str,
        target: str,
        tool: str,
        operation: str,
        runner: TaskRunnerFn,
        parent_task_id: Optional[str] = None,
        scan_config: Optional[Dict[str, Any]] = None,
        risk_level: str = "medium",
        module: str = "",
    ) -> str:
        self.emergency_stopped = False
        task_id = self.create_task_record(
            project_id=project_id,
            mode=mode,
            target=target,
            tool=tool,
            operation=operation,
            status="queued",
            parent_task_id=parent_task_id,
            scan_config=scan_config,
            risk_level=risk_level,
            module=module or mode,
        )
        ctx = TaskContext(task_id=task_id, project_id=project_id, target=target, engine=self)
        self._contexts[task_id] = ctx

        async def _telemetry_sampler() -> None:
            while task_id in self._contexts:
                self._sample_task_telemetry(task_id)
                await asyncio.sleep(1.5)

        async def _run_wrapper() -> None:
            sampler_task: Optional[asyncio.Task[Any]] = None
            try:
                async with self._semaphore:
                    await self._wait_for_resource_headroom(ctx)
                    await ctx.checkpoint()
                    self.update_task_fields(
                        task_id,
                        status="validating",
                        phase="validating_scope",
                        started_at=utcnow_iso(),
                    )
                    sampler_task = asyncio.create_task(_telemetry_sampler())
                    ctx.log(f"Starting {operation} on target={target} using {tool} (risk={risk_level})")
                    result = await runner(ctx)
                    self.update_task_fields(
                        task_id,
                        status="completed",
                        phase="completed",
                        exit_code=0,
                        pid=None,
                        memory_mb=0.0,
                        cpu_percent=0.0,
                        results_json=json.dumps(result or {}),
                        finished_at=utcnow_iso(),
                    )
                    ctx.log(f"Task {task_id} completed successfully.")
            except asyncio.CancelledError:
                await self._terminate_task_processes(task_id)
                self.update_task_fields(
                    task_id,
                    status="cancelled",
                    phase="cancelled",
                    exit_code=-1,
                    pid=None,
                    memory_mb=0.0,
                    cpu_percent=0.0,
                    finished_at=utcnow_iso(),
                    error_message="Task cancelled by user or emergency stop.",
                )
                self.append_log(task_id, "Task cancelled and child processes terminated.", level="WARN")
            except Exception as exc:
                await self._terminate_task_processes(task_id)
                err_text = redact_secrets(str(exc))
                self.update_task_fields(
                    task_id,
                    status="failed",
                    phase="failed",
                    exit_code=1,
                    pid=None,
                    memory_mb=0.0,
                    cpu_percent=0.0,
                    error_message=err_text,
                    finished_at=utcnow_iso(),
                )
                self.append_log(task_id, f"Task failed: {err_text}", level="ERROR")
            finally:
                if sampler_task and not sampler_task.done():
                    sampler_task.cancel()
                self._contexts.pop(task_id, None)
                self._asyncio_tasks.pop(task_id, None)
                self._processes.pop(task_id, None)

        atask = asyncio.create_task(_run_wrapper(), name=f"flawhawk-{task_id}")
        self._asyncio_tasks[task_id] = atask
        return task_id

    def save_checkpoint(self, task_id: str, checkpoint_data: Dict[str, Any]) -> None:
        with self.db.connection() as conn:
            conn.execute(
                "UPDATE tasks SET checkpoint_json = ? WHERE id = ?",
                (json.dumps(checkpoint_data), task_id),
            )

    def update_task_fields(self, task_id: str, **fields: Any) -> None:
        if not fields:
            return
        allowed_cols = {
            "phase",
            "status",
            "progress",
            "progress_indeterminate",
            "current_rate",
            "ports_discovered",
            "urls_discovered",
            "findings_discovered",
            "executed_command",
            "working_directory",
            "tool_version",
            "exit_code",
            "results_json",
            "stdout_tail",
            "stderr_tail",
            "error_message",
            "started_at",
            "finished_at",
            "pid",
            "memory_mb",
            "cpu_percent",
            "risk_level",
            "module",
        }
        updates = {k: v for k, v in fields.items() if k in allowed_cols}
        if not updates:
            return
        for k in ("executed_command", "stdout_tail", "stderr_tail", "error_message"):
            if k in updates and isinstance(updates[k], str):
                updates[k] = redact_secrets(updates[k])

        assignments = ", ".join(f"{col} = ?" for col in updates.keys())
        params = list(updates.values()) + [task_id]
        with self.db.connection() as conn:
            conn.execute(f"UPDATE tasks SET {assignments} WHERE id = ?", params)
        self._emit({"type": "task_updated", "task_id": task_id, "updates": updates})

    def append_log(self, task_id: str, message: str, level: str = "INFO") -> None:
        from app.core.output_filter import split_and_filter_cr_line
        segs = split_and_filter_cr_line(redact_secrets(message.rstrip()), strip_flawhawk_telemetry=False)
        clean_msg = "\n".join(s for s in segs if s.strip()).strip()
        if not clean_msg:
            return
        now = utcnow_iso()
        with self.db.connection() as conn:
            conn.execute(
                "INSERT INTO task_logs (task_id, timestamp, level, message) VALUES (?, ?, ?, ?)",
                (task_id, now, level, clean_msg),
            )
            row = row_to_dict(conn.execute("SELECT log_file_path, stdout_tail FROM tasks WHERE id = ?", (task_id,)).fetchone())
            if row:
                tail_lines = (row["stdout_tail"] or "").splitlines()[-39:]
                tail_lines.append(f"[{now}] [{level}] {clean_msg}")
                conn.execute("UPDATE tasks SET stdout_tail = ? WHERE id = ?", ("\n".join(tail_lines), task_id))
                log_file = row["log_file_path"]
                if log_file:
                    try:
                        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
                        with open(log_file, "a", encoding="utf-8") as fh:
                            fh.write(f"[{now}] [{level}] {clean_msg}\n")
                    except OSError:
                        pass
        self._emit({"type": "task_log", "task_id": task_id, "level": level, "message": clean_msg, "timestamp": now})

    def register_process(self, task_id: str, proc: asyncio.subprocess.Process) -> None:
        self._processes.setdefault(task_id, []).append(proc)
        if getattr(proc, "pid", None):
            self.update_task_fields(task_id, pid=int(proc.pid))
            self._sample_task_telemetry(task_id)

    def unregister_process(self, task_id: str, proc: asyncio.subprocess.Process) -> None:
        procs = self._processes.get(task_id, [])
        if proc in procs:
            procs.remove(proc)
        if not procs:
            self.update_task_fields(task_id, pid=None, memory_mb=0.0, cpu_percent=0.0)

    def _sample_task_telemetry(self, task_id: str) -> None:
        procs = list(self._processes.get(task_id, []))
        total_rss = 0.0
        total_cpu = 0.0
        lead_pid: Optional[int] = None
        for p in procs:
            if p.returncode is not None or not getattr(p, "pid", None):
                continue
            if lead_pid is None:
                lead_pid = int(p.pid)
            try:
                ps = psutil.Process(p.pid)
                total_rss += ps.memory_info().rss / (1024 * 1024)
                total_cpu += ps.cpu_percent(interval=None)
                for ch in ps.children(recursive=True):
                    try:
                        total_rss += ch.memory_info().rss / (1024 * 1024)
                        total_cpu += ch.cpu_percent(interval=None)
                    except psutil.Error:
                        pass
            except psutil.Error:
                pass
        if lead_pid is None:
            try:
                cur = psutil.Process()
                total_rss = cur.memory_info().rss / (1024 * 1024)
                total_cpu = cur.cpu_percent(interval=None)
            except psutil.Error:
                pass
        upd_tel: Dict[str, Any] = {
            "pid": lead_pid,
            "memory_mb": round(total_rss, 2),
            "cpu_percent": round(total_cpu, 2),
        }
        ctx = self._contexts.get(task_id)
        if ctx is not None and not ctx.active_celery_task_id:
            upd_tel["current_rate"] = round(self.rate_governor.current_observed_rps(), 2)
        self.update_task_fields(task_id, **upd_tel)

    async def _terminate_task_processes(self, task_id: str) -> None:
        procs = list(self._processes.get(task_id, []))
        for proc in procs:
            await terminate_process_tree(proc)

    def pause_task(self, task_id: str) -> bool:
        ctx = self._contexts.get(task_id)
        if not ctx:
            return False
        ctx.pause_event.clear()
        self.update_task_fields(task_id, status="paused", phase="paused")
        self.append_log(task_id, "Task paused by user.", level="WARN")
        return True

    def resume_task(self, task_id: str) -> bool:
        ctx = self._contexts.get(task_id)
        if not ctx:
            return False
        ctx.pause_event.set()
        self.update_task_fields(task_id, status="running", phase="resumed")
        self.append_log(task_id, "Task resumed by user.")
        return True

    async def cancel_current_process(self, task_id: str) -> Dict[str, Any]:
        """Cancel ONLY the currently running tool/subprocess and let the parent task continue to the next stage."""
        ctx = self._contexts.get(task_id)
        if not ctx:
            return {"task_id": task_id, "cancelled_process": False, "detail": "Task is not actively running."}
        tool_label = ctx.active_tool or "active subprocess"
        remote_id = ctx.active_celery_task_id
        ctx.step_cancelled = True
        ctx.pause_event.set()
        remote_signalled = set_cancel_step(remote_id) if remote_id else False
        await self._terminate_task_processes(task_id)
        self.append_log(
            task_id,
            f"User requested cancel for active process ({tool_label}); stopping only this process and continuing to next stage.",
            level="WARN",
        )
        return {
            "task_id": task_id,
            "cancelled_process": True,
            "tool": tool_label,
            "remote_task_id": remote_id,
            "remote_signalled": remote_signalled,
        }

    async def cancel_task(self, task_id: str) -> bool:
        ctx = self._contexts.get(task_id)
        if ctx:
            ctx.cancelled = True
            ctx.step_cancelled = True
            ctx.pause_event.set()
            if ctx.active_celery_task_id:
                set_cancel_step(ctx.active_celery_task_id)
        await self._terminate_task_processes(task_id)
        atask = self._asyncio_tasks.get(task_id)
        if atask and not atask.done():
            atask.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(atask), timeout=2.0)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
            return True

        with self.db.connection() as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'cancelled', phase = 'cancelled', finished_at = COALESCE(finished_at, ?)
                WHERE id = ? AND status IN ('queued', 'validating', 'running', 'paused', 'waiting_for_approval')
                """,
                (utcnow_iso(), task_id),
            )
            return (cur.rowcount or 0) > 0

    def global_pause(self) -> int:
        self.global_paused = True
        count = 0
        for tid, ctx in list(self._contexts.items()):
            ctx.pause_event.clear()
            self.update_task_fields(tid, status="paused", phase="paused_global")
            self.append_log(tid, "Global pause activated.", level="WARN")
            count += 1
        self.db.log_activity("global_pause", f"Global pause applied to {count} active task(s).")
        self._emit({"type": "global_state", "global_paused": True, "emergency_stopped": self.emergency_stopped})
        return count

    def global_resume(self) -> int:
        self.global_paused = False
        self.emergency_stopped = False
        count = 0
        for tid, ctx in list(self._contexts.items()):
            ctx.pause_event.set()
            self.update_task_fields(tid, status="running", phase="resumed")
            self.append_log(tid, "Global pause cleared; task resumed.")
            count += 1
        self.db.log_activity("global_resume", f"Global resume applied to {count} task(s).")
        self._emit({"type": "global_state", "global_paused": False, "emergency_stopped": False})
        return count

    async def emergency_stop(self) -> int:
        self.emergency_stopped = True
        self.global_paused = False
        task_ids = list(set(list(self._contexts.keys()) + list(self._asyncio_tasks.keys())))
        for tid in task_ids:
            await self.cancel_task(tid)

        now = utcnow_iso()
        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE tasks
                SET status = 'cancelled',
                    phase = 'emergency_stopped',
                    finished_at = COALESCE(finished_at, ?),
                    error_message = 'Stopped by global emergency stop.'
                WHERE status IN ('queued', 'validating', 'running', 'paused')
                """,
                (now,),
            )
        self.db.log_activity("emergency_stop", f"Emergency stop triggered across {len(task_ids)} active task(s).")
        self._emit({"type": "emergency_stop", "stopped_count": len(task_ids)})
        return len(task_ids)

    def _enrich_task_runtime(self, row: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not row:
            return row
        tid = str(row.get("id") or "")
        ctx = self._contexts.get(tid)
        if ctx:
            row["active_tool"] = ctx.active_tool or ""
            row["active_remote_task_id"] = ctx.active_celery_task_id or ""
            row["active_step_started_at"] = ctx.active_step_started_at or ""
            elapsed_sec = 0
            if ctx.active_step_started_at:
                try:
                    from datetime import datetime, timezone
                    st = datetime.fromisoformat(ctx.active_step_started_at.replace("Z", "+00:00"))
                    elapsed_sec = max(0, int((datetime.now(timezone.utc) - st).total_seconds()))
                except Exception:
                    elapsed_sec = 0
            row["active_step_elapsed_sec"] = elapsed_sec
            row["can_cancel_process"] = bool(ctx.active_tool or ctx.active_celery_task_id or self._processes.get(tid))
        else:
            row["active_tool"] = ""
            row["active_remote_task_id"] = ""
            row["active_step_started_at"] = ""
            row["active_step_elapsed_sec"] = 0
            row["can_cancel_process"] = False
        return row

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self.db.connection() as conn:
            return self._enrich_task_runtime(row_to_dict(conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()))

    def list_tasks(self, project_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM tasks WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._enrich_task_runtime(r) for r in rows_to_dicts(rows)]  # type: ignore[misc]

    def get_task_logs(self, task_id: str, limit: int = 200) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM task_logs WHERE task_id = ? ORDER BY id DESC LIMIT ?",
                (task_id, limit),
            ).fetchall()
        return list(reversed(rows_to_dicts(rows)))

    def _emit(self, payload: Dict[str, Any]) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    async def subscribe(self) -> AsyncIterator[Dict[str, Any]]:
        queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=250)
        self._subscribers.add(queue)
        try:
            yield {
                "type": "snapshot",
                "global_paused": self.global_paused,
                "emergency_stopped": self.emergency_stopped,
                "observed_rps": self.rate_governor.current_observed_rps(),
                "ram_percent": psutil.virtual_memory().percent,
            }
            while True:
                event = await queue.get()
                yield event
        finally:
            self._subscribers.discard(queue)


async def terminate_process_tree(proc: asyncio.subprocess.Process, grace_seconds: float = 2.0) -> None:
    if proc.returncode is not None:
        return
    try:
        parent = psutil.Process(proc.pid)
        children = parent.children(recursive=True)
        for child in children:
            try:
                child.terminate()
            except psutil.Error:
                pass
        try:
            proc.terminate()
        except ProcessLookupError:
            pass

        _, alive = psutil.wait_procs(children, timeout=grace_seconds)
        for p in alive:
            try:
                p.kill()
            except psutil.Error:
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=grace_seconds)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
    except psutil.NoSuchProcess:
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.0)
            except Exception:
                pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
