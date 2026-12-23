"""Cross-platform utilities: atomic I/O, subprocess runner, retries, colors, logging."""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .__version__ import __version__
from .config import get_managed_tools_dir

try:
    from colorama import Fore as _ColoramaFore, Style as _ColoramaStyle
    try:
        from colorama import just_fix_windows_console as _colorama_fix_console
    except ImportError:
        _colorama_fix_console = None
    _COLORAMA_AVAILABLE = True
except Exception:
    _ColoramaFore = None
    _ColoramaStyle = None
    _colorama_fix_console = None
    _COLORAMA_AVAILABLE = False

_ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


class _NullColor:
    def __getattr__(self, _name: str) -> str:
        return ""


class ColorPalette:
    """TTY-aware color wrapper that disables ANSI codes in non-interactive output."""

    def __init__(self, enabled: Optional[bool] = None):
        self.enabled = False
        self.Fore: Any = _NullColor()
        self.Style: Any = _NullColor()
        self.configure(enabled)

    def configure(self, enabled: Optional[bool] = None) -> "ColorPalette":
        if enabled is None:
            no_color = bool(os.getenv("NO_COLOR", "").strip())
            try:
                is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
            except Exception:
                is_tty = False
            enabled = (not no_color) and is_tty
        self.enabled = bool(enabled) and _COLORAMA_AVAILABLE
        if self.enabled and _colorama_fix_console is not None:
            try:
                # Enables Windows VT100 processing in-place without wrapping/breaking sys.stdout
                _colorama_fix_console()
            except Exception:
                pass
        if self.enabled and _ColoramaFore is not None and _ColoramaStyle is not None:
            self.Fore = _ColoramaFore
            self.Style = _ColoramaStyle
        else:
            self.Fore = _NullColor()
            self.Style = _NullColor()
        return self


COLORS = ColorPalette()


def configure_colors(use_color: Optional[bool] = None) -> ColorPalette:
    """Reconfigure global color palette in place based on CLI flags and TTY state."""
    return COLORS.configure(use_color)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    return _ANSI_ESCAPE_RE.sub("", text or "")


def safe_print(text: str = "", stream=None, end: str = "\n", flush: bool = False) -> None:
    """Print text safely even on Windows consoles with non-UTF-8 codepages."""
    target = stream if stream is not None else sys.stdout
    out_text = text
    if COLORS.enabled and "\x1b[" in out_text and COLORS.Style.RESET_ALL and not out_text.endswith(COLORS.Style.RESET_ALL):
        out_text = f"{out_text}{COLORS.Style.RESET_ALL}"
    try:
        print(out_text, file=target, end=end, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(target, "encoding", None) or "ascii"
        cleaned = out_text.encode(enc, errors="replace").decode(enc, errors="replace")
        print(cleaned, file=target, end=end, flush=flush)


def mask_secret(secret: str) -> str:
    """Return a masked representation of an API key or token for display."""
    s = (secret or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:3]}{'*' * min(8, len(s) - 6)}{s[-3:]}"


def redact_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Mask any known secret tokens from diagnostic messages or logs."""
    if not text:
        return text
    result = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            result = result.replace(secret, "[REDACTED]")
    # Redact common key query params and Bearer headers if present
    result = re.sub(r"([?&](?:key|apikey|api_key|token|secret)=)[^&\s]+", r"\1[REDACTED]", result, flags=re.I)
    result = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]+", r"\1[REDACTED]", result, flags=re.I)
    return result


class DiagnosticLogger:
    """Thread-safe console + optional file logger with secret redaction."""

    def __init__(
        self,
        verbose: bool = False,
        debug: bool = False,
        quiet: bool = False,
        log_file: Optional[str] = None,
        secrets: Iterable[str] = (),
    ):
        self.verbose = bool(verbose or debug)
        self.debug_enabled = bool(debug)
        self.quiet = bool(quiet)
        self._lock = threading.Lock()
        self._secrets = [s for s in secrets if s]
        self._log_path: Optional[Path] = Path(log_file).expanduser() if log_file else None
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def set_secrets(self, secrets: Iterable[str]) -> None:
        with self._lock:
            self._secrets = [s for s in secrets if s]

    def _write_file(self, level: str, msg: str) -> None:
        if self._log_path is None:
            return
        clean = strip_ansi(redact_secrets(msg, self._secrets))
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            with open(self._log_path, "a", encoding="utf-8") as fh:
                fh.write(f"[{ts}] [{level}] {clean}\n")

    def info(self, msg: str, color: str = "") -> None:
        clean = redact_secrets(msg, self._secrets)
        self._write_file("INFO", clean)
        if not self.quiet:
            safe_print((color or "") + clean)

    def detail(self, msg: str, color: str = "") -> None:
        clean = redact_secrets(msg, self._secrets)
        self._write_file("VERBOSE", clean)
        if self.verbose and not self.quiet:
            safe_print((color or "") + clean)

    def warn(self, msg: str) -> None:
        clean = redact_secrets(msg, self._secrets)
        self._write_file("WARN", clean)
        if not self.quiet:
            safe_print(COLORS.Fore.YELLOW + clean)

    def error(self, msg: str) -> None:
        clean = redact_secrets(msg, self._secrets)
        self._write_file("ERROR", clean)
        safe_print(COLORS.Fore.RED + clean, stream=sys.stderr)

    def debug(self, msg: str) -> None:
        clean = redact_secrets(msg, self._secrets)
        self._write_file("DEBUG", clean)
        if self.debug_enabled and not self.quiet:
            safe_print(COLORS.Fore.CYAN + f"[debug] {clean}")


def find_executable(names: Sequence[str]) -> Optional[str]:
    """Cross-platform executable lookup across PATH, managed tools dir, and Go/Git dirs."""
    managed = get_managed_tools_dir()
    if managed.is_dir():
        for name in names:
            found = shutil.which(name, path=str(managed))
            if found:
                return found

    for name in names:
        found = shutil.which(name)
        if found:
            return found

    # Check common fallback directories where tools might live
    extra_dirs: List[Path] = []
    if os.name == "nt":
        extra_dirs.extend([
            Path.home() / "go" / "bin",
            Path(os.getenv("GOPATH", "")) / "bin" if os.getenv("GOPATH") else Path.home() / "go" / "bin",
            Path(r"C:\Program Files\Git\cmd"),
            Path(r"C:\Program Files\GitHub CLI"),
            Path(r"C:\Program Files\Nmap"),
            Path(r"C:\Program Files (x86)\Nmap"),
        ])
    else:
        extra_dirs.extend([
            Path.home() / "go" / "bin",
            Path("/usr/local/go/bin"),
            Path("/usr/local/bin"),
            Path.home() / ".local" / "bin",
        ])
    for d in extra_dirs:
        if not d.exists():
            continue
        for name in names:
            found = shutil.which(name, path=str(d))
            if found:
                return found
    return None


@dataclass
class SubprocessOutcome:
    """Detailed subprocess execution outcome preserving exit code, stderr, and timeout state."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str = ""


def run_subprocess_detailed(
    cmd: Sequence[str],
    input_text: Optional[str] = None,
    timeout: Optional[int] = 60,
    logger: Optional[DiagnosticLogger] = None,
    env: Optional[Dict[str, str]] = None,
) -> SubprocessOutcome:
    """Run an external command safely (`timeout=None` or `<= 0` disables timeout)."""
    if not cmd:
        return SubprocessOutcome(returncode=1, stdout="", stderr="", error="empty command")
    cmd_list = [str(part) for part in cmd]
    eff_timeout: Optional[int] = None if (timeout is None or timeout <= 0) else int(timeout)
    try:
        r = subprocess.run(
            cmd_list,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=eff_timeout,
            shell=False,
            env=env,
        )
        return SubprocessOutcome(
            returncode=r.returncode,
            stdout=strip_ansi(r.stdout or ""),
            stderr=strip_ansi(r.stderr or ""),
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        msg = f"{Path(cmd_list[0]).name} timed out after {timeout}s"
        if logger is not None:
            logger.warn(f"[!] {msg}")
        return SubprocessOutcome(
            returncode=124,
            stdout=strip_ansi(out),
            stderr=strip_ansi(err),
            timed_out=True,
            error=msg,
        )
    except FileNotFoundError:
        return SubprocessOutcome(returncode=127, stdout="", stderr="", error="executable not found")
    except OSError as exc:
        msg = f"{Path(cmd_list[0]).name} failed: {exc}"
        if logger is not None:
            logger.debug(msg)
        return SubprocessOutcome(returncode=1, stdout="", stderr="", error=msg)


def run_subprocess_capture(
    cmd: Sequence[str],
    input_text: Optional[str] = None,
    timeout: int = 60,
    suppress_stderr: bool = False,
    logger: Optional[DiagnosticLogger] = None,
) -> str:
    """Safely run an external command with argument list, UTF-8 decoding, and timeout."""
    if not cmd:
        return ""
    cmd_list = [str(part) for part in cmd]
    try:
        r = subprocess.run(
            cmd_list,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            shell=False,
        )
        if not suppress_stderr and r.returncode != 0 and r.stderr:
            snippet = strip_ansi(r.stderr.strip())[:300]
            if logger is not None:
                logger.debug(f"{Path(cmd_list[0]).name} stderr (rc={r.returncode}): {snippet}")
            else:
                safe_print(COLORS.Fore.YELLOW + f"[debug] {Path(cmd_list[0]).name} stderr: {snippet}")
        return strip_ansi(r.stdout or "")
    except subprocess.TimeoutExpired as exc:
        msg = f"{Path(cmd_list[0]).name} timed out after {timeout}s"
        if not suppress_stderr:
            if logger is not None:
                logger.warn(f"[!] {msg}")
            else:
                safe_print(COLORS.Fore.RED + f"[debug] {msg}")
        out = exc.stdout
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        return strip_ansi(out or "")
    except FileNotFoundError:
        return ""
    except OSError as exc:
        if not suppress_stderr:
            msg = f"{Path(cmd_list[0]).name} failed: {exc}"
            if logger is not None:
                logger.debug(msg)
            else:
                safe_print(COLORS.Fore.RED + f"[debug] {msg}")
        return ""


def try_cli(
    cmd: Sequence[str],
    input_text: Optional[str] = None,
    retries: int = 2,
    delay: float = 0.6,
    timeout: int = 60,
    suppress_stderr: bool = False,
    logger: Optional[DiagnosticLogger] = None,
) -> str:
    """Run a CLI command up to `retries` times until non-empty output is returned."""
    for i in range(max(1, retries)):
        out = run_subprocess_capture(
            cmd,
            input_text=input_text,
            timeout=timeout,
            suppress_stderr=suppress_stderr,
            logger=logger,
        )
        if out and out.strip():
            return out
        if i + 1 < retries:
            time.sleep(delay)
    return ""


def atomic_write_text(path: str | Path, content: str) -> Path:
    """Write text atomically using a temporary file in the same directory."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(dest.parent),
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            tf.write(content)
            tf.flush()
            try:
                os.fsync(tf.fileno())
            except OSError:
                pass
        os.replace(tmp_path, dest)
        tmp_path = None
        return dest
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_bytes(path: str | Path, data: bytes) -> Path:
    """Write binary data atomically using a temporary file in the same directory."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(dest.parent),
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            tf.write(data)
            tf.flush()
            try:
                os.fsync(tf.fileno())
            except OSError:
                pass
        os.replace(tmp_path, dest)
        tmp_path = None
        return dest
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_lines(path: str | Path, lines: Iterable[str]) -> Path:
    """Atomically write lines to a file with LF endings."""
    buf = "".join(str(line).rstrip("\r\n") + "\n" for line in lines)
    return atomic_write_text(path, buf)


def atomic_write_json(path: str | Path, data: Any) -> Path:
    """Atomically write formatted JSON to a file."""
    return atomic_write_text(path, json.dumps(data, indent=2, sort_keys=False) + "\n")


def http_request_with_retry(
    method: str,
    url: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Any] = None,
    auth: Optional[Any] = None,
    follow_redirects: bool = True,
    logger: Optional[DiagnosticLogger] = None,
    source_name: str = "http",
):
    """Perform an httpx request with rate-limit (429) and transient failure retries."""
    import httpx

    req_headers = {"User-Agent": f"EndpointGalaxy/{__version__}"}
    if headers:
        req_headers.update(headers)

    attempts = max(1, int(retries) + 1)
    last_exc: Optional[Exception] = None
    for attempt in range(attempts):
        try:
            with httpx.Client(timeout=timeout, follow_redirects=follow_redirects) as client:
                resp = client.request(
                    method.upper(),
                    url,
                    headers=req_headers,
                    params=params,
                    json=json_body,
                    auth=auth,
                )
            if resp.status_code == 429 or (500 <= resp.status_code < 600):
                if attempt + 1 < attempts:
                    retry_after = resp.headers.get("Retry-After", "")
                    try:
                        wait = min(10.0, max(0.5, float(retry_after)))
                    except (TypeError, ValueError):
                        wait = min(8.0, (2 ** attempt) * 0.8 + random.uniform(0.1, 0.4))
                    if logger is not None:
                        logger.debug(
                            f"[{source_name}] HTTP {resp.status_code}, retrying in {wait:.1f}s"
                        )
                    time.sleep(wait)
                    continue
            return resp
        except (httpx.TimeoutException, httpx.TransportError, OSError) as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                wait = min(6.0, (2 ** attempt) * 0.6 + random.uniform(0.1, 0.3))
                if logger is not None:
                    logger.debug(f"[{source_name}] transport error ({exc}), retrying in {wait:.1f}s")
                time.sleep(wait)
                continue
            # Clean fallback via urllib3/requests in case httpx/httpcore hits an OS socket glitch
            try:
                import requests as _requests

                if logger is not None:
                    logger.debug(f"[{source_name}] trying requests transport fallback after httpx error")
                return _requests.request(
                    method.upper(),
                    url,
                    headers=req_headers,
                    params=params,
                    json=json_body,
                    auth=auth,
                    timeout=timeout,
                    allow_redirects=follow_redirects,
                )
            except Exception:
                raise exc
    if last_exc:
        raise last_exc
    return None
