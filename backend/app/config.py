"""Application configuration, dual-backend DB/Redis settings, and cross-platform path detection."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Optional

APP_NAME = "FlawHawk"
APP_VERSION = "2.2.0"
APP_TAGLINE = "Find the Flaw. Prove the Risk."
APP_SUBTITLE = "Automated Vulnerability Assessment"

_APP_DIR = Path(__file__).resolve().parent
_CANDIDATE_SRC_ROOT = _APP_DIR.parents[1]
_PKG_DATA_DIR = _APP_DIR / "_pkg_data"
_IS_SOURCE_CHECKOUT = (_CANDIDATE_SRC_ROOT / "backend" / "app").is_dir() and (
    (_CANDIDATE_SRC_ROOT / "pyproject.toml").is_file() or (_CANDIDATE_SRC_ROOT / ".git").exists()
)

PROJECT_ROOT = _CANDIDATE_SRC_ROOT if _IS_SOURCE_CHECKOUT else _PKG_DATA_DIR
BACKEND_ROOT = _CANDIDATE_SRC_ROOT / "backend" if _IS_SOURCE_CHECKOUT else _APP_DIR.parent
VENDOR_ROOT = BACKEND_ROOT / "vendor"


def _env_or_legacy(primary: str, legacy: str, default: str = "") -> str:
    val = os.environ.get(primary, "").strip()
    if val:
        return val
    leg = os.environ.get(legacy, "").strip()
    return leg if leg else default


def _resolve_resource_dir(env_var: str, legacy_env: str, src_rel: Path, pkg_rel: Path) -> Path:
    env_val = _env_or_legacy(env_var, legacy_env)
    if env_val:
        return Path(env_val).resolve()
    app_str = str(_APP_DIR).lower()
    in_site_pkgs = "site-packages" in app_str or "dist-packages" in app_str
    candidates = (
        [_PKG_DATA_DIR / pkg_rel, Path(sys.prefix) / "share" / "flawhawk" / pkg_rel, _CANDIDATE_SRC_ROOT / src_rel]
        if in_site_pkgs
        else [_CANDIDATE_SRC_ROOT / src_rel, _PKG_DATA_DIR / pkg_rel, Path(sys.prefix) / "share" / "flawhawk" / pkg_rel]
    )
    for cand in candidates:
        try:
            if cand.is_dir():
                return cand.resolve()
        except OSError:
            continue
    return (_PKG_DATA_DIR / pkg_rel if in_site_pkgs else _CANDIDATE_SRC_ROOT / src_rel).resolve()


FRONTEND_DIST_DIR = _resolve_resource_dir("FLAWHAWK_FRONTEND_DIR", "CYBERRECONIX_FRONTEND_DIR", Path("frontend") / "dist", Path("frontend") / "dist")
WORDLISTS_DIR = _resolve_resource_dir("FLAWHAWK_WORDLISTS_DIR", "CYBERRECONIX_WORDLISTS_DIR", Path("wordlists"), Path("wordlists"))
PATHPLUNDERER_WORDLISTS_DIR = WORDLISTS_DIR / "pathplunderer"
KITERUNNER_WORDLISTS_DIR = WORDLISTS_DIR / "kiterunner"
DEFAULT_PATHPLUNDERER_COMMON = PATHPLUNDERER_WORDLISTS_DIR / "common.txt"
DEFAULT_KITERUNNER_ROUTES = KITERUNNER_WORDLISTS_DIR / "routes-small.kite"
DEFAULT_SAFE_WORDLIST = WORDLISTS_DIR / "common_paths_safe.txt"

# Ensure bundled PathPlunderer and EndpointGalaxy packages are importable in direct Python / source mode
for _vp in (VENDOR_ROOT / "pathplunderer", VENDOR_ROOT / "endpointgalaxy"):
    if _vp.is_dir() and str(_vp) not in sys.path:
        sys.path.insert(0, str(_vp))

_DEFAULT_DATA_DIR = (
    (_CANDIDATE_SRC_ROOT / "data")
    if (_IS_SOURCE_CHECKOUT and "site-packages" not in str(_APP_DIR).lower() and "dist-packages" not in str(_APP_DIR).lower())
    else (Path.home() / ".flawhawk" / "data")
)
DATA_DIR = Path(_env_or_legacy("FLAWHAWK_DATA_DIR", "CYBERRECONIX_DATA_DIR", str(_DEFAULT_DATA_DIR))).resolve()
_default_db = DATA_DIR / "flawhawk.db"
if not _default_db.exists() and (DATA_DIR / "cyberreconix.db").is_file():
    _default_db = DATA_DIR / "cyberreconix.db"
DB_PATH = Path(_env_or_legacy("FLAWHAWK_DB_PATH", "CYBERRECONIX_DB_PATH", str(_default_db))).resolve()
DATABASE_URL = _env_or_legacy("FLAWHAWK_DATABASE_URL", "CYBERRECONIX_DATABASE_URL")
REDIS_URL = _env_or_legacy("FLAWHAWK_REDIS_URL", "CYBERRECONIX_REDIS_URL")
DOCKER_MODE = bool(DATABASE_URL or REDIS_URL or _env_or_legacy("FLAWHAWK_DOCKER", "CYBERRECONIX_DOCKER").lower() in ("1", "true", "yes"))

LOGS_DIR = DATA_DIR / "task_logs"
EVIDENCE_DIR = DATA_DIR / "evidence"
SCREENSHOTS_DIR = DATA_DIR / "screenshots"
REPORTS_DIR = DATA_DIR / "reports"
BACKUPS_DIR = DATA_DIR / "backups"
SECRETS_PATH = DATA_DIR / "secrets.vault"
PID_FILE_PATH = DATA_DIR / "flawhawk.pid"


def detect_install_mode() -> str:
    if DOCKER_MODE:
        return "docker"
    app_str = str(_APP_DIR).lower()
    if "site-packages" in app_str or "dist-packages" in app_str:
        return "pip_package"
    if _IS_SOURCE_CHECKOUT:
        return "direct_python"
    return "pip_package"

DEFAULT_HOST = os.environ.get("FLAWHAWK_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("FLAWHAWK_PORT", "8742"))
DEFAULT_GITHUB_REPO = os.environ.get("FLAWHAWK_GITHUB_REPO", "VictorAzariah/FlawHawk")

DEFAULT_UDP_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 1900, 5353]

SAFE_NUCLEI_TAGS = ["misconfig", "exposure", "ssl", "tls", "tech"]
EXCLUDED_NUCLEI_TAGS = ["dos", "fuzz", "intrusive", "exploit", "bruteforce", "brute-force", "sqli", "rce", "xss"]


def ensure_data_directories() -> None:
    """Create runtime data directories safely."""
    for folder in (
        DATA_DIR,
        LOGS_DIR,
        EVIDENCE_DIR,
        SCREENSHOTS_DIR,
        REPORTS_DIR,
        BACKUPS_DIR,
        WORDLISTS_DIR,
    ):
        folder.mkdir(parents=True, exist_ok=True)


def get_os_info() -> Dict[str, str]:
    """Return normalized platform metadata."""
    system = platform.system()
    is_wsl = False
    if system == "Linux":
        try:
            release = platform.release().lower()
            is_wsl = "microsoft" in release or "wsl" in release
        except Exception:
            is_wsl = False
    return {
        "system": system,
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "is_wsl": str(is_wsl).lower(),
        "docker_mode": str(DOCKER_MODE).lower(),
        "install_mode": detect_install_mode(),
        "data_dir": str(DATA_DIR),
        "wordlists_dir": str(WORDLISTS_DIR),
        "db_backend": "postgresql" if DATABASE_URL.startswith("postgres") else "sqlite",
        "queue_backend": "celery_redis" if REDIS_URL else "inprocess_async",
    }


def list_available_wordlists() -> List[Dict[str, object]]:
    """Enumerate bundled PathPlunderer, Kiterunner, and FlawHawk wordlists."""
    items: List[Dict[str, object]] = []
    for base_label, folder, patterns in (
        ("pathplunderer", PATHPLUNDERER_WORDLISTS_DIR, ("*.txt",)),
        ("kiterunner", KITERUNNER_WORDLISTS_DIR, ("*.kite", "*.txt")),
        ("builtin", WORDLISTS_DIR, ("*.txt",)),
    ):
        if not folder.is_dir():
            continue
        for pat in patterns:
            for p in sorted(folder.glob(pat)):
                if p.is_file():
                    items.append({
                        "name": p.name,
                        "source": base_label,
                        "path": str(p.resolve()),
                        "size_bytes": p.stat().st_size,
                    })
    return items


def detect_common_wordlist(custom_path: Optional[str] = None) -> Dict[str, Optional[str]]:
    """
    Resolve directory discovery wordlist cross-platform:
    1. User custom path
    2. Bundled PathPlunderer Wordlists/common.txt
    3. Kali/Linux /usr/share/dirb/wordlists/common.txt or seclists
    4. Built-in safe common_paths_safe.txt fallback
    """
    candidates: List[tuple[str, Path]] = []
    if custom_path:
        candidates.append(("custom", Path(custom_path)))

    candidates.extend([
        ("pathplunderer_common", DEFAULT_PATHPLUNDERER_COMMON),
        ("kali_dirb", Path("/usr/share/dirb/wordlists/common.txt")),
        ("linux_wordlists_dirb", Path("/usr/share/wordlists/dirb/common.txt")),
        ("seclists_common", Path("/usr/share/seclists/Discovery/Web-Content/common.txt")),
        ("project_dirb", WORDLISTS_DIR / "common.txt"),
        ("user_wordlists", Path.home() / "wordlists" / "common.txt"),
        ("builtin_safe", DEFAULT_SAFE_WORDLIST),
    ])

    for source, candidate in candidates:
        try:
            if candidate.is_file() and candidate.stat().st_size > 0:
                return {
                    "path": str(candidate.resolve()),
                    "source": source,
                    "exists": "true",
                }
        except OSError:
            continue

    return {"path": None, "source": None, "exists": "false"}


def detect_subdomain_wordlist(custom_path: Optional[str] = None) -> Optional[str]:
    """Locate bundled PathPlunderer subdomain wordlist if user approves subdomain wordlist enumeration."""
    candidates = []
    if custom_path:
        candidates.append(Path(custom_path))
    candidates.extend([
        PATHPLUNDERER_WORDLISTS_DIR / "subdomains-top1million-5000.txt",
        PATHPLUNDERER_WORDLISTS_DIR / "fierce-hostlist.txt",
        PATHPLUNDERER_WORDLISTS_DIR / "dns-namelist.txt",
    ])
    for c in candidates:
        if c.is_file() and c.stat().st_size > 0:
            return str(c.resolve())
    return None


def venv_script_candidates(names: List[str]) -> List[Path]:
    """Return candidate binary paths inside the active Python environment's script folder."""
    dirs: List[Path] = []
    bin_sub = "Scripts" if platform.system() == "Windows" else "bin"
    for d in (
        Path(sys.executable).parent,
        Path(sys.prefix) / bin_sub,
        Path(sys.executable).resolve().parent,
    ):
        if d not in dirs:
            dirs.append(d)
    cands: List[Path] = []
    for py_dir in dirs:
        for nm in names:
            cands.append(py_dir / nm)
            if platform.system() == "Windows" and not nm.endswith(".exe"):
                cands.append(py_dir / f"{nm}.exe")
    return cands


def find_executable(
    names: List[str],
    extra_paths: Optional[List[Path]] = None,
    *,
    prefer_extras: bool = False,
) -> Optional[str]:
    """Cross-platform lookup for a binary in PATH or standard OS/venv install folders."""
    def _check_extras() -> Optional[str]:
        if extra_paths:
            for path in extra_paths:
                try:
                    if path.is_file():
                        return str(path)
                except OSError:
                    continue
        return None

    if prefer_extras:
        found_extra = _check_extras()
        if found_extra:
            return found_extra

    for name in names:
        found = shutil.which(name)
        if found:
            return found

    return _check_extras()
