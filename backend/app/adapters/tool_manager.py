"""
Cross-platform Tool Manager for FlawHawk:
- Read-only tool & cross-environment status auditing (`--check-tool-status`)
- Independent, checksum/package-manager-backed external tool updates (`--update-tools`)
- Rich registry metadata (categories, OS support, rate limits, risk tiers, last execution telemetry)
- Strict protection of updated local PathPlunderer v4.3 & EndpointGalaxy v4.12.0 modules
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.adapters.api_tools import find_pynt, find_schemathesis
from app.adapters.base import ToolInfo, extract_clean_version, probe_version
from app.adapters.bloodhound_adapter import find_bloodhound_gui, find_bloodhound_python
from app.adapters.endpoint_galaxy import find_endpoint_galaxy
from app.adapters.kiterunner_adapter import find_kiterunner
from app.adapters.nmap_adapter import find_nmap, has_raw_socket_privileges
from app.adapters.nuclei_adapter import find_nuclei
from app.adapters.path_discovery import find_feroxbuster, find_gobuster, find_pathplunderer
from app.adapters.sqli_adapter import find_ghauri, find_sqlmap
from app.adapters.surface_ip_adapter import find_surface_ip_inventory
from app.adapters.tool_registry import TOOL_BY_NAME, TOOL_REGISTRY
from app.adapters.trivy_adapter import find_trivy
from app.adapters.prowler_adapter import find_prowler
from app.adapters.web_tools import find_httpx_bin, find_wpscan_bin, find_zap_bin
from app.config import (
    LOGS_DIR,
    PROJECT_ROOT,
    detect_common_wordlist,
    ensure_data_directories,
    find_executable,
    list_available_wordlists,
)
from app.services.gcloud_service import find_gcloud


def _parse_semver(ver: Optional[str]) -> Tuple[int, ...]:
    if not ver:
        return ()
    m = re.search(r"(\d+(?:\.\d+){0,3})", ver)
    if not m:
        return ()
    return tuple(int(x) for x in m.group(1).split("."))


def _is_update_available(installed: Optional[str], latest: str) -> bool:
    inst_t = _parse_semver(installed)
    lat_t = _parse_semver(latest)
    if not inst_t or not lat_t:
        return False
    maxlen = max(len(inst_t), len(lat_t))
    inst_p = inst_t + (0,) * (maxlen - len(inst_t))
    lat_p = lat_t + (0,) * (maxlen - len(lat_t))
    return lat_p > inst_p


def _detect_install_method(name: str, exe: Optional[str]) -> str:
    if name in ("pathplunderer", "endpoint_galaxy") and exe:
        return "bundled_module"
    if not exe:
        return "not_installed"
    low = exe.lower().replace("\\", "/")
    if "burpsuite" in low:
        return "native_installer"
    if "/go/bin/" in low or "gopath" in low:
        return "go"
    if ".venv" in low or "site-packages" in low or "pipx" in low:
        return "pip"
    if "/usr/bin/" in low or "/bin/" in low or "/usr/sbin/" in low or "/sbin/" in low:
        return "apt" if platform.system() == "Linux" else "system_path"
    if "/usr/local/bin/" in low:
        return "official_binary"
    if "program files" in low or "windowsapps" in low or "winget" in low:
        return "winget_or_installer"
    if "scoop" in low:
        return "scoop"
    return "system_path"


def _venv_script_candidates(names: List[str]) -> List[Path]:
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


_DOCKER_FALLBACK_SERVICE: Dict[str, str] = {}


class ToolManager:
    """Detects bundled & external tools, versions, Docker/WSL availability, telemetry, and safe upgrades."""

    def __init__(self, db: Optional[Any] = None) -> None:
        self.db = db

    def _resolve_tool_path(self, name: str, custom_paths: Dict[str, str]) -> Optional[str]:
        custom = custom_paths.get(name)
        extras: List[Path] = [Path(custom)] if custom else []

        if name == "nmap":
            return find_nmap(custom)
        if name == "nuclei":
            return find_nuclei(custom)
        if name == "pathplunderer":
            return find_pathplunderer(custom)
        if name == "gobuster":
            return find_gobuster(custom)
        if name == "feroxbuster":
            return find_feroxbuster(custom)
        if name == "endpoint_galaxy":
            return find_endpoint_galaxy(custom)
        if name == "trivy":
            return find_trivy(custom)
        if name == "prowler":
            return find_prowler(custom)
        if name == "surface_ip_inventory":
            return find_surface_ip_inventory(custom)
        if name == "httpx":
            return find_httpx_bin(custom)
        if name == "zap":
            return find_zap_bin(custom)
        if name == "wpscan":
            return find_wpscan_bin(custom)
        if name == "sqlmap":
            return find_sqlmap(custom)
        if name == "ghauri":
            return find_ghauri(custom)
        if name == "kiterunner":
            return find_kiterunner(custom)
        if name == "schemathesis":
            return find_schemathesis(custom)
        if name == "pynt":
            return find_pynt(custom)
        if name == "gcloud":
            return find_gcloud()
        if name == "bloodhound_python":
            return find_bloodhound_python(custom)
        if name == "bloodhound":
            return find_bloodhound_gui(custom)
        if name == "burpsuite":
            if platform.system() == "Windows":
                local = Path(os.environ.get("LOCALAPPDATA", ""))
                extras.extend([
                    local / "Programs" / "BurpSuite" / "BurpSuite.exe",
                    local / "Programs" / "BurpSuiteCommunity" / "BurpSuiteCommunity.exe",
                    Path(r"C:\Program Files\BurpSuitePro\BurpSuitePro.exe"),
                    Path(r"C:\Program Files\BurpSuiteCommunity\BurpSuiteCommunity.exe"),
                ])
            else:
                extras.extend([Path("/usr/bin/burpsuite"), Path("/usr/local/bin/burpsuite")])
            return find_executable(["BurpSuite.exe", "BurpSuiteCommunity.exe", "BurpSuitePro.exe", "burpsuite"], extras)

        if name == "git":
            if platform.system() == "Windows":
                extras.extend([
                    Path(r"C:\Program Files\Git\cmd\git.exe"),
                    Path(r"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\TeamFoundation\Team Explorer\Git\cmd\git.exe"),
                ])
            return find_executable(["git", "git.exe"], extras)

        meta = TOOL_BY_NAME.get(name)
        if not meta:
            return None

        bin_names = list(meta.get("bin_names", []))
        if platform.system() == "Windows":
            win_names = []
            for b in bin_names:
                win_names.append(b if b.endswith((".exe", ".bat", ".cmd", ".py")) else f"{b}.exe")
                win_names.append(b)
            bin_names = win_names
        else:
            if meta.get("pip_pkg"):
                extras.extend(_venv_script_candidates(meta.get("bin_names", [])))
            for b in bin_names:
                extras.extend([Path(f"/usr/bin/{b}"), Path(f"/usr/sbin/{b}"), Path(f"/usr/local/bin/{b}")])
        if not meta.get("pip_pkg"):
            extras.extend(_venv_script_candidates(meta.get("bin_names", [])))
        if meta.get("go_pkg"):
            for b in meta.get("bin_names", []):
                extras.append(Path.home() / "go" / "bin" / (f"{b}.exe" if platform.system() == "Windows" else b))
        return find_executable(bin_names, extras, prefer_extras=bool(custom or meta.get("pip_pkg")))

    def _probe_kali_wsl_binaries(self) -> Dict[str, Optional[str]]:
        """Non-destructively inspect which external tools exist in Kali WSL when running on Windows."""
        result: Dict[str, Optional[str]] = {}
        if platform.system() != "Windows" or not shutil.which("wsl"):
            return result
        bins = sorted({b for entry in TOOL_REGISTRY for b in entry.get("bin_names", []) if " " not in b})
        probe_list = " ".join(bins)
        proj_posix = str(Path(__file__).resolve().parents[3])
        if len(proj_posix) >= 2 and proj_posix[1] == ":":
            drive = proj_posix[0].lower()
            rest = proj_posix[2:].replace("\\", "/")
            proj_posix = f"/mnt/{drive}{rest}"
        wsl_venv_bin = f"{proj_posix}/.venv_wsl/bin:{proj_posix}/.venv_pynt_wsl/bin"
        try:
            proc = subprocess.run(
                [
                    "wsl", "-d", "kali-linux", "-e", "bash", "-lc",
                    f'PATH="{wsl_venv_bin}:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin:$HOME/go/bin:$PATH"; '
                    f'for c in {probe_list}; do p=$(command -v "$c" 2>/dev/null); echo "$c=$p"; done',
                ],
                capture_output=True,
                text=True,
                timeout=6.0,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        result[k.strip()] = v.strip() or None
        except Exception:
            pass
        return result

    def _probe_docker_workers(self, force_refresh: bool = False) -> Tuple[Dict[str, bool], Dict[str, Dict[str, Any]]]:
        """Inspect running FlawHawk Docker containers to resolve real binary paths & versions."""
        now = time.monotonic()
        cached = getattr(self, "_docker_probe_cache", None)
        if not force_refresh and cached is not None and (now - cached[0]) < 15.0:
            return cached[1], cached[2]

        avail: Dict[str, bool] = {entry["name"]: False for entry in TOOL_REGISTRY}
        details: Dict[str, Dict[str, Any]] = {}
        try:
            import docker

            client = docker.from_env(timeout=2)
            client.ping()
            running = {c.name: c for c in client.containers.list() if c.status == "running"}
            by_service: Dict[str, List[Dict[str, Any]]] = {}
            for entry in TOOL_REGISTRY:
                svc = entry.get("docker_service") or _DOCKER_FALLBACK_SERVICE.get(entry["name"])
                if not svc or svc == "external":
                    continue
                if f"flawhawk-{svc}" in running:
                    by_service.setdefault(svc, []).append(
                        {
                            "name": entry["name"],
                            "bins": list(entry.get("bin_names", [])),
                            "vcmd": list(entry.get("version_command") or []) if entry.get("version_command") is not None else ["--version"],
                        }
                    )

            probe_script = (
                "import concurrent.futures, json, os, shutil, subprocess, sys\n"
                "spec = json.loads(sys.argv[1])\n"
                "def resolve_one(item):\n"
                "    name, bins, vcmd = item['name'], item['bins'], item['vcmd']\n"
                "    if name == 'pathplunderer':\n"
                "        try:\n"
                "            import pathplunderer\n"
                "            from pathplunderer.version import VERSION\n"
                "            return name, {'path': pathplunderer.__file__, 'raw_version': str(VERSION)}\n"
                "        except Exception:\n"
                "            return name, None\n"
                "    if name == 'endpoint_galaxy':\n"
                "        try:\n"
                "            import endpointgalaxy\n"
                "            from endpointgalaxy.__version__ import __version__\n"
                "            return name, {'path': endpointgalaxy.__file__, 'raw_version': str(__version__)}\n"
                "        except Exception:\n"
                "            return name, None\n"
                "    exe = None\n"
                "    for b in bins:\n"
                "        cand = shutil.which(b)\n"
                "        if not cand:\n"
                "            for d in ('/usr/local/bin', '/usr/bin', '/usr/sbin'):\n"
                "                p = os.path.join(d, b)\n"
                "                if os.path.isfile(p) and os.access(p, os.X_OK):\n"
                "                    cand = p; break\n"
                "        if not cand:\n"
                "            continue\n"
                "        if name == 'httpx' and b != 'httpx-toolkit':\n"
                "            try:\n"
                "                if os.path.getsize(cand) < 100000:\n"
                "                    continue\n"
                "            except OSError:\n"
                "                continue\n"
                "        exe = cand; break\n"
                "    if not exe:\n"
                "        return name, None\n"
                "    raw = ''\n"
                "    if name == 'rpcinfo':\n"
                "        raw = 'rpcbind (system)'\n"
                "    elif name in ('cloud_enum', 'bloodhound_python'):\n"
                "        raw = 'installed'\n"
                "    elif name == 'zap':\n"
                "        import glob, re as _re\n"
                "        jars = glob.glob('/opt/zaproxy/zap-*.jar') + glob.glob('/usr/share/zaproxy/zap-*.jar')\n"
                "        m = _re.search(r'zap-(\\d+(?:\\.\\d+)+)\\.jar', jars[0]) if jars else None\n"
                "        raw = m.group(1) if m else ''\n"
                "    elif name in ('offat', 'ssh_audit', 'arjun', 'ghauri', 'schemathesis', 'wapiti'):\n"
                "        import importlib.metadata\n"
                "        dist = {'ssh_audit': 'ssh-audit', 'wapiti': 'wapiti3'}.get(name, name)\n"
                "        try:\n"
                "            raw = importlib.metadata.version(dist)\n"
                "        except Exception:\n"
                "            raw = ''\n"
                "    if not raw and vcmd:\n"
                "        try:\n"
                "            pr = subprocess.run([exe] + vcmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12.0)\n"
                "            raw = ((pr.stdout or '') + '\\n' + (pr.stderr or '')).strip()\n"
                "        except Exception:\n"
                "            raw = ''\n"
                "    elif not raw and name == 'ssh_audit':\n"
                "        try:\n"
                "            pr = subprocess.run([exe, '-h'], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12.0)\n"
                "            raw = ((pr.stdout or '') + '\\n' + (pr.stderr or '')).strip()\n"
                "        except Exception:\n"
                "            raw = ''\n"
                "    return name, {'path': exe, 'raw_version': raw[:2000]}\n"
                "out = {}\n"
                "with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:\n"
                "    for k, v in ex.map(resolve_one, spec):\n"
                "        if v is not None:\n"
                "            out[k] = v\n"
                "print(json.dumps(out))\n"
            )

            for svc, spec in by_service.items():
                cname = f"flawhawk-{svc}"
                container = running[cname]
                try:
                    ex_res = container.exec_run(["python3", "-c", probe_script, json.dumps(spec)], demux=False)
                    if ex_res.exit_code == 0 and ex_res.output:
                        found = json.loads(ex_res.output.decode("utf-8", errors="replace").strip().splitlines()[-1])
                        for tname, info in found.items():
                            avail[tname] = True
                            raw_v = (info.get("raw_version") or "").strip()
                            ver = raw_v if raw_v in ("rpcbind (system)", "installed") else (extract_clean_version(raw_v) or "installed")
                            details[tname] = {
                                "container": cname,
                                "service": svc,
                                "path": info.get("path") or "",
                                "version": ver,
                            }
                except Exception:
                    continue
        except Exception:
            pass

        self._docker_probe_cache = (now, avail, details)
        return avail, details

    def invalidate_docker_cache(self) -> None:
        self._docker_probe_cache = None

    def _get_action_lock(self) -> asyncio.Lock:
        lock = getattr(self, "_tool_action_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            self._tool_action_lock = lock
        return lock

    def _docker_install_command_for_tool(self, name: str, meta: Dict[str, Any], action: str) -> Tuple[Optional[str], Optional[List[str]], Optional[str]]:
        """
        Return (target_service, exec_argv, manual_note) for safe single-tool install/update in Docker.
        Only uses hardcoded registry metadata and checksum-verified official releases — never untrusted input.
        """
        svc = meta.get("docker_service")
        if svc == "external":
            return None, None, f"{meta['display_name']} is an external/desktop integration and cannot be installed inside a worker container."
        if name in ("pathplunderer", "endpoint_galaxy"):
            return None, None, f"{meta['display_name']} is a bundled local module and is preserved from updates."
        if name in ("burpsuite", "bloodhound", "lazys3"):
            return None, None, f"{meta['display_name']} is an optional desktop/external tool. Install it on your host OS instead."

        # Map host-only Debian/release tools cleanly if user explicitly clicks Install
        target_svc = svc or _DOCKER_FALLBACK_SERVICE.get(name)
        if not target_svc:
            host_cmd = meta.get("install", {}).get("linux", "")
            return None, None, (
                f"{meta['display_name']} is a host-only tool not bundled in the slim Debian Docker workers. "
                + (f"Install on your host with: {host_cmd}" if host_cmd else "Install it directly on your host OS.")
            )

        # Isolated venv tools (avoid dependency conflicts with FastAPI/requests)
        if name == "pynt":
            if action == "install":
                script = "python3 -m venv /opt/pynt-venv && /opt/pynt-venv/bin/pip install --no-cache-dir --upgrade pip pyntcli && ln -sf /opt/pynt-venv/bin/pynt /usr/local/bin/pynt"
            else:
                script = "/opt/pynt-venv/bin/pip install --no-cache-dir --upgrade pyntcli"
            return target_svc, ["sh", "-c", script], None
        if name == "prowler":
            if action == "install":
                script = "python3 -m venv /opt/prowler-venv && /opt/prowler-venv/bin/pip install --no-cache-dir --upgrade pip prowler && ln -sf /opt/prowler-venv/bin/prowler /usr/local/bin/prowler"
            else:
                script = "/opt/prowler-venv/bin/pip install --no-cache-dir --upgrade prowler"
            return target_svc, ["sh", "-c", script], None
        if name == "surface_ip_inventory":
            if action == "install":
                script = (
                    "python3 -m venv /opt/surface-ip-venv && "
                    "/opt/surface-ip-venv/bin/pip install --no-cache-dir --upgrade pip git+https://github.com/VictorAzariah/surface-ip-inventory.git && "
                    "ln -sf /opt/surface-ip-venv/bin/surface-ip-inventory /usr/local/bin/surface-ip-inventory"
                )
            else:
                script = "/opt/surface-ip-venv/bin/pip install --no-cache-dir --upgrade git+https://github.com/VictorAzariah/surface-ip-inventory.git"
            return target_svc, ["sh", "-c", script], None
        if name == "netexec":
            script = (
                "python3 -m venv /opt/nxc-venv && /opt/nxc-venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel && "
                "/opt/nxc-venv/bin/pip install --no-cache-dir --upgrade git+https://github.com/Pennyw0rth/NetExec.git && "
                "ln -sf /opt/nxc-venv/bin/nxc /usr/local/bin/nxc && ln -sf /opt/nxc-venv/bin/netexec /usr/local/bin/netexec"
                if action == "install"
                else "/opt/nxc-venv/bin/pip install --no-cache-dir --upgrade git+https://github.com/Pennyw0rth/NetExec.git"
            )
            return target_svc, ["sh", "-c", script], None
        if name == "enum4linux_ng":
            script = (
                "git clone --depth 1 https://github.com/cddmp/enum4linux-ng.git /opt/enum4linux-ng && "
                "python3 -m venv /opt/enum4linux-venv && /opt/enum4linux-venv/bin/pip install --no-cache-dir --upgrade pip impacket ldap3 PyYAML && "
                "printf '#!/bin/sh\\nexec /opt/enum4linux-venv/bin/python /opt/enum4linux-ng/enum4linux-ng.py \"$@\"\\n' > /usr/local/bin/enum4linux-ng && "
                "chmod +x /usr/local/bin/enum4linux-ng"
                if action == "install"
                else "git -C /opt/enum4linux-ng pull --ff-only"
            )
            return target_svc, ["sh", "-c", script], None
        if name == "nikto":
            script = (
                "git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && chmod +x /opt/nikto/program/nikto.pl && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto"
                if action == "install"
                else "git -C /opt/nikto pull --ff-only"
            )
            return target_svc, ["sh", "-c", script], None
        if name == "wpscan":
            script = "gem install --no-document wpscan" if action == "install" else "gem update --no-document wpscan"
            return target_svc, ["sh", "-c", script], None
        if name == "gcloud":
            script = (
                "gcloud components update --quiet"
                if action == "update"
                else "set -eu; arch=$(dpkg --print-architecture); case \"$arch\" in amd64) ga=linux-x86_64;; arm64) ga=linux-arm;; *) exit 1;; esac; "
                     "curl -fsSL \"https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/google-cloud-cli-${ga}.tar.gz\" -o /tmp/gcloud.tgz && "
                     "tar -xzf /tmp/gcloud.tgz -C /opt && ln -sf /opt/google-cloud-sdk/bin/gcloud /usr/local/bin/gcloud && rm -f /tmp/gcloud.tgz"
            )
            return target_svc, ["sh", "-c", script], None

        # Checksum-verified official GitHub release updaters (when upstream binaries live in /usr/local/bin)
        if name == "trivy":
            script = (
                "set -eu; arch=$(dpkg --print-architecture); "
                "case \"$arch\" in amd64) ta=Linux-64bit;; arm64) ta=Linux-ARM64;; *) exit 1;; esac; "
                "ver=$(curl -fsSL https://api.github.com/repos/aquasecurity/trivy/releases/latest | python3 -c \"import json,sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))\"); "
                "curl -fsSL \"https://github.com/aquasecurity/trivy/releases/download/v${ver}/trivy_${ver}_${ta}.tar.gz\" -o /tmp/trivy.tgz; "
                "curl -fsSL \"https://github.com/aquasecurity/trivy/releases/download/v${ver}/trivy_${ver}_checksums.txt\" -o /tmp/trivy.sha; "
                "(cd /tmp && grep \"trivy_${ver}_${ta}.tar.gz$\" trivy.sha | awk '{print $1 \"  trivy.tgz\"}' | sha256sum -c -); "
                "tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy && chmod +x /usr/local/bin/trivy && rm -f /tmp/trivy.tgz /tmp/trivy.sha; "
                "echo \"Installed trivy v${ver}\""
            )
            return target_svc, ["sh", "-c", script], None

        if name == "feroxbuster":
            script = (
                "set -eu; arch=$(dpkg --print-architecture); "
                "case \"$arch\" in amd64) fa=x86_64-linux-feroxbuster.zip;; arm64) fa=aarch64-linux-feroxbuster.zip;; *) exit 1;; esac; "
                "ver=$(curl -fsSL https://api.github.com/repos/epi052/feroxbuster/releases/latest | python3 -c \"import json,sys; print(json.load(sys.stdin)['tag_name'])\"); "
                "curl -fsSL \"https://github.com/epi052/feroxbuster/releases/download/${ver}/${fa}\" -o /tmp/fb.zip; "
                "unzip -qo /tmp/fb.zip feroxbuster -d /usr/local/bin && chmod +x /usr/local/bin/feroxbuster && rm -f /tmp/fb.zip; "
                "echo \"Installed feroxbuster ${ver}\""
            )
            return target_svc, ["sh", "-c", script], None

        if name in ("nuclei", "katana", "httpx", "subfinder", "dnsx"):
            repo = f"projectdiscovery/{name}"
            csum_sep = "-" if name == "katana" else "_"
            script = (
                "set -eu; arch=$(dpkg --print-architecture); "
                "case \"$arch\" in amd64) pa=linux_amd64;; arm64) pa=linux_arm64;; *) exit 1;; esac; "
                f"ver=$(curl -fsSL https://api.github.com/repos/{repo}/releases/latest | python3 -c \"import json,sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))\"); "
                f"curl -fsSL \"https://github.com/{repo}/releases/download/v${{ver}}/{name}_${{ver}}_${{pa}}.zip\" -o /tmp/pd.zip; "
                f"curl -fsSL \"https://github.com/{repo}/releases/download/v${{ver}}/{name}{csum_sep}${{ver}}{csum_sep}checksums.txt\" -o /tmp/pd.sha; "
                f"(cd /tmp && grep \"{name}_${{ver}}_${{pa}}.zip$\" pd.sha | awk '{{print $1 \"  pd.zip\"}}' | sha256sum -c -); "
                f"unzip -qo /tmp/pd.zip {name} -d /usr/local/bin && chmod +x /usr/local/bin/{name} && rm -f /tmp/pd.zip /tmp/pd.sha; "
                f"echo \"Installed {name} v${{ver}}\""
            )
            return target_svc, ["sh", "-c", script], None

        if name == "gobuster":
            script = (
                "set -eu; arch=$(dpkg --print-architecture); "
                "case \"$arch\" in amd64) ga=Linux_x86_64;; arm64) ga=Linux_arm64;; *) exit 1;; esac; "
                "ver=$(curl -fsSL https://api.github.com/repos/OJ/gobuster/releases/latest | python3 -c \"import json,sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))\"); "
                "curl -fsSL \"https://github.com/OJ/gobuster/releases/download/v${ver}/gobuster_${ga}.tar.gz\" -o /tmp/gb.tgz; "
                "curl -fsSL \"https://github.com/OJ/gobuster/releases/download/v${ver}/gobuster_${ver}_checksums.txt\" -o /tmp/gb.sha; "
                "(cd /tmp && grep \"gobuster_${ga}.tar.gz$\" gb.sha | awk '{print $1 \"  gb.tgz\"}' | sha256sum -c -); "
                "tar -xzf /tmp/gb.tgz -C /usr/local/bin gobuster && chmod +x /usr/local/bin/gobuster && rm -f /tmp/gb.tgz /tmp/gb.sha; "
                "echo \"Installed gobuster v${ver}\""
            )
            return target_svc, ["sh", "-c", script], None

        if name == "kiterunner":
            script = (
                "set -eu; arch=$(dpkg --print-architecture); "
                "ver=$(curl -fsSL https://api.github.com/repos/assetnote/kiterunner/releases/latest | python3 -c \"import json,sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))\"); "
                "curl -fsSL \"https://github.com/assetnote/kiterunner/releases/download/v${ver}/kiterunner_${ver}_linux_${arch}.tar.gz\" -o /tmp/kr.tgz; "
                "curl -fsSL \"https://github.com/assetnote/kiterunner/releases/download/v${ver}/kiterunner_${ver}_checksums.txt\" -o /tmp/kr.sha; "
                "(cd /tmp && grep \"kiterunner_${ver}_linux_${arch}.tar.gz$\" kr.sha | awk '{print $1 \"  kr.tgz\"}' | sha256sum -c -); "
                "tar -xzf /tmp/kr.tgz -C /usr/local/bin kr && chmod +x /usr/local/bin/kr && rm -f /tmp/kr.tgz /tmp/kr.sha; "
                "echo \"Installed kiterunner v${ver}\""
            )
            return target_svc, ["sh", "-c", script], None

        # Pure pip packages inside workers
        pip_pkg = meta.get("pip_pkg")
        if pip_pkg and (not meta.get("apt_pkg") or name in ("sqlmap", "ssh_audit", "arjun", "wapiti", "bloodhound_python")):
            return target_svc, ["pip", "install", "--no-cache-dir", "--upgrade", pip_pkg], None

        # Debian apt packages inside workers
        apt_pkg = meta.get("apt_pkg")
        if apt_pkg:
            only_upg = "--only-upgrade " if action == "update" else ""
            script = (
                "export DEBIAN_FRONTEND=noninteractive; "
                f"apt-get update -qq && apt-get install -y --no-install-recommends {only_upg}{apt_pkg}"
            )
            return target_svc, ["sh", "-c", script], None

        return None, None, f"No automated {action} recipe is configured for {meta['display_name']}."

    async def manage_single_tool(
        self,
        name: str,
        *,
        action: str,
        custom_paths: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Install or update a single tool safely in either Docker Compose or native host mode."""
        if action not in ("install", "update"):
            raise ValueError(f"Unsupported tool action: {action}")
        meta = TOOL_BY_NAME.get(name)
        if not meta:
            raise ValueError(f"Unknown tool: {name}")

        if name in ("pathplunderer", "endpoint_galaxy"):
            return {
                "tool": name,
                "action": action,
                "mode": "docker" if os.environ.get("FLAWHAWK_DOCKER") == "1" else platform.system().lower(),
                "status": "preserved_local",
                "detail": f"Preserved bundled local {meta['display_name']} v{meta['latest']} and wordlists.",
            }

        async with self._get_action_lock():
            in_docker = os.environ.get("FLAWHAWK_DOCKER") == "1"
            if in_docker:
                target_svc, argv, manual_note = self._docker_install_command_for_tool(name, meta, action)
                if manual_note or not target_svc or not argv:
                    return {
                        "tool": name,
                        "action": action,
                        "mode": "docker",
                        "status": "manual_required",
                        "detail": manual_note or "Manual installation required.",
                        "install_instructions": meta.get("install", {}),
                    }
                cname = f"flawhawk-{target_svc}"
                try:
                    import docker

                    def _exec_in_worker() -> Tuple[int, str]:
                        client = docker.from_env(timeout=30)
                        container = client.containers.get(cname)
                        res = container.exec_run(argv, demux=False)
                        out_txt = (res.output or b"").decode("utf-8", errors="replace").strip()
                        return int(res.exit_code or 0), out_txt

                    rc, out_txt = await asyncio.wait_for(asyncio.to_thread(_exec_in_worker), timeout=300.0)
                except Exception as exc:
                    msg = f"Docker execution failed on {cname}: {exc}"
                    log_path = self._append_tool_update_log(f"[{action}:{name}] {msg}")
                    return {
                        "tool": name,
                        "action": action,
                        "mode": "docker",
                        "container": cname,
                        "status": "failed",
                        "detail": msg,
                        "log_file": log_path,
                    }

                self.invalidate_docker_cache()
                docker_map, docker_details = await asyncio.to_thread(self._probe_docker_workers, True)
                # For host-only fallback installs (e.g. cloud_enum in worker-cloud, feroxbuster in worker-web),
                # also inspect target container directly so the returned status reflects the real binary immediately.
                if name in ("cloud_enum", "feroxbuster") and rc == 0 and name not in docker_details:
                    try:
                        import docker as _docker
                        client = _docker.from_env(timeout=5)
                        c_obj = client.containers.get(cname)
                        bins = " ".join(meta.get("bin_names", []))
                        chk = c_obj.exec_run(["sh", "-c", f"for b in {bins}; do command -v \"$b\" && break; done"], demux=False)
                        p = (chk.output or b"").decode("utf-8", errors="replace").strip().splitlines()
                        if chk.exit_code == 0 and p:
                            docker_map[name] = True
                            docker_details[name] = {"container": cname, "service": target_svc, "path": p[0], "version": "installed"}
                    except Exception:
                        pass
                after = await self.check_tool(name, custom_paths, docker_map=docker_map, docker_details=docker_details)

                if rc == 0:
                    unchanged_apt = action == "update" and "0 upgraded, 0 newly installed" in out_txt
                    status_val = "up_to_date" if unchanged_apt else ("installed" if action == "install" else "updated")
                    summary = (
                        f"Already at the latest package version in {cname}'s Debian repository ({after.get('version') or 'unknown'}). "
                        f"Pinned FlawHawk target is {meta['latest']}."
                        if unchanged_apt
                        else f"{meta['display_name']} {status_val} inside {cname} ({after.get('version') or 'installed'}). "
                        "Runtime container change applies immediately; rebuild image to persist across container recreation."
                    )
                    log_path = self._append_tool_update_log(f"[{action}:{name}] {status_val} in {cname}: {out_txt[-200:]}")
                    return {
                        "tool": name,
                        "action": action,
                        "mode": "docker",
                        "container": cname,
                        "status": status_val,
                        "version": after.get("version"),
                        "detail": summary,
                        "output_tail": out_txt[-400:],
                        "tool_info": after,
                        "log_file": log_path,
                    }

                msg = out_txt[-400:] or f"Command exited with code {rc}."
                log_path = self._append_tool_update_log(f"[{action}:{name}] failed in {cname}: {msg}")
                return {
                    "tool": name,
                    "action": action,
                    "mode": "docker",
                    "container": cname,
                    "status": "failed",
                    "detail": f"Failed inside {cname}: {msg}",
                    "log_file": log_path,
                }

            # Native Linux / Windows execution
            os_name = platform.system()
            cur = await self.check_tool(name, custom_paths)
            method = cur["install_method"]
            cmd: Optional[List[str]] = None

            if os_name == "Linux":
                has_nopasswd_sudo = False
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    prefix: List[str] = []
                elif shutil.which("sudo"):
                    chk = await asyncio.create_subprocess_exec("sudo", "-n", "true", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                    has_nopasswd_sudo = (await chk.wait()) == 0
                    prefix = ["sudo", "-n"] if has_nopasswd_sudo else []
                else:
                    prefix = []

                if name == "pynt" and (has_nopasswd_sudo or (hasattr(os, "geteuid") and os.geteuid() == 0) or os.access("/opt", os.W_OK)):
                    script = (
                        "python3 -m venv /opt/pynt-venv && /opt/pynt-venv/bin/pip install --upgrade pip pyntcli && ln -sf /opt/pynt-venv/bin/pynt /usr/local/bin/pynt"
                        if action == "install"
                        else "/opt/pynt-venv/bin/pip install --upgrade pyntcli"
                    )
                    cmd = [*prefix, "sh", "-c", script]
                elif method == "pip" or (meta.get("pip_pkg") and not meta.get("apt_pkg")):
                    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", meta["pip_pkg"]]
                elif method == "go" or (meta.get("go_pkg") and shutil.which("go") and not meta.get("apt_pkg")):
                    cmd = ["go", "install", "-v", meta["go_pkg"]]
                elif meta.get("apt_pkg") and ((hasattr(os, "geteuid") and os.geteuid() == 0) or has_nopasswd_sudo):
                    only_upg = "--only-upgrade " if action == "update" else ""
                    cmd = [*prefix, "sh", "-c", f"export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y {only_upg}{meta['apt_pkg']}"]
            elif os_name == "Windows":
                if meta.get("pip_pkg") and (method == "pip" or not meta.get("winget_id")):
                    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", meta["pip_pkg"]]
                elif meta.get("winget_id") and shutil.which("winget"):
                    sub = "upgrade" if (action == "update" and cur["installed"]) else "install"
                    cmd = ["winget", sub, "--id", meta["winget_id"], "--exact", "--accept-source-agreements", "--accept-package-agreements"]

            if not cmd:
                return {
                    "tool": name,
                    "action": action,
                    "mode": os_name.lower(),
                    "status": "manual_required",
                    "detail": f"No automated {action} available on {os_name}. Run: {meta.get('install', {}).get(os_name.lower(), '')}",
                    "install_instructions": meta.get("install", {}),
                }

            try:
                proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, err = await asyncio.wait_for(proc.communicate(), timeout=240.0)
                combined = ((out or b"") + b"\n" + (err or b"")).decode("utf-8", errors="replace").strip()
                if proc.returncode == 0:
                    after = await self.check_tool(name, custom_paths)
                    unchanged_apt = action == "update" and "0 upgraded, 0 newly installed" in combined
                    status_val = "up_to_date" if unchanged_apt else ("installed" if action == "install" else "updated")
                    detail = (
                        f"Already at the latest OS package version ({after.get('version') or 'unknown'})."
                        if unchanged_apt
                        else f"{meta['display_name']} {status_val} ({after.get('version') or 'installed'})."
                    )
                    log_path = self._append_tool_update_log(f"[{action}:{name}] {status_val}: {' '.join(cmd)}")
                    return {
                        "tool": name,
                        "action": action,
                        "mode": os_name.lower(),
                        "status": status_val,
                        "version": after.get("version"),
                        "detail": detail,
                        "output_tail": combined[-400:],
                        "tool_info": after,
                        "log_file": log_path,
                    }
                msg = combined[-400:] or f"Exited with code {proc.returncode}."
                log_path = self._append_tool_update_log(f"[{action}:{name}] failed: {msg}")
                return {
                    "tool": name,
                    "action": action,
                    "mode": os_name.lower(),
                    "status": "failed",
                    "detail": msg,
                    "log_file": log_path,
                }
            except Exception as exc:
                log_path = self._append_tool_update_log(f"[{action}:{name}] exception: {exc}")
                return {
                    "tool": name,
                    "action": action,
                    "mode": os_name.lower(),
                    "status": "failed",
                    "detail": str(exc),
                    "log_file": log_path,
                }

    def _probe_docker_containers(self) -> Dict[str, bool]:
        """Backward-compatible wrapper returning Docker tool availability flags."""
        avail, _details = self._probe_docker_workers(force_refresh=True)
        return avail

    def _dependency_status(self, meta: Dict[str, Any]) -> str:
        req = meta.get("requires_runtime", "native")
        if req == "python":
            return "ok (python)"
        if req == "go_or_binary":
            return "ok (go available)" if shutil.which("go") else "optional (go runtime not installed)"
        if req == "ruby":
            return "ok (ruby available)" if shutil.which("ruby") else "optional (ruby not installed)"
        if req == "java":
            return "ok (java available)" if shutil.which("java") else "optional (java not installed)"
        return "ok (native)"

    async def check_tool(
        self,
        name: str,
        custom_paths: Optional[Dict[str, str]] = None,
        *,
        wsl_map: Optional[Dict[str, Optional[str]]] = None,
        docker_map: Optional[Dict[str, bool]] = None,
        docker_details: Optional[Dict[str, Dict[str, Any]]] = None,
        tool_states: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        custom_paths = custom_paths or {}
        meta = TOOL_BY_NAME.get(name)
        if not meta:
            raise ValueError(f"Unknown tool: {name}")

        exe = self._resolve_tool_path(name, custom_paths)
        installed = exe is not None
        version: Optional[str] = None
        compat_note = "Compatible"

        if installed and exe:
            if name == "pathplunderer":
                from pathplunderer.version import VERSION
                version = VERSION
                compat_note = "Bundled internal module (safe -m dir/subdomain/vhost mode)."
            elif name == "endpoint_galaxy":
                from endpointgalaxy.__version__ import __version__
                version = __version__
                compat_note = "Bundled internal module (passive & approval-gated active recon)."
            elif name == "nmap":
                version = await probe_version(exe, ["--version"])
                if not has_raw_socket_privileges():
                    compat_note = "Installed (unprivileged: TCP Connect -sT fallback active; needs CAP_NET_RAW or Admin+Npcap for -sS)"
            elif name == "burpsuite":
                conf = Path(exe).resolve().parent / ".install4j" / "i4jparams.conf"
                if conf.is_file():
                    txt = conf.read_text(encoding="utf-8", errors="ignore")
                    m = re.search(r'applicationVersion="([^"]+)"', txt)
                    version = m.group(1) if m else "installed"
                elif platform.system() != "Windows":
                    version = (await probe_version(exe, ["--version"])) or "installed"
                else:
                    version = "installed"
                compat_note = "Local Burp Suite desktop installation detected (dedicated proxy profile mode)."
            elif name in ("offat", "ssh_audit", "arjun", "ghauri", "schemathesis", "wapiti"):
                import importlib.metadata
                dist_name = {"ssh_audit": "ssh-audit", "wapiti": "wapiti3"}.get(name, name)
                exe_resolved = str(Path(exe).resolve()).lower()
                in_active_env = (
                    exe_resolved.startswith(str(Path(sys.prefix).resolve()).lower())
                    or exe_resolved.startswith(str(Path(sys.executable).resolve().parent).lower())
                )
                if in_active_env:
                    try:
                        version = importlib.metadata.version(dist_name)
                    except Exception:
                        version = None
                if not version:
                    raw_vcmd = meta.get("version_command")
                    vflags = list(raw_vcmd) if raw_vcmd is not None else ["--version"]
                    if vflags:
                        version = await probe_version(exe, vflags)
                    elif name == "ssh_audit":
                        version = await probe_version(exe, ["-h"])
                    else:
                        version = "installed"
            elif name == "rpcinfo":
                version = "rpcbind (system)"
            elif name in ("cloud_enum", "bloodhound_python"):
                version = "installed"
            else:
                raw_vcmd = meta.get("version_command")
                vflags = list(raw_vcmd) if raw_vcmd is not None else ["--version"]
                if vflags:
                    version = await probe_version(exe, vflags)
                else:
                    version = "system"
        docker_det = docker_details.get(name) if docker_details is not None else None
        if not installed and docker_det:
            installed = True
            exe = f"docker:{docker_det['container']}:{docker_det['path']}"
            version = docker_det.get("version") or "installed"
            install_method = "docker_worker"
            compat_note = f"Running inside Docker worker container {docker_det['container']}."
            health_status = "healthy"
        else:
            if not installed:
                if meta.get("docker_service") and meta.get("docker_service") != "external" and docker_details is not None:
                    compat_note = f"Not installed inside flawhawk-{meta['docker_service']} — built-in FlawHawk safe capabilities remain active."
                else:
                    compat_note = "Not installed — built-in FlawHawk safe capabilities remain active."
            install_method = _detect_install_method(name, exe)
            health_status = "healthy" if installed else "missing"
            if name == "nmap" and installed and not has_raw_socket_privileges():
                health_status = "healthy_tcp_fallback"

        dep_status = self._dependency_status(meta)
        upd_avail = _is_update_available(version, meta["latest"]) if installed else False

        kali_avail: Any
        if os.environ.get("FLAWHAWK_DOCKER") == "1":
            kali_avail = None
        elif platform.system() == "Linux" and "microsoft" in platform.release().lower():
            kali_avail = installed
        elif wsl_map is not None:
            kali_avail = True if name in ("pathplunderer", "endpoint_galaxy") else any(wsl_map.get(b) for b in meta.get("bin_names", []))
        else:
            kali_avail = None

        docker_live = docker_map.get(name) if docker_map is not None else None
        states_map = tool_states if tool_states is not None else (self.db.get_tool_states() if self.db else {})
        tstate = states_map.get(name, {})

        info = ToolInfo(
            name=name,
            display_name=meta["display_name"],
            mandatory=bool(meta["mandatory"]),
            installed=installed,
            executable_path=exe,
            version=version,
            latest_known_version=meta["latest"],
            update_available=upd_avail,
            compatible=True,
            compatibility_note=compat_note,
            install_instructions=meta["install"],
        )
        out = asdict(info)
        out["description"] = meta["description"]
        out["category"] = meta.get("category", "web")
        out["categories"] = meta.get("categories", [])
        out["pinned_verified_version"] = meta["latest"]
        out["install_method"] = install_method
        out["dependency_status"] = dep_status
        out["health_status"] = health_status
        out["docker_available"] = bool(docker_live)
        out["docker_image_service"] = meta.get("docker_service")
        out["kali_wsl_available"] = kali_avail
        out["enabled"] = bool(tstate.get("enabled", True))
        out["last_execution"] = tstate.get("last_execution", "")
        out["last_status"] = tstate.get("last_status", "")
        out["last_error"] = tstate.get("last_error", "")
        out["subcommands"] = sorted((meta.get("subcommands") or {}).keys())
        out["help_flags"] = meta.get("help_command", ["--help"])
        out["risk_classification"] = meta.get("risk_classification", "low")
        out["default_rate_limit"] = meta.get("default_rate_limit", "conservative")
        out["timeout_sec"] = meta.get("timeout_sec", 120)
        out["supported_profiles"] = meta.get("supported_profiles", [])
        out["supported_os"] = meta.get("supported_os", [])
        out["supported_install_modes"] = meta.get("supported_install_modes", [])
        out["input_formats"] = meta.get("input_formats", [])
        out["output_formats"] = meta.get("output_formats", [])
        out["official_repo"] = meta.get("official_repo", "")
        return out

    async def check_all(
        self,
        custom_paths: Optional[Dict[str, str]] = None,
        *,
        include_env_probes: bool = False,
    ) -> Dict[str, Any]:
        """Coalesce concurrent in-flight tool inventory probes and bound subprocess concurrency."""
        loop = asyncio.get_running_loop()
        inflight = getattr(self, "_inflight_checks", None)
        if inflight is None:
            inflight = {}
            self._inflight_checks = inflight
        key = (id(loop), include_env_probes, tuple(sorted((custom_paths or {}).items())))
        existing = inflight.get(key)
        if existing is not None and not existing.done():
            return await asyncio.shield(existing)

        task = loop.create_task(self._check_all_impl(custom_paths, include_env_probes=include_env_probes))
        inflight[key] = task
        try:
            return await asyncio.shield(task)
        finally:
            if inflight.get(key) is task:
                inflight.pop(key, None)

    async def _check_all_impl(
        self,
        custom_paths: Optional[Dict[str, str]] = None,
        *,
        include_env_probes: bool = False,
    ) -> Dict[str, Any]:
        wsl_map = await asyncio.to_thread(self._probe_kali_wsl_binaries) if include_env_probes else None
        should_probe_docker = include_env_probes or os.environ.get("FLAWHAWK_DOCKER") == "1"
        if should_probe_docker:
            docker_map, docker_details = await asyncio.to_thread(self._probe_docker_workers, include_env_probes)
        else:
            docker_map, docker_details = None, None
        tool_states = self.db.get_tool_states() if self.db else {}

        sem = asyncio.Semaphore(4)

        async def _bounded_check(tool_name: str) -> Dict[str, Any]:
            async with sem:
                return await self.check_tool(
                    tool_name,
                    custom_paths,
                    wsl_map=wsl_map,
                    docker_map=docker_map,
                    docker_details=docker_details,
                    tool_states=tool_states,
                )

        tools = list(
            await asyncio.gather(*(_bounded_check(entry["name"]) for entry in TOOL_REGISTRY))
        )
        wl = detect_common_wordlist((custom_paths or {}).get("wordlist"))
        wordlists_inventory = list_available_wordlists()
        return {
            "platform": platform.system(),
            "tools": tools,
            "wordlist": wl,
            "wordlists_count": len(wordlists_inventory),
            "wordlists": wordlists_inventory,
            "builtin_modules": [
                {"name": "scope_engine", "status": "active", "description": "Deterministic IP / CIDR / domain scope & rate governor"},
                {"name": "network_assessor", "status": "active", "description": "Non-destructive 30+ protocol service posture auditor"},
                {"name": "web_assessor", "status": "active", "description": "All-port HTTP/HTTPS detector + TLS/headers/CORS/CMS auditor"},
                {"name": "api_assessor", "status": "active", "description": "OWASP API Top 10, OpenAPI/Postman/WSDL, Kiterunner & dual-token BOLA auditor"},
                {"name": "js_analyzer", "status": "active", "description": "Static JS/TS/SourceMap endpoint extraction & entropy secret validator"},
                {"name": "version_intel", "status": "active", "description": "Nmap/Nuclei CVE version intelligence with distro backport awareness & cache"},
                {"name": "pathplunderer_internal", "status": "active", "description": "Bundled PathPlunderer v4.3 safe directory / subdomain / vhost engine"},
                {"name": "endpointgalaxy_internal", "status": "active", "description": "Bundled EndpointGalaxy v4.12.0 attack surface engine"},
                {"name": "burp_bridge", "status": "active", "description": "Switchable Burp Suite proxy forwarding & REST correlation bridge"},
                {"name": "severity_engine", "status": "active", "description": "Deterministic CVSS / evidence / confidence severity engine"},
                {"name": "report_generator", "status": "active", "description": "Built-in HTML, DOCX, and PDF report engine"},
            ],
        }

    def _append_tool_update_log(self, text: str) -> str:
        ensure_data_directories()
        log_path = LOGS_DIR / "tool_updates.log"
        stamp = datetime.now(timezone.utc).isoformat()
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {text}\n")
        return str(log_path)

    async def update_tools(
        self,
        *,
        tools: Optional[List[str]] = None,
        docker: bool = False,
        custom_paths: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Safely update integrated tools independently without clobbering bundled PathPlunderer/EndpointGalaxy,
        custom configurations, or wordlists, and without aborting remaining tools on individual failure.
        """
        target_names = [t.strip().lower() for t in (tools or []) if t.strip()]
        if not target_names:
            target_names = [e["name"] for e in TOOL_REGISTRY]

        results: List[Dict[str, Any]] = []
        os_name = platform.system()

        if docker:
            docker_bin = shutil.which("docker")
            if not docker_bin or not (PROJECT_ROOT / "docker-compose.yml").is_file():
                msg = "Docker CLI or docker-compose.yml not found; cannot rebuild scanner images."
                log_path = self._append_tool_update_log(msg)
                return {"mode": "docker", "results": [{"tool": "docker_workers", "status": "failed", "detail": msg}], "log_file": log_path}

            worker_services = ["worker-network", "worker-web", "worker-cloud"]
            for svc in worker_services:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        docker_bin, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml"), "build", "--no-cache", svc,
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    )
                    out, err = await proc.communicate()
                    if proc.returncode == 0:
                        await asyncio.create_subprocess_exec(
                            docker_bin, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml"), "up", "-d", "--no-deps", svc,
                        )
                        results.append({"tool": svc, "status": "updated", "detail": f"Rebuilt and restarted {svc} preserving volumes."})
                        self._append_tool_update_log(f"Docker worker updated: {svc}")
                    else:
                        detail = (err or out).decode("utf-8", errors="replace")[:400]
                        results.append({"tool": svc, "status": "failed", "detail": detail})
                        self._append_tool_update_log(f"Docker worker update failed ({svc}): {detail}")
                except Exception as exc:
                    results.append({"tool": svc, "status": "failed", "detail": str(exc)})
            return {"mode": "docker", "results": results, "log_file": str(LOGS_DIR / "tool_updates.log")}

        apt_updated = False
        has_nopasswd_sudo = False
        if os_name == "Linux" and shutil.which("sudo"):
            chk = await asyncio.create_subprocess_exec("sudo", "-n", "true", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            has_nopasswd_sudo = (await chk.wait()) == 0

        for name in target_names:
            meta = TOOL_BY_NAME.get(name)
            if not meta:
                results.append({"tool": name, "status": "skipped", "detail": "Unknown tool identifier."})
                continue

            if name in ("pathplunderer", "endpoint_galaxy"):
                results.append({
                    "tool": name,
                    "status": "preserved_local",
                    "detail": f"Preserved updated local bundled {meta['display_name']} v{meta['latest']} and wordlists.",
                })
                continue

            cur = await self.check_tool(name, custom_paths)
            method = cur["install_method"]
            cmd: Optional[List[str]] = None

            if method == "pip" or (not cur["installed"] and meta.get("pip_pkg") and not meta.get("apt_pkg")):
                cmd = [sys.executable, "-m", "pip", "install", "--upgrade", meta["pip_pkg"]]
            elif method == "go" or (not cur["installed"] and meta.get("go_pkg") and shutil.which("go")):
                cmd = ["go", "install", "-v", meta["go_pkg"]]
            elif os_name == "Linux" and meta.get("apt_pkg") and ((hasattr(os, "geteuid") and os.geteuid() == 0) or has_nopasswd_sudo):
                if not apt_updated:
                    prefix = [] if (hasattr(os, "geteuid") and os.geteuid() == 0) else ["sudo", "-n"]
                    upd_p = await asyncio.create_subprocess_exec(*prefix, "apt-get", "update", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                    await upd_p.communicate()
                    apt_updated = True
                prefix = [] if (hasattr(os, "geteuid") and os.geteuid() == 0) else ["sudo", "-n"]
                cmd = [*prefix, "apt-get", "install", "-y", meta["apt_pkg"]]
            elif os_name == "Windows" and meta.get("pip_pkg") and cur["installed"]:
                cmd = [sys.executable, "-m", "pip", "install", "--upgrade", meta["pip_pkg"]]
            elif os_name == "Windows" and meta.get("winget_id") and shutil.which("winget") and cur["installed"]:
                cmd = ["winget", "upgrade", "--id", meta["winget_id"], "--exact", "--accept-source-agreements", "--accept-package-agreements"]

            if not cmd:
                reason = "Not installed (install instructions preserved) or no automated package manager update available." if not cur["installed"] else f"Manual verification recommended ({meta['install'].get(os_name.lower(), '')})"
                results.append({"tool": name, "status": "skipped", "detail": reason})
                continue

            try:
                proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, err = await asyncio.wait_for(proc.communicate(), timeout=240.0)
                if proc.returncode == 0:
                    after = await self.check_tool(name, custom_paths)
                    results.append({
                        "tool": name,
                        "status": "updated",
                        "version": after.get("version"),
                        "method": method,
                        "detail": (out or b"").decode("utf-8", errors="ignore")[-250:],
                    })
                    self._append_tool_update_log(f"Updated {name} cleanly ({' '.join(cmd)}).")
                else:
                    msg = (err or out).decode("utf-8", errors="replace")[-300:]
                    results.append({"tool": name, "status": "failed", "detail": msg})
                    self._append_tool_update_log(f"Failed updating {name}: {msg}")
            except Exception as exc:
                results.append({"tool": name, "status": "failed", "detail": str(exc)})
                self._append_tool_update_log(f"Exception updating {name}: {exc}")

        log_path = self._append_tool_update_log(f"Tool update run finished in {os_name.lower()} mode ({len(results)} tool(s) checked).")
        return {"mode": os_name.lower(), "results": results, "log_file": log_path}
