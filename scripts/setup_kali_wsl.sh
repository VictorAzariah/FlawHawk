#!/usr/bin/env bash
set -euo pipefail

echo "=== FlawHawk Kali WSL / Linux Setup ==="
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Updating apt metadata and installing base packages..."
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
elif sudo -n true 2>/dev/null; then
  SUDO="sudo -n"
else
  SUDO="sudo"
fi
export DEBIAN_FRONTEND=noninteractive
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get update
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
  python3 python3-venv python3-pip nmap dnsutils curl git git-lfs unzip tar nodejs npm \
  nuclei katana httpx-toolkit wapiti whatweb nikto testssl.sh sslscan ssh-audit \
  dnsx subfinder enum4linux-ng smbclient ldap-utils snmp nfs-common rpcbind \
  gobuster feroxbuster sqlmap netexec hydra medusa dirb cloud-enum arjun

echo "[2/4] Setting up Linux WSL Python virtual environment (.venv_wsl)..."
if [ -d ".venv_wsl" ]; then
  if [ ! -x ".venv_wsl/bin/python3" ] || grep -q "New folder" .venv_wsl/bin/pip 2>/dev/null; then
    rm -rf .venv_wsl
  fi
fi
python3 -m venv .venv_wsl
.venv_wsl/bin/python3 -m pip install --upgrade pip setuptools wheel
.venv_wsl/bin/python3 -m pip install -r requirements.txt
.venv_wsl/bin/python3 -m pip install ssh-audit
.venv_wsl/bin/python3 -m pip install offat || true
.venv_wsl/bin/python3 -m pip install wapiti3 || true
.venv_wsl/bin/python3 -m pip install git+https://github.com/r0oth3x49/ghauri.git || true

echo "[2b/4] Installing optional bloodhound-python on native Linux filesystem (avoids DrvFs errors)..."
if ! command -v bloodhound-python >/dev/null 2>&1; then
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y bloodhound.py >/dev/null 2>&1 || {
    mkdir -p "$HOME/.local/share/flawhawk"
    python3 -m venv "$HOME/.local/share/flawhawk/venv_bh"
    "$HOME/.local/share/flawhawk/venv_bh/bin/python3" -m pip install -q bloodhound || true
    if [ -x "$HOME/.local/share/flawhawk/venv_bh/bin/bloodhound-python" ]; then
      $SUDO ln -sf "$HOME/.local/share/flawhawk/venv_bh/bin/bloodhound-python" /usr/local/bin/bloodhound-python || true
    fi
  }
fi

echo "[2c/4] Setting up isolated Pynt CLI venv (.venv_pynt_wsl)..."
rm -rf .venv_pynt_wsl
python3 -m venv .venv_pynt_wsl
.venv_pynt_wsl/bin/python3 -m pip install --upgrade pip
.venv_pynt_wsl/bin/python3 -m pip install pyntcli || true

echo "[2d/4] Setting up isolated Prowler v5 venv (/opt/prowler-venv, requires Python <3.14)..."
if ! command -v prowler >/dev/null 2>&1; then
  PROWLER_PY=""
  for cand in python3.13 python3.12 python3.11; do
    if command -v "$cand" >/dev/null 2>&1; then
      PROWLER_PY="$cand"
      break
    fi
  done
  if [ -z "$PROWLER_PY" ]; then
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y python3.13 python3.13-venv >/dev/null 2>&1 || true
    if command -v python3.13 >/dev/null 2>&1; then
      PROWLER_PY="python3.13"
    fi
  fi
  if [ -n "$PROWLER_PY" ]; then
    $SUDO rm -rf /opt/prowler-venv
    $SUDO "$PROWLER_PY" -m venv /opt/prowler-venv
    $SUDO /opt/prowler-venv/bin/python -m pip install --upgrade pip
    $SUDO /opt/prowler-venv/bin/python -m pip install prowler==5.55.0 || true
    if [ -x /opt/prowler-venv/bin/prowler ]; then
      $SUDO ln -sf /opt/prowler-venv/bin/prowler /usr/local/bin/prowler
    fi
  fi
fi

ARCH="$(dpkg --print-architecture)"
if ! command -v trivy >/dev/null 2>&1; then
  echo "[2e/4] Installing checksum-verified Trivy (v0.77.0) into /usr/local/bin/trivy..."
  TRIVY_VER="0.77.0"
  case "$ARCH" in
    amd64) TRIVY_ARCH="Linux-64bit" ;;
    arm64) TRIVY_ARCH="Linux-ARM64" ;;
    *) TRIVY_ARCH="" ;;
  esac
  if [ -n "$TRIVY_ARCH" ]; then
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}/trivy_${TRIVY_VER}_${TRIVY_ARCH}.tar.gz" -o "/tmp/trivy_${TRIVY_VER}_${TRIVY_ARCH}.tar.gz"
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}/trivy_${TRIVY_VER}_checksums.txt" -o /tmp/trivy_checksums.txt
    (cd /tmp && grep "trivy_${TRIVY_VER}_${TRIVY_ARCH}.tar.gz$" trivy_checksums.txt | sha256sum -c -)
    $SUDO tar -xzf "/tmp/trivy_${TRIVY_VER}_${TRIVY_ARCH}.tar.gz" -C /usr/local/bin trivy
    $SUDO chmod +x /usr/local/bin/trivy
    rm -f "/tmp/trivy_${TRIVY_VER}_${TRIVY_ARCH}.tar.gz" /tmp/trivy_checksums.txt
  fi
fi

if ! command -v kr >/dev/null 2>&1; then
  echo "[2f/4] Installing checksum-verified Kiterunner (v1.0.2) into /usr/local/bin/kr..."
  curl -fsSL "https://github.com/assetnote/kiterunner/releases/download/v1.0.2/kiterunner_1.0.2_linux_${ARCH}.tar.gz" -o /tmp/kiterunner.tar.gz
  curl -fsSL "https://github.com/assetnote/kiterunner/releases/download/v1.0.2/kiterunner_1.0.2_checksums.txt" -o /tmp/kiterunner_checksums.txt
  (cd /tmp && grep "kiterunner_1.0.2_linux_${ARCH}.tar.gz$" kiterunner_checksums.txt | awk '{print $1 "  kiterunner.tar.gz"}' | sha256sum -c -)
  $SUDO tar -xzf /tmp/kiterunner.tar.gz -C /usr/local/bin kr
  $SUDO chmod +x /usr/local/bin/kr
  rm -f /tmp/kiterunner.tar.gz /tmp/kiterunner_checksums.txt
fi

echo "[2g/4] Downloading Nuclei templates & Git LFS wordlists (if configured)..."
nuclei -update-templates || true
git lfs install --local >/dev/null 2>&1 || true
git lfs pull || true

echo "[3/4] Installed Kali security packages & Python packages cleanly via non-interactive apt/pip."
echo "       Verify status with: .venv_wsl/bin/python flawhawk.py --check-tool-status"

echo "[4/4] Done. Launch natively in Kali WSL with:"
echo "  .venv_wsl/bin/python flawhawk.py --host 127.0.0.1 --port 8742"
