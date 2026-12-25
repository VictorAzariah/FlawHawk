"""Setuptools packaging for FlawHawk supporting `setup.py install`, `pip install .`, and `pip install -e .`."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from setuptools import find_packages, setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent


def _read_requirements() -> list[str]:
    req_file = ROOT / "requirements.txt"
    if not req_file.is_file():
        return []
    reqs = []
    for line in req_file.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#") or clean.startswith("pytest"):
            continue
        reqs.append(clean)
    return reqs


class FlawHawkBuildPy(build_py):
    """Build frontend assets if needed and bundle wordlists + frontend/dist into `app/_pkg_data`."""

    def _ensure_frontend_dist(self) -> Path:
        dist_src = ROOT / "frontend" / "dist"
        if (dist_src / "index.html").is_file():
            return dist_src
        fe_dir = ROOT / "frontend"
        npm_bin = shutil.which("npm.cmd" if os.name == "nt" else "npm") or shutil.which("npm")
        if npm_bin and (fe_dir / "package.json").is_file():
            if not (fe_dir / "node_modules").is_dir():
                subprocess.run([npm_bin, "install"], cwd=str(fe_dir), check=False)
            subprocess.run([npm_bin, "run", "build"], cwd=str(fe_dir), check=False)
        return dist_src

    def run(self) -> None:
        self._copied_pkg_data_files: list[str] = []
        super().run()
        target_pkg_data = Path(self.build_lib) / "app" / "_pkg_data"
        target_pkg_data.mkdir(parents=True, exist_ok=True)

        wl_src = ROOT / "wordlists"
        if wl_src.is_dir():
            shutil.copytree(wl_src, target_pkg_data / "wordlists", dirs_exist_ok=True)

        dist_src = self._ensure_frontend_dist()
        if dist_src.is_dir():
            shutil.copytree(dist_src, target_pkg_data / "frontend" / "dist", dirs_exist_ok=True)

        for fp in target_pkg_data.rglob("*"):
            if fp.is_file():
                self._copied_pkg_data_files.append(str(fp))

    def get_outputs(self, include_bytecode: int = 1) -> list[str]:
        outputs = list(super().get_outputs(include_bytecode=include_bytecode))
        extra = getattr(self, "_copied_pkg_data_files", [])
        if extra:
            seen = set(outputs)
            for item in extra:
                if item not in seen:
                    outputs.append(item)
                    seen.add(item)
        else:
            pkg_data = Path(self.build_lib) / "app" / "_pkg_data"
            if pkg_data.is_dir():
                seen = set(outputs)
                for fp in pkg_data.rglob("*"):
                    if fp.is_file() and str(fp) not in seen:
                        outputs.append(str(fp))
                        seen.add(str(fp))
        return outputs


backend_pkgs = find_packages(where="backend", include=["app", "app.*"])
pp_pkgs = find_packages(where="backend/vendor/pathplunderer", include=["pathplunderer", "pathplunderer.*"])
eg_pkgs = find_packages(where="backend/vendor/endpointgalaxy", include=["endpointgalaxy", "endpointgalaxy.*"])

setup(
    name="flawhawk",
    version="2.2.0",
    description="FlawHawk — Security Assessment Platform — Find the Flaw. Prove the Risk.",
    long_description=(ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").is_file() else "",
    long_description_content_type="text/markdown",
    license="MIT",
    python_requires=">=3.11",
    packages=["flawhawk"] + backend_pkgs + pp_pkgs + eg_pkgs,
    package_dir={
        "flawhawk": "flawhawk",
        "app": "backend/app",
        "pathplunderer": "backend/vendor/pathplunderer/pathplunderer",
        "endpointgalaxy": "backend/vendor/endpointgalaxy/endpointgalaxy",
    },
    package_data={
        "app": [
            "_pkg_data/*",
            "_pkg_data/**/*",
            "_pkg_data/**/**/*",
            "_pkg_data/**/**/**/*",
        ]
    },
    include_package_data=True,
    zip_safe=False,
    cmdclass={"build_py": FlawHawkBuildPy},
    install_requires=_read_requirements(),
    extras_require={"dev": ["pytest>=8.3.0", "pytest-asyncio>=0.24.0"]},
    entry_points={
        "console_scripts": [
            "flawhawk=flawhawk.__main__:entrypoint",
        ]
    },
)
