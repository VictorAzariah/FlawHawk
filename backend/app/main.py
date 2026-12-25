"""FastAPI entry point for FlawHawk (strictly bound to 127.0.0.1 by default)."""

from __future__ import annotations

import asyncio
import contextlib
import os
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import assets, burp, findings, projects, scans
from app.api.tools_reports_ai_settings import ai_router, docker_router, reports_router, settings_router, tools_router
from app.config import APP_NAME, APP_TAGLINE, APP_VERSION, FRONTEND_DIST_DIR, get_os_info
from app.container import AppContainer
from app.services.docker_service import get_system_resources


def create_app(container: Optional[AppContainer] = None) -> FastAPI:
    app_container = container or AppContainer()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.container = app_container
        edb_task: Optional[asyncio.Task] = None
        if os.environ.get("FLAWHAWK_AUTO_UPDATE_EXPLOITDB", "1") != "0":
            edb_task = asyncio.create_task(app_container.orchestrator.version_intel.refresh_exploitdb_csv(force=True))
        try:
            yield
        finally:
            if edb_task is not None and not edb_task.done():
                edb_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await edb_task
            await app_container.task_engine.emergency_stop()

    app = FastAPI(
        title=APP_NAME,
        description=APP_TAGLINE,
        version=APP_VERSION,
        lifespan=lifespan,
    )
    app.state.container = app_container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8742",
            "http://localhost:8742",
            "http://127.0.0.1:3000",
            "http://localhost:3000",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    async def health() -> dict:
        return {
            "status": "ok",
            "app": APP_NAME,
            "version": APP_VERSION,
            "tagline": APP_TAGLINE,
            "os": get_os_info(),
            "resources": get_system_resources(),
        }

    app.include_router(projects.router)
    app.include_router(scans.router)
    app.include_router(assets.router)
    app.include_router(findings.router)
    app.include_router(burp.router)
    app.include_router(tools_router)
    app.include_router(docker_router)
    app.include_router(reports_router)
    app.include_router(ai_router)
    app.include_router(settings_router)

    if (FRONTEND_DIST_DIR / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST_DIR / "assets")), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str, request: Request):
        if full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        if FRONTEND_DIST_DIR.is_dir():
            candidate = (FRONTEND_DIST_DIR / full_path).resolve()
            if full_path and FRONTEND_DIST_DIR.resolve() in candidate.parents and candidate.is_file():
                return FileResponse(str(candidate))
            index_file = FRONTEND_DIST_DIR / "index.html"
            if index_file.is_file():
                return FileResponse(str(index_file))
        return HTMLResponse(
            status_code=200,
            content=(
                "<html><body style='background:#000;color:#e4e4e7;font-family:sans-serif;padding:2rem'>"
                "<h1>FlawHawk API Running</h1>"
                "<p>Tagline: Find the Flaw. Prove the Risk.</p>"
                "<p>Frontend bundle was not found at <code>"
                + str(FRONTEND_DIST_DIR)
                + "</code>. Build it with <code>cd frontend &amp;&amp; npm install &amp;&amp; npm run build</code> "
                "or open the Docker frontend on <a style='color:#22d3ee' href='http://127.0.0.1:3000'>http://127.0.0.1:3000</a>.</p>"
                "<p>API Health: <a style='color:#22d3ee' href='/api/health'>/api/health</a> | "
                "OpenAPI Docs: <a style='color:#22d3ee' href='/docs'>/docs</a></p>"
                "</body></html>"
            ),
        )

    return app


app = create_app()
