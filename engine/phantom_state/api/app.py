"""REST API of PHANTOM STATE (FastAPI).

Run it with ``phantom serve`` or ``uvicorn --factory phantom_state.api.app:create_app``.
Interactive documentation is served at ``/api/docs``.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from sqlalchemy import select

from .. import __version__
from ..analysis.diff import diff_reports
from ..errors import LimitExceeded, ModelError
from ..model.loader import load_model
from ..monitor import monitor, parse_events
from ..overview import list_examples, summarize
from ..report import render
from ..scan import ScanOptions, run_scan
from .db import Database, FindingRecord, ModelRecord, ScanRecord
from .schemas import DiffIn, ModelIn, MonitorIn, ScanIn, ScanOptionsIn, SourceIn
from .settings import Settings, get_settings

REPORT_TYPES = {
    "json": "application/json",
    "sarif": "application/sarif+json",
    "html": "text/html; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
    "dot": "text/vnd.graphviz; charset=utf-8",
    "mermaid": "text/plain; charset=utf-8",
}


def _now() -> datetime:
    return datetime.now(UTC)


def create_app(settings: Settings | None = None) -> FastAPI:  # noqa: C901 - route table
    settings = settings or get_settings()
    db = Database(settings.database_url)
    db.create_all()
    pool = ThreadPoolExecutor(max_workers=max(1, settings.max_concurrent_scans), thread_name_prefix="scan")
    progress: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()

    app = FastAPI(
        title="PHANTOM STATE API",
        version=__version__,
        description="Explore the state space of a system model and report reachable security states that should never exist.",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )
    app.state.db = db
    app.state.pool = pool
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/docs"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    def require_key(request: Request) -> None:
        if not settings.api_key:
            return
        given = request.headers.get("X-API-Key", "")
        if not hmac.compare_digest(given.encode(), settings.api_key.encode()):
            raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")

    auth = [Depends(require_key)]

    @app.exception_handler(ModelError)
    async def model_error(_: Request, exc: ModelError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"ok": False, "error": exc.to_dict()})

    @app.exception_handler(LimitExceeded)
    async def limit_error(_: Request, exc: LimitExceeded) -> JSONResponse:
        return JSONResponse(status_code=413, content={"ok": False, "error": {"message": str(exc)}})

    def options_from(o: ScanOptionsIn) -> ScanOptions:
        return ScanOptions(
            engines=tuple(o.engines),
            max_states=min(o.max_states, settings.max_states_cap),
            max_depth=o.max_depth,
            bmc_depth=o.bmc_depth,
            induction_depth=o.induction_depth,
            fuzz_examples=o.fuzz_examples,
            fuzz_steps=o.fuzz_steps,
            slicing=o.slicing,
            seed=o.seed,
            time_budget=min(o.time_budget, float(settings.time_budget_cap)),
        )

    def model_json(m: ModelRecord, *, source: bool = False) -> dict[str, Any]:
        out = {"id": m.id, "name": m.name, "sha256": m.sha256, "summary": m.summary, "created_at": m.created_at.isoformat()}
        if source:
            out["source"] = m.source
        return out

    def scan_json(s: ScanRecord, *, report: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": s.id,
            "model_id": s.model_id,
            "model_name": s.model.name if s.model else None,
            "status": s.status,
            "options": s.options,
            "summary": s.summary,
            "error": s.error,
            "progress": progress.get(s.id),
            "created_at": s.created_at.isoformat() if s.created_at else None,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None,
        }
        if report:
            out["report"] = s.report
        return out

    def store_model(source: str, name: str | None) -> ModelRecord:
        model = load_model(source)
        summary = summarize(model)
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        with db.session() as s:
            rec = ModelRecord(name=name or model.name, source=source, sha256=digest, summary=summary)
            s.add(rec)
            s.flush()
            return rec

    def execute(scan_id: str, source: str, opts: ScanOptions) -> None:
        def on_progress(stage: str, fraction: float) -> None:
            with lock:
                progress[scan_id] = {"stage": stage, "fraction": round(fraction, 3)}

        with db.session() as s:
            rec = s.get(ScanRecord, scan_id)
            if rec is None:
                return
            rec.status, rec.started_at = "running", _now()
        try:
            report = run_scan(load_model(source), opts, on_progress)
        except Exception as exc:  # noqa: BLE001 - recorded on the scan
            message = exc.render() if isinstance(exc, ModelError) else f"{type(exc).__name__}: {exc}"
            with db.session() as s:
                rec = s.get(ScanRecord, scan_id)
                if rec is not None:
                    rec.status, rec.error, rec.finished_at = "failed", message, _now()
            return
        finally:
            with lock:
                progress.pop(scan_id, None)
        with db.session() as s:
            rec = s.get(ScanRecord, scan_id)
            if rec is None:
                return
            rec.status, rec.report, rec.summary, rec.finished_at = "completed", report, report["summary"], _now()
            for f in report["findings"]:
                s.add(
                    FindingRecord(
                        scan_id=scan_id,
                        code=f["id"],
                        invariant=f["invariant"],
                        obligation=f["obligation"][:500],
                        title=f["title"],
                        severity=f["severity"],
                        risk_score=f["risk"]["score"],
                        risk_label=f["risk"]["label"],
                        depth=f["depth"],
                        engines=f["engines"],
                        trace=f["trace"],
                    )
                )

    # ------------------------------------------------------------------ routes
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "database": db.dialect}

    @app.get("/api/examples", dependencies=auth)
    def examples() -> list[dict[str, Any]]:
        return list_examples()

    @app.post("/api/validate", dependencies=auth)
    def validate(body: SourceIn) -> dict[str, Any]:
        return {"ok": True, "summary": summarize(load_model(body.source))}

    @app.post("/api/expand", dependencies=auth)
    def expand(body: SourceIn) -> dict[str, Any]:
        model = load_model(body.source)
        return {"ok": True, "ir": {k: v for k, v in model.expanded.items() if k != "meta"}}

    @app.post("/api/models", status_code=201, dependencies=auth)
    def create_model(body: ModelIn) -> dict[str, Any]:
        return model_json(store_model(body.source, body.name))

    @app.get("/api/models", dependencies=auth)
    def list_models(limit: int = Query(50, ge=1, le=500)) -> list[dict[str, Any]]:
        with db.session() as s:
            rows = s.scalars(select(ModelRecord).order_by(ModelRecord.created_at.desc()).limit(limit)).all()
            return [model_json(m) for m in rows]

    @app.get("/api/models/{model_id}", dependencies=auth)
    def get_model(model_id: str) -> dict[str, Any]:
        with db.session() as s:
            m = s.get(ModelRecord, model_id)
            if m is None:
                raise HTTPException(404, "model not found")
            return model_json(m, source=True)

    @app.delete("/api/models/{model_id}", status_code=204, dependencies=auth)
    def delete_model(model_id: str) -> Response:
        with db.session() as s:
            m = s.get(ModelRecord, model_id)
            if m is None:
                raise HTTPException(404, "model not found")
            s.delete(m)
        return Response(status_code=204)

    @app.post("/api/scans", status_code=202, dependencies=auth)
    def create_scan(
        body: ScanIn, wait: bool = Query(False, description="run synchronously and return the report")
    ) -> JSONResponse:
        opts = options_from(body.options)
        if body.source is not None:
            rec = store_model(body.source, body.name)
            model_id, source = rec.id, body.source
        else:
            with db.session() as s:
                m = s.get(ModelRecord, body.model_id)
                if m is None:
                    raise HTTPException(404, "model not found")
                model_id, source = m.id, m.source
        with db.session() as s:
            scan = ScanRecord(model_id=model_id, status="queued", options=opts.public())
            s.add(scan)
            s.flush()
            scan_id = scan.id
        if wait:
            execute(scan_id, source, opts)
            with db.session() as s:
                done = s.get(ScanRecord, scan_id)
                assert done is not None
                return JSONResponse(status_code=200, content=scan_json(done, report=True))
        pool.submit(execute, scan_id, source, opts)
        with db.session() as s:
            queued = s.get(ScanRecord, scan_id)
            assert queued is not None
            return JSONResponse(status_code=202, content=scan_json(queued))

    @app.get("/api/scans", dependencies=auth)
    def list_scans(limit: int = Query(50, ge=1, le=500)) -> list[dict[str, Any]]:
        with db.session() as s:
            rows = s.scalars(select(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(limit)).all()
            return [scan_json(r) for r in rows]

    @app.get("/api/scans/{scan_id}", dependencies=auth)
    def get_scan(scan_id: str) -> dict[str, Any]:
        with db.session() as s:
            r = s.get(ScanRecord, scan_id)
            if r is None:
                raise HTTPException(404, "scan not found")
            return scan_json(r, report=True)

    @app.get("/api/scans/{scan_id}/report.{fmt}", dependencies=auth)
    def scan_report(scan_id: str, fmt: str) -> Response:
        if fmt not in REPORT_TYPES:
            raise HTTPException(404, f"unknown report format (choose from {', '.join(REPORT_TYPES)})")
        with db.session() as s:
            r = s.get(ScanRecord, scan_id)
            if r is None:
                raise HTTPException(404, "scan not found")
            if r.report is None:
                raise HTTPException(409, f"scan is {r.status}")
            body = render(r.report, fmt, model_path=f"{r.model.name}.yaml" if r.model else None, color=False)
        headers = {"Content-Disposition": f'attachment; filename="phantom-{scan_id[:8]}.{fmt}"'}
        if fmt == "html":
            headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
        return PlainTextResponse(body, media_type=REPORT_TYPES[fmt], headers=headers)

    @app.delete("/api/scans/{scan_id}", status_code=204, dependencies=auth)
    def delete_scan(scan_id: str) -> Response:
        with db.session() as s:
            r = s.get(ScanRecord, scan_id)
            if r is None:
                raise HTTPException(404, "scan not found")
            if r.status in ("queued", "running"):
                raise HTTPException(409, "the scan is still running")
            s.delete(r)
        return Response(status_code=204)

    @app.get("/api/findings", dependencies=auth)
    def findings(
        invariant: str | None = Query(None, max_length=200),
        min_risk: float = Query(0.0, ge=0, le=10),
        limit: int = Query(100, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        with db.session() as s:
            q = select(FindingRecord).where(FindingRecord.risk_score >= min_risk)
            if invariant:
                q = q.where(FindingRecord.invariant == invariant)
            rows = s.scalars(q.order_by(FindingRecord.risk_score.desc(), FindingRecord.id).limit(limit)).all()
            return [
                {
                    "scan_id": f.scan_id,
                    "code": f.code,
                    "invariant": f.invariant,
                    "obligation": f.obligation,
                    "title": f.title,
                    "risk_score": f.risk_score,
                    "risk_label": f.risk_label,
                    "depth": f.depth,
                    "engines": f.engines,
                }
                for f in rows
            ]

    @app.post("/api/monitor", dependencies=auth)
    def monitor_route(body: MonitorIn) -> dict[str, Any]:
        try:
            events = body.events if body.events is not None else parse_events(body.log or "")
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return monitor(load_model(body.source), events, strict=body.strict)

    @app.post("/api/diff", dependencies=auth)
    def diff_route(body: DiffIn) -> dict[str, Any]:
        opts = options_from(body.options)
        old = run_scan(load_model(body.old_source), opts)
        new = run_scan(load_model(body.new_source), opts)
        return diff_reports(old, new)

    # ------------------------------------------------------------------ optional static dashboard
    static = Path(settings.static_dir) if settings.static_dir else None
    if static is not None and (static / "index.html").is_file():
        root = static.resolve()

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404, "not found")
            target = (root / path).resolve()
            if path and target.is_file() and root in target.parents:
                # hashed build assets never change; everything else is revalidated
                cache = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"
                return FileResponse(target, headers={"Cache-Control": cache})
            return FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"})

    return app
