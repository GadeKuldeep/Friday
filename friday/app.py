"""FastAPI web application for Friday."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from friday.alerts import ALLOWED_DATASET_EXTENSIONS
from friday.auth import SESSION_COOKIE_NAME, AuthManager, AuthenticatedSession
from friday.config import AppConfig
from friday.db import Database
from friday.firewall import FirewallController
from friday.protected_ips import ProtectedIPManager
from friday.rules import load_rules
from friday.service import FridayService

logger = logging.getLogger("friday")
STATIC_DIR = Path(__file__).parent / "static"


# ----------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class DecisionRequest(BaseModel):
    note: str = Field(default="", max_length=500)


class SettingsUpdateRequest(BaseModel):
    dry_run: bool | None = None
    kill_switch: bool | None = None
    auto_block_enabled: bool | None = None
    max_auto_blocks_per_hour: int | None = Field(default=None, ge=1, le=1000)
    window_minutes: int | None = Field(default=None, ge=1, le=1440)
    k: int | None = Field(default=None, ge=1, le=25)
    auto_block_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    needs_review_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    min_total_events: int | None = Field(default=None, ge=1, le=1000)
    require_feature_min_counts: bool | None = None


class ProtectedIPCreateRequest(BaseModel):
    entry: str = Field(..., min_length=2, max_length=64)
    note: str = Field(default="", max_length=200)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=256)
    role: Literal["admin", "analyst"] = "analyst"


class UserUpdateRequest(BaseModel):
    role: Literal["admin", "analyst"] | None = None
    disabled: bool | None = None
    new_password: str | None = Field(default=None, min_length=8, max_length=256)


class DatasetImportRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)


class TrainingDecisionRequest(BaseModel):
    src_ip: str = Field(..., min_length=2, max_length=64)
    action: Literal["block", "allow", "skip"]
    apply_firewall: bool = False
    note: str = Field(default="", max_length=500)


# ----------------------------------------------------------------------
# Application factory
# ----------------------------------------------------------------------

def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_app(config: AppConfig | None = None) -> FastAPI:
    cfg = config or AppConfig.load()
    db = Database(cfg.db_path)
    rules = load_rules(cfg.rules_path)
    protected = ProtectedIPManager(
        db,
        protected_file=cfg.protected_ips_file,
        wazuh_client_keys_path=cfg.wazuh_client_keys_path,
        admin_ips=cfg.admin_ips,
    )
    protected.seed_defaults()
    firewall = FirewallController(
        protected,
        helper_path=cfg.fw_helper_path,
        use_sudo=cfg.use_sudo_for_fw_helper,
    )
    auth = AuthManager(
        db,
        session_ttl_hours=cfg.session_ttl_hours,
        rate_limit_max=cfg.login_rate_limit_max,
        rate_limit_window_seconds=cfg.login_rate_limit_window_seconds,
    )
    service = FridayService(cfg, db, rules, protected, firewall)

    stop_event = asyncio.Event()

    async def poll_loop() -> None:
        while not stop_event.is_set():
            try:
                await asyncio.to_thread(service.poll_live_alerts)
            except Exception as exc:
                logger.warning("Live alert poll error: %s", exc)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=cfg.poll_interval_seconds)
            except asyncio.TimeoutError:
                continue

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        stop_event.clear()
        task: asyncio.Task[None] | None = None
        if cfg.enable_live_reader:
            task = asyncio.create_task(poll_loop())
        try:
            yield
        finally:
            stop_event.set()
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            db.close()

    app = FastAPI(title="Friday", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.config = cfg
    app.state.db = db
    app.state.rules = rules
    app.state.protected = protected
    app.state.firewall = firewall
    app.state.auth = auth
    app.state.service = service

    # Security headers middleware
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        if cfg.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # Auth dependencies
    def require_session(request: Request) -> AuthenticatedSession:
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
        session = auth.get_session(raw_token)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )
        return session

    def require_csrf(
        request: Request,
        session: AuthenticatedSession = Depends(require_session),
    ) -> AuthenticatedSession:
        token = request.headers.get("X-CSRF-Token")
        if not auth.verify_csrf(session, token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token",
            )
        return session

    def require_admin(
        session: AuthenticatedSession = Depends(require_session),
    ) -> AuthenticatedSession:
        if session.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role required",
            )
        return session

    def require_admin_csrf(
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> AuthenticatedSession:
        if session.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role required",
            )
        return session

    # ------------------------------------------------------------------
    # Static frontend
    # ------------------------------------------------------------------
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "has_users": auth.has_users()}

    # ------------------------------------------------------------------
    # Authentication endpoints
    # ------------------------------------------------------------------
    @app.post("/api/auth/login")
    def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        remote_ip = _client_ip(request)
        user, err = auth.authenticate(payload.username, payload.password, remote_ip)
        if user is None:
            code = (
                status.HTTP_429_TOO_MANY_REQUESTS
                if "Too many" in err
                else status.HTTP_401_UNAUTHORIZED
            )
            raise HTTPException(status_code=code, detail=err)

        raw_token, csrf_token, expires_at = auth.create_session(int(user["id"]), remote_ip)
        db.add_audit(
            "login_success",
            actor_id=int(user["id"]),
            actor_username=str(user["username"]),
            target=str(user["username"]),
            remote_ip=remote_ip,
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            max_age=cfg.session_ttl_hours * 3600,
            path="/",
        )
        return {
            "user": {
                "id": int(user["id"]),
                "username": str(user["username"]),
                "role": str(user["role"]),
            },
            "csrf_token": csrf_token,
            "expires_at": expires_at,
        }

    @app.post("/api/auth/logout")
    def logout(
        request: Request,
        response: Response,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        auth.revoke_session(request.cookies.get(SESSION_COOKIE_NAME))
        db.add_audit(
            "logout",
            actor_id=session.user_id,
            actor_username=session.username,
            target=session.username,
            remote_ip=_client_ip(request),
        )
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"ok": True}

    @app.get("/api/auth/me")
    def me(session: AuthenticatedSession = Depends(require_session)) -> dict[str, Any]:
        return {
            "user": {
                "id": session.user_id,
                "username": session.username,
                "role": session.role,
            },
            "csrf_token": session.csrf_token,
            "expires_at": session.expires_at,
        }

    # ------------------------------------------------------------------
    # Dashboard & IP triage (Admin + Analyst)
    # ------------------------------------------------------------------
    @app.get("/api/overview")
    def overview(_session: AuthenticatedSession = Depends(require_session)) -> dict[str, Any]:
        data = service.get_overview_stats()
        data["rules"] = rules.to_summary_dict()
        data["settings"] = service.get_settings()
        return data

    @app.get("/api/ips")
    def list_ips(
        status_filter: str = Query(default="all", alias="status"),
        search: str = Query(default="", max_length=64),
        _session: AuthenticatedSession = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            items = service.list_ips(status=status_filter, search=search)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"items": items}

    @app.get("/api/ips/{src_ip}")
    def get_ip(
        src_ip: str,
        limit: int = Query(default=100, ge=1, le=500),
        _session: AuthenticatedSession = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            return service.get_ip_detail(src_ip, limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/ips/{src_ip}/block")
    def block_ip(
        src_ip: str,
        payload: DecisionRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            return service.decide_ip(
                src_ip,
                "block",
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
                note=payload.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/ips/{src_ip}/allow")
    def allow_ip(
        src_ip: str,
        payload: DecisionRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            return service.decide_ip(
                src_ip,
                "allow",
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
                note=payload.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ips/{src_ip}/unblock")
    def unblock_ip(
        src_ip: str,
        payload: DecisionRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            return service.unblock_ip(
                src_ip,
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
                note=payload.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/alerts/poll")
    def poll_now(
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        result = service.poll_live_alerts()
        db.add_audit(
            "manual_poll",
            actor_id=session.user_id,
            actor_username=session.username,
            target=str(cfg.alerts_path),
            details={"inserted": result["inserted"], "duplicates": result["duplicates"]},
            remote_ip=_client_ip(request),
        )
        return result

    # ------------------------------------------------------------------
    # Tickets (Admin + Analyst)
    # ------------------------------------------------------------------
    @app.get("/api/tickets")
    def list_tickets(
        status_filter: str = Query(default="all", alias="status"),
        _session: AuthenticatedSession = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            return {"items": service.list_tickets(status=status_filter)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/tickets/{ticket_id}/confirm")
    def confirm_ticket(
        ticket_id: int,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            ticket = service.confirm_ticket(
                ticket_id,
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
            )
            return {"ticket": ticket}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Dataset Replay & Interactive One-by-One Training (Admin + Analyst)
    # ------------------------------------------------------------------
    @app.get("/api/datasets/files")
    def dataset_files(_session: AuthenticatedSession = Depends(require_session)) -> dict[str, Any]:
        return {
            "datasets_dir": str(cfg.datasets_dir),
            "files": service.available_dataset_files(),
            "imported": service.list_imported_datasets(),
        }

    MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB

    @app.post("/api/datasets/upload")
    async def upload_dataset(
        request: Request,
        filename: str = Query(..., min_length=1, max_length=255),
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        import re as _re

        raw_name = Path(filename).name.strip()
        if not raw_name or "/" in filename or "\\" in filename or ".." in filename:
            raise HTTPException(status_code=400, detail="Invalid filename")
        suffix = Path(raw_name).suffix.lower()
        if suffix not in ALLOWED_DATASET_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported extension {suffix!r}. Allowed: .json, .jsonl, .log",
            )
        stem = _re.sub(r"[^a-zA-Z0-9._-]+", "_", Path(raw_name).stem).strip("._-") or "dataset"
        safe_name = f"{stem}{suffix}"

        ds_dir = cfg.datasets_dir.resolve()
        ds_dir.mkdir(parents=True, exist_ok=True)
        dest = (ds_dir / safe_name).resolve()
        if dest.parent != ds_dir:
            raise HTTPException(status_code=400, detail="Invalid destination path")

        tmp_path = ds_dir / f".upload_{safe_name}.tmp"
        total = 0
        try:
            with tmp_path.open("wb") as fh:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail="File exceeds 50 MB upload limit",
                        )
                    fh.write(chunk)
            if total == 0:
                raise HTTPException(status_code=400, detail="Uploaded file is empty")
            tmp_path.replace(dest)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        db.add_audit(
            "dataset_uploaded",
            actor_id=session.user_id,
            actor_username=session.username,
            target=safe_name,
            details={"size_bytes": total},
            remote_ip=_client_ip(request),
        )
        return {"filename": safe_name, "size_bytes": total}

    @app.post("/api/datasets/import")
    def import_dataset(
        payload: DatasetImportRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            return service.import_dataset_file(
                payload.filename,
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/datasets/{dataset_id}/queue")
    def get_dataset_queue(
        dataset_id: int,
        _session: AuthenticatedSession = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            return service.get_dataset_queue(dataset_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/datasets/{dataset_id}/decide")
    def decide_dataset_ip(
        dataset_id: int,
        payload: TrainingDecisionRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            return service.decide_training_item(
                dataset_id,
                payload.src_ip,
                payload.action,
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
                apply_firewall=payload.apply_firewall,
                note=payload.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/datasets/{dataset_id}/reset")
    def reset_dataset(
        dataset_id: int,
        request: Request,
        session: AuthenticatedSession = Depends(require_csrf),
    ) -> dict[str, Any]:
        try:
            return service.reset_dataset_queue(
                dataset_id,
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Admin-only endpoints
    # ------------------------------------------------------------------
    @app.get("/api/admin/settings")
    def admin_get_settings(_session: AuthenticatedSession = Depends(require_admin)) -> dict[str, Any]:
        return {"settings": service.get_settings(), "stats": service.get_overview_stats()}

    @app.put("/api/admin/settings")
    def admin_update_settings(
        payload: SettingsUpdateRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_admin_csrf),
    ) -> dict[str, Any]:
        try:
            updated = service.update_settings(
                payload.model_dump(exclude_none=True),
                actor_id=session.user_id,
                actor_username=session.username,
                remote_ip=_client_ip(request),
            )
            return {"settings": updated, "stats": service.get_overview_stats()}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/admin/protected-ips")
    def admin_list_protected(_session: AuthenticatedSession = Depends(require_admin)) -> dict[str, Any]:
        return {"items": protected.list_entries()}

    @app.post("/api/admin/protected-ips")
    def admin_add_protected(
        payload: ProtectedIPCreateRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_admin_csrf),
    ) -> dict[str, Any]:
        try:
            item = protected.add_entry(payload.entry, note=payload.note, source="manual")
            db.add_audit(
                "protected_ip_added",
                actor_id=session.user_id,
                actor_username=session.username,
                target=item["entry"],
                details={"note": payload.note},
                remote_ip=_client_ip(request),
            )
            return {"item": item}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/admin/protected-ips/{entry_id}")
    def admin_remove_protected(
        entry_id: int,
        request: Request,
        session: AuthenticatedSession = Depends(require_admin_csrf),
    ) -> dict[str, Any]:
        try:
            removed = protected.remove_entry(entry_id)
            db.add_audit(
                "protected_ip_removed",
                actor_id=session.user_id,
                actor_username=session.username,
                target=removed["entry"],
                remote_ip=_client_ip(request),
            )
            return {"removed": removed}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/admin/protected-ips/refresh")
    def admin_refresh_protected(
        request: Request,
        session: AuthenticatedSession = Depends(require_admin_csrf),
    ) -> dict[str, Any]:
        discovered = protected.refresh_system_entries()
        db.add_audit(
            "protected_ips_refreshed",
            actor_id=session.user_id,
            actor_username=session.username,
            target="system",
            details=discovered,
            remote_ip=_client_ip(request),
        )
        return {"discovered": discovered, "items": protected.list_entries()}

    @app.get("/api/admin/users")
    def admin_list_users(_session: AuthenticatedSession = Depends(require_admin)) -> dict[str, Any]:
        return {"items": auth.list_users()}

    @app.post("/api/admin/users")
    def admin_create_user(
        payload: UserCreateRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_admin_csrf),
    ) -> dict[str, Any]:
        try:
            user = auth.create_user(payload.username, payload.password, payload.role)
            db.add_audit(
                "user_created",
                actor_id=session.user_id,
                actor_username=session.username,
                target=user["username"],
                details={"role": user["role"]},
                remote_ip=_client_ip(request),
            )
            return {"user": user}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put("/api/admin/users/{user_id}")
    def admin_update_user(
        user_id: int,
        payload: UserUpdateRequest,
        request: Request,
        session: AuthenticatedSession = Depends(require_admin_csrf),
    ) -> dict[str, Any]:
        try:
            user = auth.update_user(
                user_id,
                role=payload.role,
                disabled=payload.disabled,
                new_password=payload.new_password,
            )
            db.add_audit(
                "user_updated",
                actor_id=session.user_id,
                actor_username=session.username,
                target=user["username"],
                details={
                    "role": payload.role,
                    "disabled": payload.disabled,
                    "password_reset": payload.new_password is not None,
                },
                remote_ip=_client_ip(request),
            )
            return {"user": user}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/admin/audit-log")
    def admin_audit_log(
        limit: int = Query(default=200, ge=1, le=1000),
        _session: AuthenticatedSession = Depends(require_admin),
    ) -> dict[str, Any]:
        return {"items": service.list_audit_log(limit=limit)}

    @app.get("/api/admin/benchmark")
    def admin_benchmark(_session: AuthenticatedSession = Depends(require_admin)) -> dict[str, Any]:
        from friday.benchmark import benchmark_database

        return benchmark_database(db, rules, service.get_settings())

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        if isinstance(exc, HTTPException):
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        logger.exception("Unhandled error: %s", exc)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    return app
