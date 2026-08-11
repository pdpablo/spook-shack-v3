from __future__ import annotations

import csv
from collections import Counter
import io
import json
import os
import re
import textwrap
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Annotated, cast
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import feedparser
import httpx
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, or_, select, text
from starlette.middleware.sessions import SessionMiddleware

from .db import Base, SessionLocal, engine
from .models import AnalystNote, ForecastItem, FutureTechBrief, IntelligenceItem, IngestionRun, ReportRun, Source, User
from .schemas import ForecastImportRequest, ItemCreate, LoginRequest, NoteCreate, SourceCreate, SourceDiscoveryRequest, UserRoleUpdate, VerdictUpdate
from spook_shack.service import REPORT_CADENCES, get_report_outline, get_report_run, list_report_runs
from spook_shack.intel import correlation_summary, ingest_source
from .security import DefaultCredentials, hash_password, new_token, verify_password

BASE_DIR = Path(os.getenv("SPOOK_SHACK_APP_ROOT", Path.cwd())).resolve()
TEMPLATES = Jinja2Templates(directory=str(BASE_DIR / "templates"))
STATIC_DIR = BASE_DIR / "static"
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY", "dev-only-change-me")
DEFAULT_ACCOUNTS = DefaultCredentials()

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)
    yield


app = FastAPI(title="Spook Shack", version="0.1.0", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=APP_SECRET_KEY, session_cookie="spookshack_session")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DbSession = Annotated[object, Depends(get_db)]


NAV_LINKS = [
    {"href": "/", "label": "Overview"},
    {"href": "/feed", "label": "Feed"},
    {"href": "/sources", "label": "Sources"},
    {"href": "/reports", "label": "Reports"},
    {"href": "/forecast", "label": "Forecast"},
    {"href": "/governance", "label": "Ops"},
]


def migrate_schema(db) -> None:
    columns = {row[1] for row in db.execute(text("PRAGMA table_info(sources)")).all()}
    if "feed_url" not in columns:
        db.execute(text("ALTER TABLE sources ADD COLUMN feed_url VARCHAR(512)"))
    if "crawl_delay_seconds" not in columns:
        db.execute(text("ALTER TABLE sources ADD COLUMN crawl_delay_seconds INTEGER NOT NULL DEFAULT 0"))
    brief_columns = {row[1] for row in db.execute(text("PRAGMA table_info(future_briefs)")).all()}
    if brief_columns and "existing_technology" not in brief_columns:
        db.execute(text("ALTER TABLE future_briefs ADD COLUMN existing_technology VARCHAR(256) NOT NULL DEFAULT ''"))
    if brief_columns and "raw_report_json" not in brief_columns:
        db.execute(text("ALTER TABLE future_briefs ADD COLUMN raw_report_json TEXT NOT NULL DEFAULT '{}'"))
    run_columns = {row[1] for row in db.execute(text("PRAGMA table_info(ingestion_runs)")).all()}
    if run_columns and "mode" not in run_columns:
        db.execute(text("ALTER TABLE ingestion_runs ADD COLUMN mode VARCHAR(32) NOT NULL DEFAULT 'manual'"))
    if run_columns and "requested_by" not in run_columns:
        db.execute(text("ALTER TABLE ingestion_runs ADD COLUMN requested_by VARCHAR(64) NOT NULL DEFAULT 'admin'"))


def seed_default_data(db):
    bind = db.get_bind()
    if bind is not None:
        Base.metadata.create_all(bind=bind)
    migrate_schema(db)
    if not db.execute(select(User).limit(1)).scalar_one_or_none():
        db.add(User(username=DEFAULT_ACCOUNTS.admin_username, password_hash=hash_password(DEFAULT_ACCOUNTS.admin_password), role="admin"))
        db.add(User(username=DEFAULT_ACCOUNTS.analyst_username, password_hash=hash_password(DEFAULT_ACCOUNTS.analyst_password), role="analyst"))
        db.commit()

    if not db.execute(select(Source).limit(1)).scalar_one_or_none():
        sources = [
            Source(name="ransomware.live", source_type="feed", url="https://ransomware.live", feed_url="https://ransomware.live/rss.xml", access_method="api", rate_limit_per_minute=30, crawl_delay_seconds=90, schedule="*/30 * * * *", policy_notes="Use public endpoints and obey rate limits."),
            Source(name="Telegram Leaks", source_type="messaging", url="https://telegram.org", access_method="approved_client", rate_limit_per_minute=20, crawl_delay_seconds=120, schedule="0 * * * *", policy_notes="Only ingest channels the operator is authorized to access."),
            Source(name="TweetFeed", source_type="social", url="https://tweetfeed.live", feed_url="https://tweetfeed.live/rss.xml", access_method="api", rate_limit_per_minute=15, crawl_delay_seconds=60, schedule="*/20 * * * *", policy_notes="Use official or permitted access methods only."),
            Source(name="PhishHunt", source_type="feed", url="https://phishunt.io", feed_url="https://phishunt.io/rss", access_method="api", rate_limit_per_minute=30, crawl_delay_seconds=90, schedule="*/15 * * * *", policy_notes="Respect feed terms and documented limits."),
            Source(name="HaveIBeenPwned", source_type="api", url="https://haveibeenpwned.com", access_method="api", rate_limit_per_minute=4, crawl_delay_seconds=0, schedule="0 */6 * * *", policy_notes="Use the official API and its rate limits."),
        ]
        db.add_all(sources)
        db.commit()

    if not db.execute(select(ForecastItem).limit(1)).scalar_one_or_none():
        db.add_all([
            ForecastItem(
                title="Agentic desktop workflows",
                technology_class="automation",
                related_technology="RPA and browser automation",
                attack_surface="Token theft, prompt injection, plugin abuse, and insecure local automation.",
                threat_use="Threat actors could use agentic workflows to accelerate phishing, persistence, and data theft.",
                confidence=72,
            ),
            ForecastItem(
                title="Private on-device LLM orchestration",
                technology_class="ai-inference",
                related_technology="local ML runtimes and device management tools",
                attack_surface="Model supply chain compromise, unsafe plugin loading, and local secret exposure.",
                threat_use="Adversaries may target orchestration layers to extract prompts, secrets, and workspace data.",
                confidence=68,
            ),
        ])
        db.commit()

    if not db.execute(select(FutureTechBrief).limit(1)).scalar_one_or_none():
        db.add(
            FutureTechBrief(
                title="Post-quantum migration attack-surface forecast",
                classification="emerging-technology",
                related_technology="Hybrid X25519 / ML-KEM deployments",
                existing_technology="PKI, TLS termination, and software supply-chain tooling",
                attack_vectors_json=json.dumps([
                    "Downgrade attacks on hybrid negotiation",
                    "Implementation confusion during gradual rollout",
                    "Supply-chain replacement of crypto libraries",
                ]),
                threat_actor_use_json=json.dumps([
                    "Phish operations that force fallback behavior",
                    "Targeting long-lived secrets during transition windows",
                ]),
                source_notes_json=json.dumps([
                    "Track new PQ migration papers and implementation notes.",
                    "Annotate Hermes-agent reports with the nearest existing stack.",
                ]),
                summary="Prototype forecast to demonstrate the future-tech dashboard and the Hermes-agent report import flow.",
                raw_report_json=json.dumps({"source": "seed", "style": "seed"}),
                confidence=72,
            )
        )
        db.commit()

    if not db.execute(select(IntelligenceItem).limit(1)).scalar_one_or_none():
        seed_items(db)


def seed_items(db) -> None:
    sources = {source.name: source for source in db.execute(select(Source)).scalars().all()}
    seeds = [
        ("ransomware.live", "ALPHV leak post", "Leak activity suggests renewed pressure on victim infrastructure.", "domain", "example-victim[.]com", 84, "unknown"),
        ("Telegram Leaks", "Credential dump mention", "A channel post references fresh credential bundles and access resale.", "email", "admin@example.com", 78, "unknown"),
        ("TweetFeed", "Threat actor chatter", "Public chatter mentions lateral movement tooling and cloud abuse.", "keyword", "cloud abuse", 62, "unknown"),
        ("PhishHunt", "New phishing lure", "A lure impersonates software updates and uses credential harvesting.", "url", "hxxps://update-example[.]com", 91, "true_positive"),
        ("HaveIBeenPwned", "Breach exposure notice", "Breach exposure confirmed for a monitored address set.", "email", "user@example.com", 88, "false_positive"),
    ]
    for source_name, title, summary, observable_type, observable_value, confidence, verdict in seeds:
        source = sources.get(source_name)
        if not source:
            continue
        db.add(
            IntelligenceItem(
                source_id=source.id,
                title=title,
                summary=summary,
                observable_type=observable_type,
                observable_value=observable_value,
                confidence=confidence,
                verdict=verdict,
                raw_excerpt=summary,
            )
        )
    db.commit()


def current_user(request: Request, db):
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return db.get(User, user_id)


def require_user(request: Request, db):
    user = current_user(request, db)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    return user


def require_admin(user: User) -> None:
    if user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "spook-shack"}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return TEMPLATES.TemplateResponse(
        request,
        "login.html",
        {
            "admin_username": DEFAULT_ACCOUNTS.admin_username,
            "analyst_username": DEFAULT_ACCOUNTS.analyst_username,
        },
    )


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db=Depends(get_db)):
    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if not user or not verify_password(password, user.password_hash):
        return TEMPLATES.TemplateResponse(
            request,
            "login.html",
            {
                "error": "Invalid username or password.",
                "admin_username": DEFAULT_ACCOUNTS.admin_username,
                "analyst_username": DEFAULT_ACCOUNTS.analyst_username,
            },
            status_code=401,
        )
    request.session["user_id"] = user.id
    request.session["username"] = user.username
    request.session["role"] = user.role
    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    return response


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    q: str | None = None,
    verdict: str | None = None,
    source_id: int | None = None,
    sort: str = "newest",
    db=Depends(get_db),
):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    source_stats = db.execute(
        select(Source, func.count(IntelligenceItem.id))
        .outerjoin(IntelligenceItem, IntelligenceItem.source_id == Source.id)
        .group_by(Source.id)
        .order_by(Source.name)
    ).all()

    item_stmt = select(IntelligenceItem, Source.name).join(Source, Source.id == IntelligenceItem.source_id)
    search_term = (q or "").strip()
    if search_term:
        pattern = f"%{search_term}%"
        item_stmt = item_stmt.where(
            or_(
                IntelligenceItem.title.ilike(pattern),
                IntelligenceItem.summary.ilike(pattern),
                IntelligenceItem.observable_value.ilike(pattern),
                Source.name.ilike(pattern),
            )
        )
    if verdict in {"unknown", "true_positive", "false_positive"}:
        item_stmt = item_stmt.where(IntelligenceItem.verdict == verdict)
    if source_id is not None:
        item_stmt = item_stmt.where(IntelligenceItem.source_id == source_id)

    sort_options = {
        "newest": IntelligenceItem.created_at.desc(),
        "oldest": IntelligenceItem.created_at.asc(),
        "highest_confidence": IntelligenceItem.confidence.desc(),
        "lowest_confidence": IntelligenceItem.confidence.asc(),
    }
    item_stmt = item_stmt.order_by(sort_options.get(sort, IntelligenceItem.created_at.desc()))

    total_items = db.execute(select(func.count(IntelligenceItem.id))).scalar_one()
    filtered_item_count = db.execute(select(func.count()).select_from(item_stmt.subquery())).scalar_one()
    items = db.execute(item_stmt.limit(20)).all()
    forecasts = db.execute(select(ForecastItem).order_by(ForecastItem.created_at.desc())).scalars().all()
    summary = dashboard_summary_data(db)
    recent_ingestions = db.execute(
        select(IngestionRun, Source.name)
        .join(Source, Source.id == IngestionRun.source_id)
        .order_by(IngestionRun.created_at.desc())
        .limit(5)
    ).all()
    queue_counts = dict(
        db.execute(
            select(IngestionRun.status, func.count(IngestionRun.id))
            .group_by(IngestionRun.status)
        ).all()
    )

    rendered_items = []
    visible_confidence_total = 0
    for item, source_name in items:
        note_rows = db.execute(
            select(AnalystNote, User.username)
            .join(User, User.id == AnalystNote.author_id)
            .where(AnalystNote.item_id == item.id)
            .order_by(AnalystNote.created_at.desc())
        ).all()
        rendered_items.append((item, source_name, note_rows))
        visible_confidence_total += item.confidence

    dashboard_filters = {
        "q": search_term,
        "verdict": verdict if verdict in {"unknown", "true_positive", "false_positive"} else "",
        "source_id": source_id or "",
        "sort": sort if sort in sort_options else "newest",
    }
    visible_item_count = len(rendered_items)
    visible_average_confidence = round(visible_confidence_total / visible_item_count) if visible_item_count else 0

    return TEMPLATES.TemplateResponse(
        request,
        "overview.html",
        _page_context(
            request,
            title="Spook Shack · Overview",
            active_page="overview",
            user=user,
            sources=sources,
            source_stats=source_stats,
            items=rendered_items,
            forecasts=forecasts,
            summary=summary,
            queue_counts=queue_counts,
            recent_ingestions=recent_ingestions,
            total_item_count=total_items,
            filtered_item_count=filtered_item_count,
            visible_item_count=visible_item_count,
            visible_average_confidence=visible_average_confidence,
            filters=dashboard_filters,
        ),
    )


@app.get("/export")
def dashboard_export(
    request: Request,
    format: str = "csv",
    q: str | None = None,
    verdict: str | None = None,
    source_id: int | None = None,
    sort: str = "newest",
    db=Depends(get_db),
):
    user = require_user(request, db)
    filters = {
        "q": q or "",
        "verdict": verdict or "",
        "source_id": str(source_id or ""),
        "sort": sort or "newest",
    }
    rows = _dashboard_item_records(db, q=q, verdict=verdict, source_id=source_id, sort=sort)
    fmt = (format or "csv").strip().lower()
    if fmt in {"csv", "summary"}:
        body = _dashboard_csv_download(rows)
        media_type = "text/csv; charset=utf-8"
        suffix = "csv"
    elif fmt == "stix":
        body = json.dumps(_dashboard_stix_bundle(rows, filters), indent=2, sort_keys=True, default=str).encode("utf-8")
        media_type = "application/json"
        suffix = "stix.json"
    elif fmt == "taxii":
        body = json.dumps(_dashboard_taxii_package(rows, filters), indent=2, sort_keys=True, default=str).encode("utf-8")
        media_type = "application/json"
        suffix = "taxii.json"
    else:
        raise HTTPException(status_code=400, detail="format must be csv, summary, stix, or taxii")
    filename = f"dashboard-export-{suffix}"
    return Response(content=body, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _render_stix_import_page(
    request: Request,
    user: User,
    *,
    preview_result: dict[str, object] | None = None,
    preview_error: str | None = None,
    import_result: dict[str, object] | None = None,
    import_error: str | None = None,
    package_text: str = "",
    import_source_name: str = "",
    import_mode: str = "Upload a file or paste JSON",
):
    return TEMPLATES.TemplateResponse(
        request,
        "stix_import.html",
        _page_context(
            request,
            title="STIX/TAXII import · Spook Shack",
            active_page="imports",
            user=user,
            preview_result=preview_result,
            preview_error=preview_error,
            import_result=import_result,
            import_error=import_error,
            package_text=package_text,
            import_source_name=import_source_name,
            import_mode=import_mode,
        ),
    )


@app.get("/stix/import", response_class=HTMLResponse)
def stix_import_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    return _render_stix_import_page(request, user)


@app.post("/stix/import/preview", response_class=HTMLResponse)
async def stix_import_preview(
    request: Request,
    raw_package_text: str = Form(""),
    package_file: UploadFile | None = File(None),
    db=Depends(get_db),
):
    user = require_user(request, db)
    require_admin(user)
    package_bytes = await package_file.read() if package_file and package_file.filename else None
    package_text, upload_name = _stix_package_submission_text(raw_package_text, package_file, package_bytes)
    if not package_text.strip():
        return _render_stix_import_page(
            request,
            user,
            preview_error="Provide a STIX bundle or TAXII package JSON",
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    try:
        payload = json.loads(package_text)
        preview_result = _stix_package_preview(db, payload)
    except json.JSONDecodeError as exc:
        return _render_stix_import_page(
            request,
            user,
            preview_error=f"Invalid STIX/TAXII JSON: {exc}",
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    except HTTPException as exc:
        if exc.status_code != 400:
            raise
        return _render_stix_import_page(
            request,
            user,
            preview_error=str(exc.detail),
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    import_mode = "TAXII package" if isinstance(payload.get("bundle"), dict) else "STIX bundle"
    return _render_stix_import_page(
        request,
        user,
        preview_result=preview_result,
        package_text=package_text,
        import_source_name=upload_name or "pasted JSON",
        import_mode=import_mode,
    )


@app.post("/stix/import/form", response_class=HTMLResponse)
async def stix_import_form(
    request: Request,
    raw_package_text: str = Form(""),
    package_file: UploadFile | None = File(None),
    merge_existing_item_id: int | None = Form(None),
    merge_object_id: str | None = Form(None),
    db=Depends(get_db),
):
    user = require_user(request, db)
    require_admin(user)
    package_bytes = await package_file.read() if package_file and package_file.filename else None
    package_text, upload_name = _stix_package_submission_text(raw_package_text, package_file, package_bytes)
    if not package_text.strip():
        return _render_stix_import_page(
            request,
            user,
            preview_error="Provide a STIX bundle or TAXII package JSON",
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    try:
        payload = json.loads(package_text)
        preview_result = _stix_package_preview(db, payload)
    except json.JSONDecodeError as exc:
        return _render_stix_import_page(
            request,
            user,
            preview_error=f"Invalid STIX/TAXII JSON: {exc}",
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    except HTTPException as exc:
        if exc.status_code != 400:
            raise
        return _render_stix_import_page(
            request,
            user,
            preview_error=str(exc.detail),
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    summary = cast(dict[str, object], preview_result.get("summary") or {})
    importable_item_count = int(str(summary.get("importable_item_count", 0) or 0))
    if importable_item_count == 0:
        issues = cast(list[str], preview_result.get("issues") or [])
        rejection = "; ".join(issues) if issues else "Package rejected"
        return _render_stix_import_page(
            request,
            user,
            preview_result=preview_result,
            preview_error=f"Package rejected: {rejection}",
            package_text=package_text,
            import_source_name=upload_name or "pasted JSON",
        )
    merge_targets: dict[str, int] = {}
    selected_merge_object_id = merge_object_id.strip() if merge_object_id else ""
    if merge_existing_item_id is not None or selected_merge_object_id:
        if merge_existing_item_id is None or not selected_merge_object_id:
            return _render_stix_import_page(
                request,
                user,
                preview_result=preview_result,
                preview_error="Select both a merge suggestion and an existing item before merging.",
                package_text=package_text,
                import_source_name=upload_name or "pasted JSON",
            )
        merge_suggestions = cast(list[dict[str, object]], preview_result.get("merge_suggestions") or [])
        merge_match = next(
            (
                suggestion
                for suggestion in merge_suggestions
                if str(suggestion.get("incoming_object_id") or "") == selected_merge_object_id
                and int(str(suggestion.get("existing_id") or 0)) == merge_existing_item_id
            ),
            None,
        )
        if merge_match is None:
            return _render_stix_import_page(
                request,
                user,
                preview_result=preview_result,
                preview_error="The selected merge suggestion is no longer available. Refresh the preview and try again.",
                package_text=package_text,
                import_source_name=upload_name or "pasted JSON",
            )
        merge_targets[selected_merge_object_id] = merge_existing_item_id
    result = _import_stix_package(db, payload, created_by_user_id=user.id, merge_targets=merge_targets or None)
    import_mode = "TAXII package" if isinstance(payload.get("bundle"), dict) else "STIX bundle"
    return _render_stix_import_page(
        request,
        user,
        preview_result=preview_result,
        import_result=result,
        package_text=package_text,
        import_source_name=upload_name or "pasted JSON",
        import_mode=import_mode,
    )


@app.post("/stix/import")
def stix_import(request: Request, payload: dict[str, object], db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    return _import_stix_package(db, payload, created_by_user_id=user.id)


@app.get("/api/me")
def api_me(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {"username": user.username, "role": user.role}


@app.get("/api/dashboard/summary")
def api_summary(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return dashboard_summary_data(db)


@app.get("/api/sources")
def api_sources(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return [
        {
            "id": source.id,
            "name": source.name,
            "source_type": source.source_type,
            "url": source.url,
            "feed_url": source.feed_url,
            "access_method": source.access_method,
            "rate_limit_per_minute": source.rate_limit_per_minute,
            "crawl_delay_seconds": source.crawl_delay_seconds,
            "schedule": source.schedule,
            "enabled": source.enabled,
            "last_sync_at": source.last_sync_at,
        }
        for source in db.execute(select(Source).order_by(Source.name)).scalars().all()
    ]


@app.post("/api/sources")
def api_create_source(request: Request, payload: SourceCreate, db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    source = Source(
        name=payload.name,
        source_type=payload.source_type,
        url=payload.url,
        feed_url=payload.feed_url,
        access_method=payload.access_method,
        rate_limit_per_minute=payload.rate_limit_per_minute,
        crawl_delay_seconds=payload.crawl_delay_seconds,
        schedule=payload.schedule,
        policy_notes=payload.policy_notes,
        enabled=payload.enabled,
    )
    db.add(source)
    db.commit()
    return {"id": source.id, "name": source.name}


@app.post("/sources")
def create_source_form(
    request: Request,
    name: str = Form(...),
    source_type: str = Form("feed"),
    url: str | None = Form(None),
    feed_url: str | None = Form(None),
    access_method: str = Form("api"),
    rate_limit_per_minute: int = Form(60),
    crawl_delay_seconds: int = Form(0),
    schedule: str = Form("*/30 * * * *"),
    policy_notes: str = Form("Comply with source AUP and rate limits."),
    enabled: bool = Form(True),
    db=Depends(get_db),
):
    user = require_user(request, db)
    require_admin(user)
    source = Source(
        name=name,
        source_type=source_type,
        url=url,
        feed_url=feed_url,
        access_method=access_method,
        rate_limit_per_minute=rate_limit_per_minute,
        crawl_delay_seconds=crawl_delay_seconds,
        schedule=schedule,
        policy_notes=policy_notes,
        enabled=enabled,
    )
    db.add(source)
    db.commit()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/api/items")
def api_create_item(request: Request, payload: ItemCreate, db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    source = db.get(Source, payload.source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    item = IntelligenceItem(
        source_id=payload.source_id,
        title=payload.title,
        summary=payload.summary,
        observable_type=payload.observable_type,
        observable_value=payload.observable_value,
        confidence=payload.confidence,
        raw_excerpt=payload.raw_excerpt or payload.summary,
    )
    db.add(item)
    db.commit()
    return {"id": item.id, "title": item.title}


@app.post("/api/items/{item_id}/notes")
def api_add_note(request: Request, item_id: int, payload: NoteCreate, db=Depends(get_db)):
    user = require_user(request, db)
    item = db.get(IntelligenceItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    note = AnalystNote(item_id=item.id, author_id=user.id, note=payload.note)
    db.add(note)
    db.commit()
    return {"id": note.id, "item_id": item.id}


@app.post("/items/{item_id}/notes")
def add_note_form(
    request: Request,
    item_id: int,
    note: str = Form(...),
    db=Depends(get_db),
):
    user = require_user(request, db)
    item = db.get(IntelligenceItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    db.add(AnalystNote(item_id=item.id, author_id=user.id, note=note))
    db.commit()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/api/items/{item_id}/verdict")
def api_update_verdict(request: Request, item_id: int, payload: VerdictUpdate, db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    item = db.get(IntelligenceItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    item.verdict = payload.verdict
    db.add(item)
    db.commit()
    return {"id": item.id, "verdict": item.verdict}


@app.post("/items/{item_id}/verdict")
def update_verdict_form(
    request: Request,
    item_id: int,
    verdict: str = Form(...),
    db=Depends(get_db),
):
    user = require_user(request, db)
    require_admin(user)
    item = db.get(IntelligenceItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    item.verdict = verdict
    db.add(item)
    db.commit()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/items/{item_id}", response_class=HTMLResponse)
def item_detail_page(request: Request, item_id: int, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    item_row = db.execute(
        select(IntelligenceItem, Source.name)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .where(IntelligenceItem.id == item_id)
    ).first()
    if not item_row:
        raise HTTPException(status_code=404, detail="Item not found")
    item, source_name = item_row
    notes = db.execute(
        select(AnalystNote, User.username)
        .join(User, User.id == AnalystNote.author_id)
        .where(AnalystNote.item_id == item_id)
        .order_by(AnalystNote.created_at.desc())
    ).all()
    related_items = db.execute(
        select(IntelligenceItem, Source.name)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .where(IntelligenceItem.source_id == item.source_id, IntelligenceItem.id != item.id)
        .order_by(IntelligenceItem.created_at.desc())
        .limit(8)
    ).all()
    return TEMPLATES.TemplateResponse(
        request,
        "item_detail.html",
        _page_context(
            request,
            title=f"{item.title} · Spook Shack",
            active_page="correlation",
            user=user,
            item=item,
            source_name=source_name,
            notes=notes,
            related_items=related_items,
        ),
    )


@app.post("/api/bootstrap")
def api_bootstrap(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    seed_default_data(db)
    return {"ok": True}


@app.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    runs = db.execute(
        select(AnalystNote, IntelligenceItem, Source, User.username)
        .join(IntelligenceItem, IntelligenceItem.id == AnalystNote.item_id)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .join(User, User.id == AnalystNote.author_id)
        .order_by(AnalystNote.created_at.desc())
    ).all()
    return TEMPLATES.TemplateResponse(
        request,
        "sources.html",
        _page_context(
            request,
            title="Sources · Spook Shack",
            active_page="sources",
            user=user,
            sources=sources,
            recent_notes=runs[:10],
            source_discovery=None,
        ),
    )


@app.get("/sources/new", response_class=HTMLResponse)
def sources_new_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    return TEMPLATES.TemplateResponse(
        request,
        "sources_new.html",
        _page_context(
            request,
            title="Add Source · Spook Shack",
            active_page="sources",
            user=user,
        ),
    )


@app.post("/sources/discover")
def discover_sources_form(request: Request, url: str = Form(...), db=Depends(get_db)):
    user = require_user(request, db)
    if user.role not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Not allowed")
    discovery = discover_source_candidates(url)
    sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    return TEMPLATES.TemplateResponse(
        request,
        "sources.html",
        _page_context(
            request,
            title="Sources · Spook Shack",
            active_page="sources",
            user=user,
            sources=sources,
            recent_notes=[],
            source_discovery=discovery,
        ),
    )


@app.get("/discover", response_class=HTMLResponse)
def discover_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return TEMPLATES.TemplateResponse(
        request,
        "discover.html",
        _page_context(
            request,
            title="Discover · Spook Shack",
            active_page="discover",
            user=user,
            discovery=None,
        ),
    )


@app.post("/discover")
def discover_page_submit(request: Request, url: str = Form(...), db=Depends(get_db)):
    user = require_user(request, db)
    if user.role not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Not allowed")
    discovery = discover_source_candidates(url)
    return TEMPLATES.TemplateResponse(
        request,
        "discover.html",
        _page_context(
            request,
            title="Discover · Spook Shack",
            active_page="discover",
            user=user,
            discovery=discovery,
        ),
    )


@app.post("/sources/{source_id}/ingest")
def ingest_source_route(request: Request, source_id: int, db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    source = db.get(Source, source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    result = ingest_source(db, source.name, actor_role=user.role)
    return RedirectResponse(url=f"/sources?ingested={result['run_id']}", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/sources/{source_id}/ingest", response_class=HTMLResponse)
def source_ingest_page(request: Request, source_id: int, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    source = db.get(Source, source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    return TEMPLATES.TemplateResponse(
        request,
        "source_ingest.html",
        _page_context(
            request,
            title=f"Ingest {source.name} · Spook Shack",
            active_page="sources",
            user=user,
            source=source,
        ),
    )


@app.get("/sources/{source_id}", response_class=HTMLResponse)
def source_detail_page(
    request: Request,
    source_id: int,
    q: str | None = None,
    verdict: str | None = None,
    observable_type: str | None = None,
    start_at: str | None = None,
    end_at: str | None = None,
    sort: str = "newest",
    db=Depends(get_db),
):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    source = db.get(Source, source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    filters = {
        "q": q or "",
        "verdict": verdict or "",
        "observable_type": observable_type or "",
        "start_at": start_at or "",
        "end_at": end_at or "",
        "sort": sort or "newest",
    }
    rendered_items = _source_item_records(db, source_id=source.id, **filters)
    visible_confidence_total = sum(item.confidence for item, _, _ in rendered_items)
    visible_item_count = len(rendered_items)
    runs_stmt = select(IngestionRun).where(IngestionRun.source_id == source.id)
    start_bound = _parse_filter_datetime(start_at)
    end_bound = _parse_filter_datetime(end_at, end=True)
    if start_bound is not None:
        runs_stmt = runs_stmt.where(IngestionRun.created_at >= start_bound)
    if end_bound is not None:
        runs_stmt = runs_stmt.where(IngestionRun.created_at <= end_bound)
    runs = db.execute(runs_stmt.order_by(IngestionRun.created_at.desc()).limit(10)).scalars().all()
    notes_stmt = (
        select(AnalystNote, User.username, IntelligenceItem.title)
        .join(IntelligenceItem, IntelligenceItem.id == AnalystNote.item_id)
        .join(User, User.id == AnalystNote.author_id)
        .where(IntelligenceItem.source_id == source.id)
    )
    if start_bound is not None:
        notes_stmt = notes_stmt.where(AnalystNote.created_at >= start_bound)
    if end_bound is not None:
        notes_stmt = notes_stmt.where(AnalystNote.created_at <= end_bound)
    if (q or "").strip():
        pattern = f"%{(q or '').strip()}%"
        notes_stmt = notes_stmt.where(or_(AnalystNote.note.ilike(pattern), IntelligenceItem.title.ilike(pattern), User.username.ilike(pattern)))
    notes = db.execute(notes_stmt.order_by(AnalystNote.created_at.desc()).limit(10)).all()
    stats = _source_dashboard_stats(db, source.id, filters=filters)
    return TEMPLATES.TemplateResponse(
        request,
        "source_detail.html",
        _page_context(
            request,
            title=f"{source.name} · Spook Shack",
            active_page="sources",
            user=user,
            source=source,
            runs=runs,
            items=rendered_items,
            notes=notes,
            filters=filters,
            stats=stats,
            visible_item_count=visible_item_count,
            visible_average_confidence=round(visible_confidence_total / visible_item_count) if visible_item_count else 0,
            source_stats=db.execute(
                select(Source, func.count(IntelligenceItem.id))
                .outerjoin(IntelligenceItem, IntelligenceItem.source_id == Source.id)
                .where(Source.id == source.id)
                .group_by(Source.id)
            ).all(),
        ),
    )


@app.get("/sources/{source_id}/export")
def source_export(
    request: Request,
    source_id: int,
    format: str = "csv",
    q: str | None = None,
    verdict: str | None = None,
    observable_type: str | None = None,
    start_at: str | None = None,
    end_at: str | None = None,
    sort: str = "newest",
    db=Depends(get_db),
):
    user = require_user(request, db)
    source = db.get(Source, source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    filters = {
        "q": q or "",
        "verdict": verdict or "",
        "observable_type": observable_type or "",
        "start_at": start_at or "",
        "end_at": end_at or "",
        "sort": sort or "newest",
    }
    rows = _source_item_records(db, source_id=source.id, **filters)
    fmt = (format or "csv").strip().lower()
    if fmt in {"csv", "summary"}:
        body = _csv_download(rows, source.name)
        media_type = "text/csv; charset=utf-8"
        suffix = "csv"
    elif fmt == "stix":
        body = json.dumps(_source_stix_bundle(source, rows), indent=2, sort_keys=True, default=str).encode("utf-8")
        media_type = "application/json"
        suffix = "stix.json"
    elif fmt == "taxii":
        body = json.dumps(_source_taxii_package(source, rows, filters), indent=2, sort_keys=True, default=str).encode("utf-8")
        media_type = "application/json"
        suffix = "taxii.json"
    else:
        raise HTTPException(status_code=400, detail="format must be csv, summary, stix, or taxii")
    filename = f"{source.name.lower().replace(' ', '-')}-{suffix}"
    return Response(content=body, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/ingestions", response_class=HTMLResponse)
def ingestions_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    runs = db.execute(select(IngestionRun, Source.name).join(Source, Source.id == IngestionRun.source_id).order_by(IngestionRun.created_at.desc())).all()
    sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    return TEMPLATES.TemplateResponse(
        request,
        "ingestions.html",
        _page_context(
            request,
            title="Ingestions · Spook Shack",
            active_page="ingestions",
            user=user,
            runs=runs,
            sources=sources,
        ),
    )


@app.get("/ingestions/new", response_class=HTMLResponse)
def ingestions_new_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    return TEMPLATES.TemplateResponse(
        request,
        "ingestions_new.html",
        _page_context(
            request,
            title="Queue Ingest · Spook Shack",
            active_page="ingestions",
            user=user,
            sources=sources,
        ),
    )


@app.post("/ingestions/queue")
def queue_ingestion(request: Request, source_id: int = Form(...), reason: str = Form(""), db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    source = db.get(Source, source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    run = IngestionRun(source_id=source.id, status="queued", mode="manual", reason=reason or None, requested_by=user.username)
    db.add(run)
    db.commit()
    return RedirectResponse(url="/ingestions", status_code=status.HTTP_303_SEE_OTHER)


def _feed_workspace_data(db):
    notes = db.execute(
        select(AnalystNote, IntelligenceItem.title, Source.name, User.username)
        .join(IntelligenceItem, IntelligenceItem.id == AnalystNote.item_id)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .join(User, User.id == AnalystNote.author_id)
        .order_by(AnalystNote.created_at.desc())
    ).all()
    recent_items = db.execute(
        select(IntelligenceItem, Source.name)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .order_by(IntelligenceItem.created_at.desc())
        .limit(8)
    ).all()
    return notes, recent_items


@app.get("/notes", response_class=HTMLResponse)
def notes_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    notes, recent_items = _feed_workspace_data(db)
    return TEMPLATES.TemplateResponse(
        request,
        "notes.html",
        _page_context(
            request,
            title="Notes · Spook Shack",
            active_page="notes",
            user=user,
            notes=notes,
            recent_items=recent_items,
        ),
    )


@app.get("/feed", response_class=HTMLResponse)
def feed_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    notes, recent_items = _feed_workspace_data(db)
    return TEMPLATES.TemplateResponse(
        request,
        "feed.html",
        _page_context(
            request,
            title="Feed · Spook Shack",
            active_page="feed",
            user=user,
            notes=notes,
            recent_items=recent_items,
        ),
    )


@app.get("/correlation", response_class=HTMLResponse)
def correlation_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    items = db.execute(
        select(IntelligenceItem, Source.name)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .order_by(IntelligenceItem.created_at.desc())
    ).all()
    notes = db.execute(
        select(AnalystNote, User.username, IntelligenceItem.title)
        .join(User, User.id == AnalystNote.author_id)
        .join(IntelligenceItem, IntelligenceItem.id == AnalystNote.item_id)
        .order_by(AnalystNote.created_at.desc())
    ).all()
    return TEMPLATES.TemplateResponse(
        request,
        "correlation.html",
        _page_context(
            request,
            title="Correlation · Spook Shack",
            active_page="correlation",
            user=user,
            items=items,
            notes=notes,
            source_stats=db.execute(
                select(Source, func.count(IntelligenceItem.id))
                .outerjoin(IntelligenceItem, IntelligenceItem.source_id == Source.id)
                .group_by(Source.id)
                .order_by(Source.name)
            ).all(),
            summary=dashboard_summary_data(db),
            correlation=correlation_summary(db.connection().connection),
        ),
    )


@app.get("/correlation/cluster", response_class=HTMLResponse)
def correlation_cluster_detail(request: Request, cluster_type: str, cluster_value: str, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    cluster_key = f"{cluster_type}:{cluster_value}"
    cluster = db.execute(
        text("SELECT * FROM correlation_clusters WHERE cluster_key = :cluster_key"),
        {"cluster_key": cluster_key},
    ).mappings().one_or_none()
    if cluster is None:
        raise HTTPException(status_code=404, detail="Cluster not found")
    observations = db.execute(
        text(
            "SELECT * FROM correlation_observations WHERE cluster_key = :cluster_key ORDER BY created_at DESC LIMIT 25"
        ),
        {"cluster_key": cluster_key},
    ).mappings().all()
    links = db.execute(
        text(
            "SELECT * FROM correlation_links WHERE left_cluster_key = :cluster_key OR right_cluster_key = :cluster_key ORDER BY created_at DESC LIMIT 25"
        ),
        {"cluster_key": cluster_key},
    ).mappings().all()
    related_clusters = db.execute(
        text(
            "SELECT cluster_key, cluster_type, cluster_value, source_count, observation_count, score FROM correlation_clusters WHERE cluster_key IN (SELECT left_cluster_key FROM correlation_links WHERE right_cluster_key = :cluster_key UNION SELECT right_cluster_key FROM correlation_links WHERE left_cluster_key = :cluster_key) ORDER BY source_count DESC, observation_count DESC LIMIT 12"
        ),
        {"cluster_key": cluster_key},
    ).mappings().all()
    return TEMPLATES.TemplateResponse(
        request,
        "correlation_detail.html",
        _page_context(
            request,
            title=f"{cluster_type}:{cluster_value} · Correlation",
            active_page="correlation",
            user=user,
            cluster=cluster,
            observations=observations,
            links=links,
            related_clusters=related_clusters,
        ),
    )


@app.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    reports = db.execute(select(ForecastItem).order_by(ForecastItem.created_at.desc())).scalars().all()
    report_runs = db.execute(
        text("SELECT * FROM report_runs ORDER BY created_at DESC LIMIT :limit"),
        {"limit": 10},
    ).mappings().all()
    return TEMPLATES.TemplateResponse(
        request,
        "reports.html",
        _page_context(
            request,
            title="Reports · Spook Shack",
            active_page="reports",
            user=user,
            report_runs=report_runs,
            report_outline=get_report_outline(),
            forecasts=reports,
            summary=dashboard_summary_data(db),
            report_generation=_app_report_generation_status(db),
        ),
    )


@app.get("/reports/new", response_class=HTMLResponse)
def reports_new_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    return TEMPLATES.TemplateResponse(
        request,
        "reports_new.html",
        _page_context(
            request,
            title="Build Report · Spook Shack",
            active_page="reports",
            user=user,
            report_outline=get_report_outline(),
        ),
    )


@app.get("/reports/{report_id}", response_class=HTMLResponse)
def report_detail_page(request: Request, report_id: str, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    report = db.execute(
        text("SELECT * FROM report_runs WHERE id = :report_id"),
        {"report_id": report_id},
    ).mappings().one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return TEMPLATES.TemplateResponse(
        request,
        "report_detail.html",
        _page_context(
            request,
            title=f"{report['title']} · Spook Shack",
            active_page="reports",
            user=user,
            report=report,
            outline=get_report_outline(),
        ),
    )


@app.get("/reports/{report_id}/download")
def download_report(request: Request, report_id: str, format: str = "pdf", db=Depends(get_db)):
    user = require_user(request, db)
    report = db.execute(
        text("SELECT * FROM report_runs WHERE id = :report_id"),
        {"report_id": report_id},
    ).mappings().one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    body, media_type, filename = _report_download(report, format)
    return Response(content=body, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.post("/reports/draft")
def draft_report(request: Request, cadence: str = Form("weekly"), db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    report = _app_create_report_draft(db, cadence, created_by=user.username)
    return RedirectResponse(url=f"/reports?draft={report['id']}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/reports/generate-due")
def generate_due_reports_route(request: Request, db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    generated = _app_generate_due_reports(db, created_by=user.username)
    if not generated:
        return RedirectResponse(url="/reports?generated=0", status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse(url=f"/reports?generated={len(generated)}", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/forecast", response_class=HTMLResponse)
def forecast_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    forecast_cards = db.execute(select(ForecastItem).order_by(ForecastItem.created_at.desc())).scalars().all()
    briefs = db.execute(select(FutureTechBrief).order_by(FutureTechBrief.created_at.desc())).scalars().all()
    return TEMPLATES.TemplateResponse(
        request,
        "forecast.html",
        _page_context(
            request,
            title="Forecast · Spook Shack",
            active_page="forecast",
            user=user,
            forecast_cards=forecast_cards,
            future_briefs=[_future_brief_payload(brief) for brief in briefs],
            summary=dashboard_summary_data(db),
        ),
    )


@app.get("/forecast/new", response_class=HTMLResponse)
def forecast_new_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    return TEMPLATES.TemplateResponse(
        request,
        "forecast_new.html",
        _page_context(
            request,
            title="Import Forecast · Spook Shack",
            active_page="forecast",
            user=user,
        ),
    )


@app.get("/forecast/brief/{brief_id}", response_class=HTMLResponse)
def forecast_brief_detail(request: Request, brief_id: int, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    brief = db.get(FutureTechBrief, brief_id)
    if not brief:
        raise HTTPException(status_code=404, detail="Brief not found")
    return TEMPLATES.TemplateResponse(
        request,
        "forecast_detail.html",
        _page_context(
            request,
            title=f"{brief.title} · Spook Shack",
            active_page="forecast",
            user=user,
            brief=_future_brief_payload(brief),
        ),
    )


@app.post("/forecast/import")
def import_forecast(request: Request, payload: ForecastImportRequest, db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    brief = FutureTechBrief(
        title=payload.title,
        classification=payload.classification,
        related_technology=payload.related_technology,
        existing_technology=payload.existing_technology,
        attack_vectors_json=json.dumps(payload.attack_vectors),
        threat_actor_use_json=json.dumps(payload.threat_actor_use),
        source_notes_json=json.dumps(payload.source_notes),
        summary=payload.summary,
        raw_report_json=json.dumps(payload.raw_report or {}, sort_keys=True),
        confidence=payload.confidence,
        updated_at=datetime.now(timezone.utc),
    )
    db.add(brief)
    db.commit()
    return {"ok": True, "brief": _future_brief_payload(brief)}


@app.post("/forecast/import-form")
def import_forecast_form(
    request: Request,
    title: str = Form(...),
    classification: str = Form(...),
    related_technology: str = Form(...),
    existing_technology: str = Form(...),
    attack_vectors_text: str = Form(""),
    threat_actor_use_text: str = Form(""),
    source_note: str = Form(""),
    summary: str = Form(""),
    confidence: int = Form(50),
    raw_report_json: str = Form(""),
    db=Depends(get_db),
):
    user = require_user(request, db)
    require_admin(user)
    raw_report = {}
    if raw_report_json.strip():
        try:
            raw_report = json.loads(raw_report_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid raw report JSON: {exc}") from exc
    brief = FutureTechBrief(
        title=title,
        classification=classification,
        related_technology=related_technology,
        existing_technology=existing_technology,
        attack_vectors_json=json.dumps([line.strip() for line in attack_vectors_text.splitlines() if line.strip()]),
        threat_actor_use_json=json.dumps([line.strip() for line in threat_actor_use_text.splitlines() if line.strip()]),
        source_notes_json=json.dumps([source_note.strip()] if source_note.strip() else []),
        summary=summary,
        raw_report_json=json.dumps(raw_report, sort_keys=True),
        confidence=max(0, min(100, confidence)),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(brief)
    db.commit()
    return RedirectResponse(url="/forecast", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/governance", response_class=HTMLResponse)
def governance_page(request: Request, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    users = _users_summary(db)
    sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    return TEMPLATES.TemplateResponse(
        request,
        "governance.html",
        _page_context(
            request,
            title="Governance · Spook Shack",
            active_page="governance",
            user=user,
            users=users,
            sources=sources,
            summary=dashboard_summary_data(db),
        ),
    )


@app.get("/governance/users/{user_id}", response_class=HTMLResponse)
def governance_user_detail(request: Request, user_id: int, db=Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    assigned_sources = db.execute(select(Source).order_by(Source.name)).scalars().all()
    return TEMPLATES.TemplateResponse(
        request,
        "governance_user.html",
        _page_context(
            request,
            title=f"{target.username} · Governance",
            active_page="governance",
            user=user,
            target=target,
            sources=assigned_sources,
            summary=dashboard_summary_data(db),
        ),
    )


@app.post("/governance/users/{user_id}/role")
def update_user_role(request: Request, user_id: int, role: str = Form(...), db=Depends(get_db)):
    user = require_user(request, db)
    require_admin(user)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if role not in {"admin", "analyst"}:
        raise HTTPException(status_code=400, detail="Invalid role")
    _role_update(target, role)
    db.add(target)
    db.commit()
    return RedirectResponse(url="/governance", status_code=status.HTTP_303_SEE_OTHER)


def dashboard_summary_data(db):
    source_count = db.execute(select(func.count(Source.id))).scalar_one()
    item_count = db.execute(select(func.count(IntelligenceItem.id))).scalar_one()
    tp = db.execute(select(func.count(IntelligenceItem.id)).where(IntelligenceItem.verdict == "true_positive")).scalar_one()
    fp = db.execute(select(func.count(IntelligenceItem.id)).where(IntelligenceItem.verdict == "false_positive")).scalar_one()
    unknown = db.execute(select(func.count(IntelligenceItem.id)).where(IntelligenceItem.verdict == "unknown")).scalar_one()
    return {
        "source_count": source_count,
        "item_count": item_count,
        "true_positive_count": tp,
        "false_positive_count": fp,
        "unknown_count": unknown,
        "future_brief_count": db.execute(select(func.count(FutureTechBrief.id))).scalar_one(),
    }


def _app_report_window_for_cadence(cadence: str) -> tuple[str, str]:
    cadence_key = cadence.strip().lower()
    if cadence_key not in REPORT_CADENCES:
        raise ValueError("cadence must be weekly, monthly, quarterly, or annual")
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=REPORT_CADENCES[cadence_key])
    return (start.isoformat(timespec="seconds").replace("+00:00", "Z"), end.isoformat(timespec="seconds").replace("+00:00", "Z"))


def _app_latest_report_for_cadence(db, cadence: str) -> ReportRun | None:
    return db.execute(
        select(ReportRun).where(ReportRun.cadence == cadence.strip().lower()).order_by(ReportRun.created_at.desc())
    ).scalars().first()


def _app_report_generation_status(db) -> list[dict[str, object]]:
    status: list[dict[str, object]] = []
    for cadence in REPORT_CADENCES:
        window_start, window_end = _app_report_window_for_cadence(cadence)
        latest = _app_latest_report_for_cadence(db, cadence)
        status.append(
            {
                "cadence": cadence,
                "window_start": window_start,
                "window_end": window_end,
                "latest_report_id": latest.id if latest else None,
                "latest_created_at": latest.created_at.isoformat(timespec="seconds") if latest and latest.created_at else None,
                "is_due": latest is None or latest.start_at != window_start or latest.end_at != window_end,
            }
        )
    return status


def _app_report_markdown(db, cadence: str) -> tuple[str, str, str, str]:
    cadence_key = cadence.strip().lower()
    start_at, end_at = _app_report_window_for_cadence(cadence_key)
    source_rows = db.execute(
        select(Source.name, Source.schedule, func.count(IntelligenceItem.id))
        .outerjoin(IntelligenceItem, IntelligenceItem.source_id == Source.id)
        .group_by(Source.id)
        .order_by(Source.name.asc())
    ).all()
    sources = db.execute(select(func.count(Source.id))).scalar_one()
    items = db.execute(select(func.count(IntelligenceItem.id))).scalar_one()
    notes = db.execute(select(func.count(AnalystNote.id))).scalar_one()
    ingestions = db.execute(select(func.count(IngestionRun.id))).scalar_one()
    forecasts = db.execute(select(func.count(ForecastItem.id))).scalar_one()
    reports = db.execute(select(func.count(ReportRun.id))).scalar_one()
    lines = [
        f"# Spook Shack {cadence_key.title()} Threat Intelligence Draft",
        "",
        f"**Window:** {start_at} → {end_at}",
        "",
        "## Executive Summary",
        f"- {sources} source definitions are registered.",
        f"- {items} intelligence items are stored for correlation.",
        f"- {notes} analyst notes and verdict updates are available for review.",
        f"- {ingestions} ingestion runs and {reports} report drafts exist in the workspace.",
        f"- {forecasts} future-tech forecast cards can inform anticipated activity.",
        "",
        "## Activity Overview",
    ]
    for name, schedule, item_total in source_rows[:10]:
        lines.append(f"- {name} — schedule {schedule} — {item_total} linked intelligence items")
    lines.extend(
        [
            "",
            "## Analyst Feedback",
            "- Treat the draft as a reusable workspace artifact. Add notes and verdicts before exporting the final PDF.",
            "",
            "## Methodology",
            f"- The current window spans the most recent {REPORT_CADENCES[cadence_key]} days of collection.",
            "",
            "## Indicators of Compromise",
            "- Domains, IPs, hashes, emails, URLs, and related observables are already tracked in the core dataset.",
            "",
            "## Defensive Implications",
            "- The next report should prioritize the most active sources, the highest-confidence items, and any newly repeated observables.",
            "",
            "## Attribution Analysis",
            "- Correlate the workspace items before assigning an actor or campaign name.",
            "",
            "## Anticipated Activity",
            "- Schedule generation will keep the weekly, monthly, quarterly, and annual drafts current without duplicate windows.",
            "",
            "## About this Report",
            "- Template inspired by the Zeltser CTI report sections.",
        ]
    )
    markdown = "\n".join(lines).rstrip() + "\n"
    return f"Spook Shack {cadence_key.title()} Threat Intelligence Draft", markdown, start_at, end_at


def _app_create_report_draft(db, cadence: str, *, created_by: str = "admin") -> dict[str, object]:
    cadence_key = cadence.strip().lower()
    title, markdown, start_at, end_at = _app_report_markdown(db, cadence_key)
    report = ReportRun(
        id=f"report-{uuid.uuid4().hex[:8]}",
        cadence=cadence_key,
        start_at=start_at,
        end_at=end_at,
        title=title,
        markdown=markdown,
        status="draft",
        created_by=created_by,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return {
        "id": report.id,
        "cadence": report.cadence,
        "start_at": report.start_at,
        "end_at": report.end_at,
        "title": report.title,
        "markdown": report.markdown,
        "status": report.status,
        "created_by": report.created_by,
        "created_at": report.created_at,
        "updated_at": report.updated_at,
    }


def _app_generate_due_reports(db, *, created_by: str = "admin") -> list[dict[str, object]]:
    created: list[dict[str, object]] = []
    for cadence in REPORT_CADENCES:
        window_start, window_end = _app_report_window_for_cadence(cadence)
        latest = _app_latest_report_for_cadence(db, cadence)
        if latest is not None and latest.start_at == window_start and latest.end_at == window_end:
            continue
        created.append(_app_create_report_draft(db, cadence, created_by=created_by))
    return created


def _dashboard_item_statement(
    *,
    q: str | None = None,
    verdict: str | None = None,
    source_id: int | None = None,
    sort: str = "newest",
):
    stmt = select(IntelligenceItem, Source.name).join(Source, Source.id == IntelligenceItem.source_id)
    search_term = (q or "").strip()
    if search_term:
        pattern = f"%{search_term}%"
        stmt = stmt.where(
            or_(
                IntelligenceItem.title.ilike(pattern),
                IntelligenceItem.summary.ilike(pattern),
                IntelligenceItem.observable_value.ilike(pattern),
                Source.name.ilike(pattern),
            )
        )
    verdict = (verdict or "").strip().lower()
    if verdict in {"unknown", "true_positive", "false_positive"}:
        stmt = stmt.where(IntelligenceItem.verdict == verdict)
    if source_id is not None:
        stmt = stmt.where(IntelligenceItem.source_id == source_id)
    sort_options = {
        "newest": IntelligenceItem.created_at.desc(),
        "oldest": IntelligenceItem.created_at.asc(),
        "highest_confidence": IntelligenceItem.confidence.desc(),
        "lowest_confidence": IntelligenceItem.confidence.asc(),
    }
    return stmt.order_by(sort_options.get(sort, IntelligenceItem.created_at.desc()))


def _dashboard_item_records(db, *, q: str | None = None, verdict: str | None = None, source_id: int | None = None, sort: str = "newest"):
    stmt = _dashboard_item_statement(q=q, verdict=verdict, source_id=source_id, sort=sort)
    rows = db.execute(stmt).all()
    rendered = []
    for item, source_name in rows:
        note_rows = db.execute(
            select(AnalystNote, User.username)
            .join(User, User.id == AnalystNote.author_id)
            .where(AnalystNote.item_id == item.id)
            .order_by(AnalystNote.created_at.desc())
        ).all()
        rendered.append((item, source_name, note_rows))
    return rendered


def _dashboard_csv_download(rows: list[tuple[IntelligenceItem, str, list[tuple[AnalystNote, str]]]]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["source", "title", "observable_type", "observable_value", "confidence", "verdict", "created_at", "summary", "notes_count", "latest_note"])
    for item, source_name, note_rows in rows:
        writer.writerow([
            source_name,
            item.title,
            item.observable_type,
            item.observable_value,
            item.confidence,
            item.verdict,
            item.created_at,
            item.summary,
            len(note_rows),
            note_rows[0][0].note if note_rows else "",
        ])
    return buffer.getvalue().encode("utf-8")


def _dashboard_stix_bundle(rows: list[tuple[IntelligenceItem, str, list[tuple[AnalystNote, str]]]], filters: dict[str, str]) -> dict[str, object]:
    now = _stix_timestamp()
    dashboard_identity_id = f"identity--{uuid.uuid4().hex[:32]}"
    source_identities: dict[str, str] = {}
    objects: list[dict[str, object]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": dashboard_identity_id,
            "created": now,
            "modified": now,
            "name": "Spook Shack Universal Dashboard",
            "identity_class": "organization",
        }
    ]
    object_refs: list[str] = []
    for _, source_name, _ in rows:
        if source_name in source_identities:
            continue
        source_identity_id = f"identity--{uuid.uuid4().hex[:32]}"
        source_identities[source_name] = source_identity_id
        objects.append(
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": source_identity_id,
                "created": now,
                "modified": now,
                "name": source_name,
                "identity_class": "organization",
            }
        )
    for item, source_name, note_rows in rows:
        source_identity_ref = source_identities[source_name]
        artifacts, refs = _stix_item_envelope(
            item,
            source_name=source_name,
            source_type="dashboard",
            note_rows=note_rows,
            now=now,
            created_by_ref=source_identity_ref,
        )
        objects.extend(artifacts)
        object_refs.extend(refs)
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": f"report--{uuid.uuid4().hex[:32]}",
            "created": now,
            "modified": now,
            "name": "Spook Shack Universal Dashboard Export",
            "description": "Filtered intelligence export generated from the dashboard view.",
            "published": now,
            "labels": [filters.get("sort", "newest"), filters.get("verdict", "all") or "all"],
            "created_by_ref": dashboard_identity_id,
            "object_refs": object_refs,
            "x_spook_shack_filters": filters,
            "x_spook_shack_result_count": len(rows),
            "x_spook_shack_source_count": len({source_name for _, source_name, _ in rows}),
            "x_spook_shack_note_count": sum(len(note_rows) for _, _, note_rows in rows),
        }
    )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4().hex[:32]}",
        "objects": objects,
    }


def _dashboard_taxii_package(rows: list[tuple[IntelligenceItem, str, list[tuple[AnalystNote, str]]]], filters: dict[str, str]) -> dict[str, object]:
    return {
        "collection": {
            "name": "Spook Shack Universal Dashboard Export",
            "description": "Filter-aware export package for the current dashboard slice.",
            "generated_at": _stix_timestamp(),
            "filters": filters,
            "result_count": len(rows),
            "source_count": len({source_name for _, source_name, _ in rows}),
            "summary": {
                "filtered_item_count": len(rows),
                "unique_source_count": len({source_name for _, source_name, _ in rows}),
                "note_count": sum(len(note_rows) for _, _, note_rows in rows),
                "indicator_count": len(rows),
            },
        },
        "bundle": _dashboard_stix_bundle(rows, filters),
    }


def _source_stix_bundle(source: Source, rows: list[tuple[IntelligenceItem, str, list[tuple[AnalystNote, str]]]]) -> dict[str, object]:
    now = _stix_timestamp()
    source_identity_id = f"identity--{uuid.uuid4().hex[:32]}"
    objects: list[dict[str, object]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": source_identity_id,
            "created": now,
            "modified": now,
            "name": source.name,
            "identity_class": "organization",
        }
    ]
    object_refs: list[str] = []
    for item, _, note_rows in rows:
        artifacts, refs = _stix_item_envelope(
            item,
            source_name=source.name,
            source_type=source.source_type,
            note_rows=note_rows,
            now=now,
            created_by_ref=source_identity_id,
        )
        objects.extend(artifacts)
        object_refs.extend(refs)
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": f"report--{uuid.uuid4().hex[:32]}",
            "created": now,
            "modified": now,
            "name": f"{source.name} intelligence export",
            "description": source.policy_notes,
            "published": now,
            "labels": [source.source_type, source.name],
            "created_by_ref": source_identity_id,
            "object_refs": object_refs,
            "x_spook_shack_source_name": source.name,
            "x_spook_shack_source_type": source.source_type,
            "x_spook_shack_source_id": source.id,
            "x_spook_shack_item_count": len(rows),
            "x_spook_shack_note_count": sum(len(note_rows) for _, _, note_rows in rows),
        }
    )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4().hex[:32]}",
        "objects": objects,
    }


def _source_taxii_package(source: Source, rows: list[tuple[IntelligenceItem, str, list[tuple[AnalystNote, str]]]], filters: dict[str, str]) -> dict[str, object]:
    bundle = _source_stix_bundle(source, rows)
    return {
        "collection": {
            "name": f"{source.name} collection",
            "description": source.policy_notes,
            "source_id": source.id,
            "source_name": source.name,
            "source_type": source.source_type,
            "generated_at": _stix_timestamp(),
            "filters": filters,
            "summary": {
                "filtered_item_count": len(rows),
                "note_count": sum(len(note_rows) for _, _, note_rows in rows),
            },
        },
        "bundle": bundle,
    }


def _parse_filter_datetime(value: str | None, *, end: bool = False) -> datetime | None:
    if not value or not value.strip():
        return None
    raw = value.strip()
    try:
        if len(raw) == 10 and raw.count("-") == 2 and "T" not in raw:
            parsed = datetime.fromisoformat(raw)
            if end:
                return parsed.replace(hour=23, minute=59, second=59, microsecond=0)
            return parsed.replace(hour=0, minute=0, second=0, microsecond=0)
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid datetime filter: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _source_item_statement(
    source_id: int,
    *,
    q: str | None = None,
    verdict: str | None = None,
    observable_type: str | None = None,
    start_at: str | None = None,
    end_at: str | None = None,
    sort: str = "newest",
):
    stmt = select(IntelligenceItem, Source.name).join(Source, Source.id == IntelligenceItem.source_id).where(IntelligenceItem.source_id == source_id)
    search_term = (q or "").strip()
    if search_term:
        pattern = f"%{search_term}%"
        stmt = stmt.where(
            or_(
                IntelligenceItem.title.ilike(pattern),
                IntelligenceItem.summary.ilike(pattern),
                IntelligenceItem.observable_value.ilike(pattern),
                IntelligenceItem.raw_excerpt.ilike(pattern),
                Source.name.ilike(pattern),
            )
        )
    verdict = (verdict or "").strip().lower()
    if verdict in {"unknown", "true_positive", "false_positive"}:
        stmt = stmt.where(IntelligenceItem.verdict == verdict)
    observable_type = (observable_type or "").strip().lower()
    if observable_type:
        stmt = stmt.where(func.lower(IntelligenceItem.observable_type) == observable_type)
    start_bound = _parse_filter_datetime(start_at)
    end_bound = _parse_filter_datetime(end_at, end=True)
    if start_bound is not None:
        stmt = stmt.where(IntelligenceItem.created_at >= start_bound)
    if end_bound is not None:
        stmt = stmt.where(IntelligenceItem.created_at <= end_bound)
    sort_options = {
        "newest": IntelligenceItem.created_at.desc(),
        "oldest": IntelligenceItem.created_at.asc(),
        "highest_confidence": IntelligenceItem.confidence.desc(),
        "lowest_confidence": IntelligenceItem.confidence.asc(),
    }
    return stmt.order_by(sort_options.get(sort, IntelligenceItem.created_at.desc()))


def _source_item_records(db, *, source_id: int, **filters):
    stmt = _source_item_statement(source_id, **filters)
    rows = db.execute(stmt).all()
    visible = []
    for item, source_name in rows:
        note_rows = db.execute(
            select(AnalystNote, User.username)
            .join(User, User.id == AnalystNote.author_id)
            .where(AnalystNote.item_id == item.id)
            .order_by(AnalystNote.created_at.desc())
        ).all()
        visible.append((item, source_name, note_rows))
    return visible


def _source_dashboard_stats(db, source_id: int, *, filters: dict[str, str]) -> dict[str, object]:
    stmt = _source_item_statement(source_id, **filters)
    filtered = stmt.subquery()
    total = db.execute(select(func.count()).select_from(filtered)).scalar_one()
    verdict_rows = db.execute(
        select(IntelligenceItem.verdict, func.count(IntelligenceItem.id)).where(IntelligenceItem.source_id == source_id).group_by(IntelligenceItem.verdict)
    ).all()
    type_rows = db.execute(
        select(IntelligenceItem.observable_type, func.count(IntelligenceItem.id)).where(IntelligenceItem.source_id == source_id).group_by(IntelligenceItem.observable_type).order_by(func.count(IntelligenceItem.id).desc(), IntelligenceItem.observable_type.asc())
    ).all()
    avg_confidence = db.execute(select(func.avg(IntelligenceItem.confidence)).where(IntelligenceItem.source_id == source_id)).scalar()
    verdict_map = {row[0]: int(row[1] or 0) for row in verdict_rows}
    top_types = [(row[0], int(row[1] or 0)) for row in type_rows[:6]]
    return {
        "filtered_item_count": int(total or 0),
        "verdict_counts": verdict_map,
        "top_types": top_types,
        "top_observable_type": top_types[0][0] if top_types else "n/a",
        "top_observable_count": top_types[0][1] if top_types else 0,
        "average_confidence": round(float(avg_confidence or 0)),
        "true_positive_count": verdict_map.get("true_positive", 0),
        "false_positive_count": verdict_map.get("false_positive", 0),
        "unknown_count": verdict_map.get("unknown", 0),
    }


def _csv_download(rows: list[tuple[IntelligenceItem, str, list[tuple[AnalystNote, str]]]], source_name: str) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["source", "title", "observable_type", "observable_value", "confidence", "verdict", "created_at", "summary", "notes_count", "latest_note"])
    for item, _, note_rows in rows:
        writer.writerow([
            source_name,
            item.title,
            item.observable_type,
            item.observable_value,
            item.confidence,
            item.verdict,
            item.created_at,
            item.summary,
            len(note_rows),
            note_rows[0][0].note if note_rows else "",
        ])
    return buffer.getvalue().encode("utf-8")


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stix_unescape(value: str) -> str:
    return value.replace("\\'", "'").replace("\\\\", "\\")


def _stix_timestamp(value: datetime | str | None = None) -> str:
    if value is None:
        stamp = datetime.now(timezone.utc)
    elif isinstance(value, str):
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        stamp = value
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.isoformat(timespec="seconds").replace("+00:00", "Z")


def _sco_for_observable(observable_type: str, observable_value: str) -> dict[str, object] | None:
    kind = observable_type.lower()
    if kind == "url":
        return {"type": "url", "value": observable_value}
    if kind in {"domain", "apex_domain"}:
        return {"type": "domain-name", "value": observable_value}
    if kind in {"ip", "ipv4", "ipv4-addr"}:
        return {"type": "ipv4-addr", "value": observable_value}
    if kind in {"email", "email-addr"}:
        return {"type": "email-addr", "value": observable_value}
    if kind in {"md5", "sha1", "sha256", "hash"}:
        alg = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}.get(kind, "MD5")
        return {"type": "file", "hashes": {alg: observable_value}}
    return None


def _stix_pattern(item: IntelligenceItem) -> str | None:
    sco = _sco_for_observable(item.observable_type, item.observable_value)
    if sco is None:
        return None
    sco_type = str(sco["type"])
    if sco_type == "file":
        hashes = sco.get("hashes")
        if isinstance(hashes, dict):
            for alg, value in hashes.items():
                return f"[file:hashes.'{alg}' = '{_stix_escape(str(value))}']"
        return None
    return f"[{sco_type}:value = '{_stix_escape(item.observable_value)}']"


def _observable_from_sco(sco: dict[str, object]) -> tuple[str, str] | None:
    sco_type = str(sco.get("type") or "").lower()
    if sco_type == "domain-name":
        value = sco.get("value")
        return ("domain", str(value)) if value is not None else None
    if sco_type == "url":
        value = sco.get("value")
        return ("url", str(value)) if value is not None else None
    if sco_type == "ipv4-addr":
        value = sco.get("value")
        return ("ip", str(value)) if value is not None else None
    if sco_type == "email-addr":
        value = sco.get("value")
        return ("email", str(value)) if value is not None else None
    if sco_type == "file":
        hashes = sco.get("hashes")
        if isinstance(hashes, dict):
            for alg, value in hashes.items():
                if value:
                    alg_map = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256"}
                    return (alg_map.get(str(alg).upper(), "hash"), str(value))
    return None


def _observable_from_indicator(obj: dict[str, object]) -> tuple[str, str] | None:
    custom_type = str(obj.get("x_spook_shack_observable_type") or "").strip()
    custom_value = str(obj.get("x_spook_shack_observable_value") or "").strip()
    if custom_type and custom_value:
        return custom_type, custom_value
    pattern = str(obj.get("pattern") or "").strip()
    if not pattern:
        return None
    match = re.fullmatch(r"\[(?P<kind>[\w:-]+):value\s*=\s*'(?P<value>(?:\\'|\\\\|[^'])*)'\]", pattern)
    if match:
        return match.group("kind"), _stix_unescape(match.group("value"))
    match = re.fullmatch(r"\[file:hashes\.'(?P<alg>[^']+)'\s*=\s*'(?P<value>(?:\\'|\\\\|[^'])*)'\]", pattern)
    if match:
        alg = match.group("alg").upper()
        alg_map = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256"}
        return alg_map.get(alg, "hash"), _stix_unescape(match.group("value"))
    return None


def _observable_from_package_object(obj: dict[str, object]) -> tuple[str, str] | None:
    if obj.get("type") == "indicator":
        return _observable_from_indicator(obj)
    if obj.get("type") == "observed-data":
        objects = obj.get("objects")
        if isinstance(objects, dict):
            for nested in objects.values():
                if isinstance(nested, dict):
                    observable = _observable_from_sco(nested)
                    if observable:
                        return observable
    return None


def _import_source_name(obj: dict[str, object], collection: dict[str, object]) -> str:
    source_name = str(
        obj.get("x_spook_shack_source_name")
        or collection.get("source_name")
        or collection.get("name")
        or "STIX/TAXII Import"
    ).strip()
    return source_name or "STIX/TAXII Import"


def _import_source_type(obj: dict[str, object], collection: dict[str, object]) -> str:
    source_type = str(
        obj.get("x_spook_shack_source_type")
        or collection.get("source_type")
        or "stix-taxii"
    ).strip()
    return source_type or "stix-taxii"


def _ensure_import_source(db, source_name: str, source_type: str, collection: dict[str, object]):
    source = db.execute(select(Source).where(Source.name == source_name)).scalars().first()
    description = str(collection.get("description") or "Imported STIX/TAXII package.").strip() or "Imported STIX/TAXII package."
    if source is None:
        source = Source(
            name=source_name,
            source_type=source_type,
            url=str(collection.get("source_url") or collection.get("url") or "").strip() or None,
            feed_url=str(collection.get("feed_url") or "").strip() or None,
            access_method="imported",
            rate_limit_per_minute=60,
            crawl_delay_seconds=0,
            schedule="manual",
            policy_notes=description,
            enabled=True,
            last_sync_at=datetime.now(timezone.utc),
        )
        db.add(source)
    else:
        source.last_sync_at = datetime.now(timezone.utc)
        if not source.policy_notes:
            source.policy_notes = description
        source.source_type = source_type or source.source_type
    return source


def _stix_item_envelope(
    item: IntelligenceItem,
    *,
    source_name: str,
    source_type: str,
    note_rows: list[tuple[AnalystNote, str]],
    now: str,
    created_by_ref: str | None = None,
) -> tuple[list[dict[str, object]], list[str]]:
    objects: list[dict[str, object]] = []
    object_refs: list[str] = []
    observed_data_id: str | None = None
    sco = _sco_for_observable(item.observable_type, item.observable_value)
    if sco:
        observed_data_id = f"observed-data--{uuid.uuid4().hex[:32]}"
        object_refs.append(observed_data_id)
        objects.append(
            {
                "type": "observed-data",
                "spec_version": "2.1",
                "id": observed_data_id,
                "created": now,
                "modified": now,
                "first_observed": _stix_timestamp(item.created_at),
                "last_observed": _stix_timestamp(item.created_at),
                "number_observed": 1,
                "objects": {"0": sco},
                "labels": [source_name, source_type, item.observable_type],
                "x_spook_shack_source_name": source_name,
                "x_spook_shack_source_type": source_type,
                "x_spook_shack_item_id": str(item.id),
                "x_spook_shack_observable_type": item.observable_type,
                "x_spook_shack_observable_value": item.observable_value,
            }
        )
    indicator_id = f"indicator--{uuid.uuid4().hex[:32]}"
    object_refs.append(indicator_id)
    indicator: dict[str, object] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": now,
        "modified": now,
        "name": item.title,
        "description": item.summary,
        "pattern_type": "stix",
        "pattern": _stix_pattern(item),
        "valid_from": now,
        "labels": [source_name, source_type, item.verdict, item.observable_type],
        "confidence": item.confidence,
        "x_spook_shack_source_name": source_name,
        "x_spook_shack_source_type": source_type,
        "x_spook_shack_item_id": str(item.id),
        "x_spook_shack_verdict": item.verdict,
        "x_spook_shack_observable_type": item.observable_type,
        "x_spook_shack_observable_value": item.observable_value,
        "x_spook_shack_note_count": len(note_rows),
    }
    if created_by_ref:
        indicator["created_by_ref"] = created_by_ref
    objects.append(indicator)
    if not note_rows:
        note_id = f"note--{uuid.uuid4().hex[:32]}"
        object_refs.append(note_id)
        objects.append(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": note_id,
                "created": now,
                "modified": now,
                "authors": [source_name],
                "content": f"Spook Shack export metadata for {item.title} from {source_name}.",
                "object_refs": [indicator_id] + ([observed_data_id] if observed_data_id else []),
                "x_spook_shack_source_name": source_name,
                "x_spook_shack_item_id": str(item.id),
                "x_spook_shack_system_note": True,
            }
        )
    return objects, object_refs


def _extract_stix_package(payload: dict[str, object]) -> tuple[dict[str, object], dict[str, object]]:
    if payload.get("type") == "bundle" and isinstance(payload.get("objects"), list):
        return {}, payload
    bundle = payload.get("bundle")
    if isinstance(bundle, dict) and bundle.get("type") == "bundle" and isinstance(bundle.get("objects"), list):
        collection: dict[str, object] = payload.get("collection") if isinstance(payload.get("collection"), dict) else {}
        return collection, bundle
    raise HTTPException(status_code=400, detail="Payload must be a STIX bundle or TAXII package containing a bundle")


def _stix_existing_item_match(db, source_name: str, observable_type: str, observable_value: str) -> dict[str, object] | None:
    rows = db.execute(
        select(IntelligenceItem, Source.name)
        .join(Source, Source.id == IntelligenceItem.source_id)
        .where(
            IntelligenceItem.observable_type == observable_type,
            IntelligenceItem.observable_value == observable_value,
        )
        .order_by(IntelligenceItem.created_at.desc())
    ).all()
    if not rows:
        return None
    chosen = rows[0]
    for row in rows:
        if row[1] == source_name:
            chosen = row
            break
    item, existing_source_name = chosen
    return {
        "id": item.id,
        "title": item.title,
        "source_name": existing_source_name,
        "verdict": item.verdict,
        "confidence": item.confidence,
    }


def _stix_package_submission_text(raw_package_text: str, package_file: UploadFile | None, package_bytes: bytes | None = None) -> tuple[str, str]:
    package_text = raw_package_text.strip()
    upload_name = package_file.filename if package_file and package_file.filename else ""
    if package_bytes:
        package_text = package_bytes.decode("utf-8")
    return package_text, upload_name


def _stix_package_preview(db, payload: dict[str, object]) -> dict[str, object]:
    collection, bundle = _extract_stix_package(payload)
    objects = [obj for obj in bundle.get("objects", []) if isinstance(obj, dict)]
    indicators = [obj for obj in objects if obj.get("type") == "indicator"]
    observed_data = [obj for obj in objects if obj.get("type") == "observed-data"]
    notes = [obj for obj in objects if obj.get("type") == "note"]
    type_counts = Counter(str(obj.get("type") or "unknown").lower() for obj in objects)
    source_names: set[str] = set()
    preview_rows: list[dict[str, object]] = []
    merge_suggestions: list[dict[str, object]] = []
    importable_refs: dict[str, dict[str, object]] = {}
    matched_note_count = 0
    exact_match_count = 0
    cross_source_match_count = 0

    def add_row(obj: dict[str, object], *, kind: str, observable: tuple[str, str], verdict_value: str) -> None:
        nonlocal exact_match_count, cross_source_match_count
        source_name = _import_source_name(obj, collection)
        source_type = _import_source_type(obj, collection)
        source_names.add(source_name)
        title = str(obj.get("name") or observable[1]).strip() or observable[1]
        existing = _stix_existing_item_match(db, source_name, observable[0], observable[1])
        if existing is None:
            decision = "create"
        elif existing["source_name"] == source_name:
            decision = "refresh"
            exact_match_count += 1
        else:
            decision = "cross-source match"
            cross_source_match_count += 1
            merge_suggestions.append(
                {
                    "kind": kind,
                    "incoming_object_id": str(obj.get("id") or ""),
                    "incoming_title": title,
                    "incoming_source_name": source_name,
                    "incoming_observable_type": observable[0],
                    "incoming_observable_value": observable[1],
                    "existing_id": existing["id"],
                    "existing_title": existing["title"],
                    "existing_source_name": existing["source_name"],
                    "existing_verdict": existing["verdict"],
                    "existing_confidence": existing["confidence"],
                    "suggested_action": "Merge incoming object into existing item",
                    "suggested_reason": "The incoming observable already exists in another source.",
                }
            )
        confidence_text = str(obj.get("confidence") or "50").strip()
        incoming_confidence = int(confidence_text or "50")
        row = {
            "kind": kind,
            "id": str(obj.get("id") or ""),
            "incoming_title": title,
            "incoming_source_name": source_name,
            "incoming_source_type": source_type,
            "incoming_observable_type": observable[0],
            "incoming_observable_value": observable[1],
            "incoming_verdict": verdict_value,
            "incoming_confidence": incoming_confidence,
            "decision": decision,
            "existing_id": existing["id"] if existing else "",
            "existing_title": existing["title"] if existing else "",
            "existing_source_name": existing["source_name"] if existing else "",
            "existing_verdict": existing["verdict"] if existing else "",
            "existing_confidence": existing["confidence"] if existing else "",
        }
        preview_rows.append(row)
        if obj.get("id"):
            importable_refs[str(obj["id"])] = row

    for obj in indicators:
        observable = _observable_from_indicator(obj)
        if not observable:
            continue
        verdict_value = str(obj.get("x_spook_shack_verdict") or (obj.get("labels", ["unknown"])[0] if obj.get("labels") else "unknown")).strip().lower() or "unknown"
        add_row(obj, kind="indicator", observable=observable, verdict_value=verdict_value)

    for obj in observed_data:
        observable = _observable_from_package_object(obj)
        if not observable:
            continue
        add_row(obj, kind="observed-data", observable=observable, verdict_value="unknown")

    for note in notes:
        refs = note.get("object_refs") if isinstance(note.get("object_refs"), list) else []
        if any(str(ref) in importable_refs for ref in refs):
            matched_note_count += 1

    existing_sources = set()
    if source_names:
        existing_sources = set(
            db.execute(select(Source.name).where(Source.name.in_(sorted(source_names)))).scalars().all()
        )
    create_sources = sorted(source_names - existing_sources)
    refresh_sources = sorted(source_names & existing_sources)
    other_types = sorted(kind for kind in type_counts if kind not in {"indicator", "observed-data", "note", "identity", "report"})
    issues: list[str] = []
    if not preview_rows:
        issues.append("No importable indicator or observed-data objects were found.")
    if notes and matched_note_count == 0:
        issues.append("Notes were found, but none reference importable objects.")
    if other_types:
        issues.append(f"Unrecognized object types present: {', '.join(other_types)}")
    if not objects:
        issues.append("The package contained no STIX objects.")

    return {
        "collection": {
            "name": str(collection.get("name") or collection.get("source_name") or collection.get("source_hint") or "STIX/TAXII Import"),
            "description": str(collection.get("description") or "").strip(),
            "source_name": str(collection.get("source_name") or collection.get("name") or "STIX/TAXII Import").strip() or "STIX/TAXII Import",
            "source_type": str(collection.get("source_type") or "stix-taxii").strip() or "stix-taxii",
        },
        "summary": {
            "object_count": len(objects),
            "importable_item_count": len(preview_rows),
            "indicator_count": len(indicators),
            "observed_data_count": len(observed_data),
            "note_count": len(notes),
            "matched_note_count": matched_note_count,
            "exact_match_count": exact_match_count,
            "cross_source_match_count": cross_source_match_count,
            "other_object_types": other_types,
        },
        "source_diff": {
            "create": create_sources,
            "refresh": refresh_sources,
            "all": sorted(source_names),
        },
        "diff_rows": preview_rows[:10],
        "rows": preview_rows[:10],
        "merge_suggestions": merge_suggestions[:10],
        "merge_suggestion_count": len(merge_suggestions),
        "issues": issues,
    }


def _stix_merge_verdict(existing_verdict: str, incoming_verdict: str) -> str:
    existing = str(existing_verdict or "unknown").strip().lower() or "unknown"
    incoming = str(incoming_verdict or "unknown").strip().lower() or "unknown"
    if existing == "unknown":
        return incoming
    return existing


def _stix_merge_into_existing_item(
    db,
    existing_item: IntelligenceItem,
    *,
    kind: str,
    source_name: str,
    observable: tuple[str, str],
    obj: dict[str, object],
    created_by_user_id: int,
) -> None:
    incoming_title = str(obj.get("name") or observable[1]).strip() or observable[1]
    incoming_summary = str(obj.get("description") or incoming_title).strip() or incoming_title
    confidence_text = str(obj.get("confidence") or "50").strip()
    incoming_confidence = int(confidence_text or "50")
    incoming_verdict = str(obj.get("x_spook_shack_verdict") or "unknown").strip().lower() or "unknown"
    if not existing_item.title.strip() or existing_item.title.strip() == existing_item.observable_value.strip():
        existing_item.title = incoming_title
    if incoming_summary and incoming_summary not in existing_item.summary:
        existing_item.summary = existing_item.summary.strip() or incoming_summary
    existing_item.confidence = max(existing_item.confidence, incoming_confidence)
    existing_item.verdict = _stix_merge_verdict(existing_item.verdict, incoming_verdict)
    existing_item.raw_excerpt = existing_item.raw_excerpt or json.dumps(obj, sort_keys=True, default=str)
    db.add(
        AnalystNote(
            item=existing_item,
            author_id=created_by_user_id,
            note=f"Merged from {source_name}: {incoming_title} ({kind} {observable[0]}: {observable[1]}).",
        )
    )


def _import_stix_package(db, payload: dict[str, object], *, created_by_user_id: int, merge_targets: dict[str, int] | None = None) -> dict[str, object]:
    collection, bundle = _extract_stix_package(payload)
    objects = [obj for obj in bundle.get("objects", []) if isinstance(obj, dict)]
    indicators = [obj for obj in objects if obj.get("type") == "indicator"]
    observed_data = [obj for obj in objects if obj.get("type") == "observed-data"]
    notes = [obj for obj in objects if obj.get("type") == "note"]
    now = datetime.now(timezone.utc)
    imported_sources: dict[str, Source] = {}
    imported_items: dict[str, IntelligenceItem] = {}
    source_names: set[str] = set()
    merge_targets = merge_targets or {}
    merged_items = 0

    def _source_for(obj: dict[str, object]) -> Source:
        source_name = _import_source_name(obj, collection)
        source_type = _import_source_type(obj, collection)
        source = imported_sources.get(source_name)
        if source is None:
            source = _ensure_import_source(db, source_name, source_type, collection)
            imported_sources[source_name] = source
            source_names.add(source.name)
        return source

    source_hint = str(collection.get("source_name") or collection.get("name") or "STIX/TAXII Import").strip() or "STIX/TAXII Import"
    if indicators:
        for obj in indicators:
            observable = _observable_from_indicator(obj)
            if not observable:
                continue
            source = _source_for(obj)
            obj_id = str(obj.get("id") or "")
            merge_target_id = merge_targets.get(obj_id) if obj_id else None
            if merge_target_id is not None:
                existing_item = db.get(IntelligenceItem, merge_target_id)
                if existing_item is None:
                    raise HTTPException(status_code=400, detail=f"Merge target item {merge_target_id} was not found")
                _stix_merge_into_existing_item(
                    db,
                    existing_item,
                    kind="indicator",
                    source_name=source.name,
                    observable=observable,
                    obj=obj,
                    created_by_user_id=created_by_user_id,
                )
                imported_items[obj_id or f"indicator-{len(imported_items)}"] = existing_item
                merged_items += 1
                continue
            title = str(obj.get("name") or observable[1]).strip() or observable[1]
            summary = str(obj.get("description") or collection.get("description") or title).strip() or title
            item = IntelligenceItem(
                source=source,
                title=title,
                summary=summary,
                observable_type=observable[0],
                observable_value=observable[1],
                confidence=int(obj.get("confidence") or 50),
                verdict=str(obj.get("x_spook_shack_verdict") or "unknown").strip().lower() or "unknown",
                raw_excerpt=json.dumps(obj, sort_keys=True, default=str),
            )
            db.add(item)
            imported_items[obj_id or f"indicator-{len(imported_items)}"] = item
    elif observed_data:
        for obj in observed_data:
            observable = _observable_from_package_object(obj)
            if not observable:
                continue
            source = _source_for(obj)
            obj_id = str(obj.get("id") or "")
            merge_target_id = merge_targets.get(obj_id) if obj_id else None
            if merge_target_id is not None:
                existing_item = db.get(IntelligenceItem, merge_target_id)
                if existing_item is None:
                    raise HTTPException(status_code=400, detail=f"Merge target item {merge_target_id} was not found")
                _stix_merge_into_existing_item(
                    db,
                    existing_item,
                    kind="observed-data",
                    source_name=source.name,
                    observable=observable,
                    obj=obj,
                    created_by_user_id=created_by_user_id,
                )
                imported_items[obj_id or f"observed-data-{len(imported_items)}"] = existing_item
                merged_items += 1
                continue
            title = str(obj.get("name") or observable[1]).strip() or observable[1]
            summary = str(obj.get("description") or collection.get("description") or title).strip() or title
            item = IntelligenceItem(
                source=source,
                title=title,
                summary=summary,
                observable_type=observable[0],
                observable_value=observable[1],
                confidence=int(obj.get("confidence") or 50),
                verdict="unknown",
                raw_excerpt=json.dumps(obj, sort_keys=True, default=str),
            )
            db.add(item)
            imported_items[obj_id or f"observed-data-{len(imported_items)}"] = item
    else:
        raise HTTPException(status_code=400, detail="Package does not contain importable indicator or observed-data objects")

    for obj in notes:
        content = str(obj.get("content") or "").strip()
        if not content:
            continue
        refs = obj.get("object_refs") if isinstance(obj.get("object_refs"), list) else []
        matched_item: IntelligenceItem | None = None
        for ref in refs:
            if ref in imported_items:
                matched_item = imported_items[ref]
                break
        if matched_item is None:
            continue
        db.add(
            AnalystNote(
                item=matched_item,
                author_id=created_by_user_id,
                note=content,
            )
        )

    db.commit()
    return {
        "collection": {
            "name": str(collection.get("name") or source_hint),
            "description": str(collection.get("description") or "").strip(),
            "source_name": source_hint,
            "source_type": str(collection.get("source_type") or "stix-taxii").strip() or "stix-taxii",
        },
        "imported": {
            "sources": len(imported_sources),
            "items": len(imported_items),
            "notes": len(notes),
            "merged_items": merged_items,
        },
        "source_names": sorted(source_names),
    }





def _report_pdf_bytes(report_title: str, markdown_text: str) -> bytes:
    def plain_lines() -> list[str]:
        lines: list[str] = []
        for raw in markdown_text.splitlines():
            stripped = raw.strip()
            if not stripped:
                lines.append("")
                continue
            if stripped.startswith("### "):
                lines.append(stripped[4:].upper())
                continue
            if stripped.startswith("## "):
                lines.append(stripped[3:].upper())
                continue
            if stripped.startswith("# "):
                lines.append(stripped[2:].upper())
                continue
            if stripped.startswith("- "):
                lines.extend(textwrap.wrap(f"• {stripped[2:]}", width=92) or ["•"])
                continue
            lines.extend(textwrap.wrap(stripped, width=92) or [""])
        return lines

    def escape_pdf(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    lines = [report_title.upper(), ""] + plain_lines()
    wrapped_pages: list[list[str]] = []
    page: list[str] = []
    max_lines = 46
    for line in lines:
        page.append(line)
        if len(page) >= max_lines:
            wrapped_pages.append(page)
            page = []
    if page or not wrapped_pages:
        wrapped_pages.append(page)

    objects: list[str] = []
    objects.append("<< /Type /Catalog /Pages 2 0 R >>")
    # Placeholder for pages object.
    objects.append("")
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    page_refs: list[int] = []
    content_refs: list[int] = []
    for page_lines in wrapped_pages:
        content_obj_num = len(objects) + 1
        page_obj_num = len(objects) + 2
        page_refs.append(page_obj_num)
        content_refs.append(content_obj_num)
        text_lines = ["BT /F1 12 Tf 72 760 Td"]
        if not page_lines:
            text_lines.append("() Tj")
        else:
            first = True
            for line in page_lines:
                escaped = escape_pdf(line)
                if first:
                    text_lines.append(f"({escaped}) Tj")
                    first = False
                else:
                    text_lines.append("T*")
                    text_lines.append(f"({escaped}) Tj")
        text_lines.append("ET")
        stream = "\n".join(text_lines)
        objects.append(f"<< /Length {len(stream.encode('utf-8'))} >>\nstream\n{stream}\nendstream")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_num} 0 R >>"
        )

    kids = "[ " + " ".join(f"{ref} 0 R" for ref in page_refs) + " ]"
    objects[1] = f"<< /Type /Pages /Kids {kids} /Count {len(page_refs)} >>"

    header = b"%PDF-1.4\n"
    body = bytearray()
    offsets = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(header) + len(body))
        body.extend(f"{idx} 0 obj\n{obj}\nendobj\n".encode("utf-8"))
    xref_offset = len(header) + len(body)
    xref = [f"xref\n0 {len(objects)+1}\n", "0000000000 65535 f \n"]
    for offset in offsets[1:]:
        xref.append(f"{offset:010d} 00000 n \n")
    trailer = f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
    return header + bytes(body) + "".join(xref).encode("utf-8") + trailer.encode("utf-8")


def _report_download(report: dict[str, object], format: str) -> tuple[bytes, str, str]:
    fmt = (format or "pdf").strip().lower()
    markdown_text = str(report["markdown"])
    title = str(report["title"])
    if fmt in {"md", "markdown"}:
        return markdown_text.encode("utf-8"), "text/markdown; charset=utf-8", f"{title}.md"
    if fmt == "json":
        payload = dict(report)
        return json.dumps(payload, indent=2, sort_keys=True, default=str).encode("utf-8"), "application/json", f"{title}.json"
    pdf_bytes = _report_pdf_bytes(title, markdown_text)
    return pdf_bytes, "application/pdf", f"{title}.pdf"


def _page_context(request: Request, *, title: str, active_page: str, user: User, **extra):
    return {
        "title": title,
        "active_page": active_page,
        "nav_links": NAV_LINKS,
        "user": user,
        **extra,
    }


_FEED_LINK_RE = re.compile(r'<link[^>]+rel=["\']alternate["\'][^>]+>', re.IGNORECASE)
_DISCOVERY_USER_AGENT = "Spook Shack/CTI"


def _robots_allowed(client: httpx.Client, url: str) -> tuple[bool, str | None]:
    parsed = urlsplit(url)
    robots_url = urlunsplit((parsed.scheme or "https", parsed.netloc, "/robots.txt", "", ""))
    try:
        response = client.get(robots_url, timeout=10)
    except Exception as exc:
        return False, f"robots fetch failed: {exc}"
    if response.status_code == 404:
        return True, None
    if response.status_code >= 400:
        return False, f"robots returned HTTP {response.status_code}"
    parser = RobotFileParser()
    parser.parse(response.text.splitlines())
    allowed = parser.can_fetch(_DISCOVERY_USER_AGENT, url)
    if not allowed:
        return False, f"robots disallow {_DISCOVERY_USER_AGENT}"
    return True, None


def _discover_feed_candidates(url: str, content: str, content_type: str) -> tuple[str, list[dict[str, str]]]:
    parsed = feedparser.parse(content)
    title = parsed.feed.get("title") if getattr(parsed, "feed", None) else None
    if not title:
        title_match = re.search(r"<title[^>]*>(.*?)</title>", content, re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else urlsplit(url).netloc
    candidates: list[dict[str, str]] = []
    feed_like = any(marker in content_type for marker in ("rss", "atom", "xml")) or bool(getattr(parsed, "entries", []))
    if feed_like:
        feed_kind = "atom" if "atom" in content_type else "rss" if "rss" in content_type else "feed"
        candidates.append({"candidate_url": url, "candidate_type": feed_kind})
        channel_link = None
        if getattr(parsed, "feed", None):
            channel_link = parsed.feed.get("link")
        if isinstance(channel_link, str) and channel_link and channel_link != url:
            candidates.append({"candidate_url": channel_link, "candidate_type": "channel-link"})
    for match in _FEED_LINK_RE.findall(content):
        type_match = re.search(r'type=["\']([^"\']+)["\']', match, re.IGNORECASE)
        href_match = re.search(r'href=["\']([^"\']+)["\']', match, re.IGNORECASE)
        if not href_match:
            continue
        href = urljoin(url, href_match.group(1))
        feed_type = type_match.group(1).lower() if type_match else "feed"
        if any(marker in feed_type for marker in ("rss", "atom")) or href.endswith((".rss", ".atom", ".xml")):
            candidates.append({"candidate_url": href, "candidate_type": feed_type})
    for href in re.findall(r'href=["\']([^"\']+(?:rss|atom|feed|xml)[^"\']*)["\']', content, re.IGNORECASE):
        full = urljoin(url, href)
        if not any(candidate["candidate_url"] == full for candidate in candidates):
            candidates.append({"candidate_url": full, "candidate_type": "heuristic"})
    return title, candidates


def discover_source_candidates(url: str, client: httpx.Client | None = None) -> dict[str, object]:
    owns_client = client is None
    client = client or httpx.Client(timeout=20, follow_redirects=True, headers={"user-agent": _DISCOVERY_USER_AGENT})
    try:
        allowed, robots_reason = _robots_allowed(client, url)
        if not allowed:
            return {
                "query_url": url,
                "title": urlsplit(url).netloc,
                "robots_checked": True,
                "robots_allowed": False,
                "robots_reason": robots_reason,
                "candidates": [],
            }
        response = client.get(url, timeout=20)
        response.raise_for_status()
        content_type = response.headers.get("content-type", "").lower()
        title, candidates = _discover_feed_candidates(url, response.text, content_type)
        return {
            "query_url": url,
            "title": title,
            "robots_checked": True,
            "robots_allowed": True,
            "robots_reason": None,
            "content_type": content_type,
            "candidates": candidates,
        }
    finally:
        if owns_client:
            client.close()


def _future_brief_payload(brief: FutureTechBrief) -> dict[str, object]:
    return {
        "id": brief.id,
        "title": brief.title,
        "classification": brief.classification,
        "related_technology": brief.related_technology,
        "existing_technology": brief.existing_technology,
        "attack_vectors": json.loads(brief.attack_vectors_json or "[]"),
        "threat_actor_use": json.loads(brief.threat_actor_use_json or "[]"),
        "source_notes": json.loads(brief.source_notes_json or "[]"),
        "summary": brief.summary,
        "confidence": brief.confidence,
        "created_at": brief.created_at,
        "updated_at": brief.updated_at,
    }


def _role_update(user: User, role: str) -> None:
    user.role = role


def _users_summary(db):
    users = db.execute(select(User).order_by(User.username)).scalars().all()
    return [
        {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "created_at": user.created_at,
        }
        for user in users
    ]


@app.exception_handler(HTTPException)
def http_exception_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    if exc.status_code == 401:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
