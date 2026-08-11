from __future__ import annotations

import importlib
import asyncio

import httpx
import pytest
from fastapi import FastAPI

from spook_shack import service
from spook_shack import intel


@pytest.fixture()
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("SPOOK_SHACK_HOME", str(tmp_path / "spook-shack"))
    import app.db as app_db
    import app.models as app_models
    import app.main as app_main

    importlib.reload(app_db)
    importlib.reload(app_models)
    importlib.reload(service)
    importlib.reload(intel)
    importlib.reload(app_main)
    yield
    importlib.reload(app_db)
    importlib.reload(app_models)
    importlib.reload(service)
    importlib.reload(intel)
    importlib.reload(app_main)


def _app() -> FastAPI:
    plugin_api = importlib.import_module("dashboard.plugin_api")
    app = FastAPI()
    app.include_router(plugin_api.router, prefix="/api/plugins/spook-shack")
    return app


async def _arequest(app: FastAPI, method: str, path: str, **kwargs) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        return await client.request(method, path, **kwargs)


def _request(app: FastAPI, method: str, path: str, **kwargs) -> httpx.Response:
    return asyncio.run(_arequest(app, method, path, **kwargs))


def test_dashboard_routes_render(isolated_home):
    from app.db import Base, SessionLocal, engine
    from app.main import app as full_app, seed_default_data
    from app.models import ReportRun
    from datetime import datetime, timezone
    import uuid

    Base.metadata.create_all(bind=engine)
    report_id = f"report-{uuid.uuid4().hex[:8]}"
    with SessionLocal() as db:
        seed_default_data(db)
        db.add(
            ReportRun(
                id=report_id,
                cadence="weekly",
                start_at="2026-08-01T00:00:00Z",
                end_at="2026-08-07T23:59:59Z",
                title="Spook Shack Weekly Threat Intelligence Draft",
                markdown="# Weekly draft\n\n- Example content\n",
                status="draft",
                created_by="admin",
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            login = await client.post(
                "/login",
                data={"username": "admin", "password": "spookshack-admin"},
            )
            assert login.status_code == 200
            response = await client.get("/")
            sources_response = await client.get("/api/sources")
            sources_new_response = await client.get("/sources/new")
            discover_response = await client.get("/discover")
            source_detail_response = await client.get("/sources/1", params={"q": "phish", "sort": "highest_confidence"})
            source_export_response = await client.get("/sources/1/export", params={"format": "csv", "q": "phish"})
            dashboard_export_response = await client.get("/export", params={"format": "stix", "q": "phish"})
            source_ingest_response = await client.get("/sources/1/ingest")
            ingestions_response = await client.get("/ingestions")
            ingestions_new_response = await client.get("/ingestions/new")
            feed_response = await client.get("/feed")
            notes_response = await client.get("/notes")
            reports_response = await client.get("/reports")
            reports_new_response = await client.get("/reports/new")
            report_detail_response = await client.get(f"/reports/{report_id}")
            report_download_response = await client.get(f"/reports/{report_id}/download", params={"format": "pdf"})
            forecast_response = await client.get("/forecast")
            forecast_new_response = await client.get("/forecast/new")
            forecast_detail_response = await client.get("/forecast/brief/1")
            governance_response = await client.get("/governance")
            governance_user_response = await client.get("/governance/users/1")
            correlation_response = await client.get("/correlation")
            correlation_detail_response = await client.get("/correlation/cluster?cluster_type=domain&cluster_value=example.com")
            item_detail_response = await client.get("/items/1")
            return response, sources_response, sources_new_response, discover_response, source_detail_response, source_export_response, dashboard_export_response, source_ingest_response, ingestions_response, ingestions_new_response, feed_response, notes_response, reports_response, reports_new_response, report_detail_response, report_download_response, forecast_response, forecast_new_response, forecast_detail_response, governance_response, governance_user_response, correlation_response, correlation_detail_response, item_detail_response

    response, sources_response, sources_new_response, discover_response, source_detail_response, source_export_response, dashboard_export_response, source_ingest_response, ingestions_response, ingestions_new_response, feed_response, notes_response, reports_response, reports_new_response, report_detail_response, report_download_response, forecast_response, forecast_new_response, forecast_detail_response, governance_response, governance_user_response, correlation_response, correlation_detail_response, item_detail_response = asyncio.run(run())

    assert response.status_code == 200
    assert "Threat intelligence command center" in response.text
    assert "Dashboard exports" in response.text
    assert "Open import workspace" in response.text
    assert "Feed" in response.text
    assert "Sources" in response.text
    assert sources_response.status_code == 200
    assert "ransomware.live" in sources_response.text
    assert sources_new_response.status_code == 200
    assert "New approved source" in sources_new_response.text
    assert discover_response.status_code == 200
    assert "Find open RSS/Atom sources" in discover_response.text
    assert source_detail_response.status_code == 200
    assert "Export filtered intelligence" in source_detail_response.text
    assert source_export_response.status_code == 200
    assert source_export_response.headers["content-type"].startswith("text/csv")
    assert "source,title,observable_type" in source_export_response.text
    assert dashboard_export_response.status_code == 200
    assert dashboard_export_response.headers["content-type"].startswith("application/json")
    assert '"type": "bundle"' in dashboard_export_response.text
    assert "Queue a manual ingest" in source_ingest_response.text
    assert ingestions_response.status_code == 200
    assert "Scheduled and manual run history" in ingestions_response.text
    assert ingestions_new_response.status_code == 200
    assert "Manual run workspace" in ingestions_new_response.text
    assert feed_response.status_code == 200
    assert "Intel Feed" in feed_response.text
    assert "Analyst notes" in feed_response.text
    assert notes_response.status_code == 200
    assert "Analyst notes" in notes_response.text
    assert reports_response.status_code == 200
    assert "CTI report drafts" in reports_response.text
    assert "Generate due reports" in reports_response.text
    assert "Automatic report cadence" in reports_response.text
    assert reports_new_response.status_code == 200
    assert "Report draft workspace" in reports_new_response.text
    assert report_detail_response.status_code == 200
    assert "Download PDF" in report_detail_response.text
    assert report_download_response.status_code == 200
    assert report_download_response.content.startswith(b"%PDF-")
    assert forecast_response.status_code == 200
    assert "Future attack-vector board" in forecast_response.text
    assert forecast_new_response.status_code == 200
    assert "Forecast brief workspace" in forecast_new_response.text
    assert forecast_detail_response.status_code == 200
    assert "Forecast brief" in forecast_detail_response.text
    assert governance_response.status_code == 200
    assert "Access control and secret hygiene" in governance_response.text
    assert governance_user_response.status_code == 200
    assert "Governance user" in governance_user_response.text
    assert correlation_response.status_code == 200
    assert "Reusable observables and cross-source links" in correlation_response.text
    assert correlation_detail_response.status_code in {200, 404}
    assert item_detail_response.status_code == 200
    assert "Item detail" in item_detail_response.text


def test_dashboard_search_filters_and_sort(isolated_home):
    from app.db import Base, SessionLocal, engine
    from app.main import app as full_app, seed_default_data

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            response = await client.get(
                "/",
                params={"q": "phish", "verdict": "true_positive", "sort": "highest_confidence"},
            )
            return response

    response = asyncio.run(run())

    assert response.status_code == 200
    assert "New phishing lure" in response.text
    assert "ALPHV leak post" not in response.text


def test_seeds_default_sources_and_roadmap(isolated_home):
    with service.connect() as conn:
        sources = service.list_sources(conn)
        overview = service.get_overview(conn, role="analyst")

    assert {item["source_key"] for item in sources} == {
        "ransomware.live",
        "telegram-leaks",
        "tweetfeed",
        "phishhunt",
        "haveibeenpwned",
    }
    assert overview["counts"]["sources"] == 5
    assert len(overview["roadmap"]) == 5
    assert overview["report_outline"][0] == "Executive Summary"


def test_encrypts_credentials_and_round_trips(isolated_home):
    with service.connect() as conn:
        result = service.set_source_credentials(
            conn,
            "haveibeenpwned",
            {"api_key": "super-secret"},
            actor_role="admin",
        )
        token = conn.execute(
            "SELECT encrypted_credentials FROM source_definitions WHERE source_key = ?",
            ("haveibeenpwned",),
        ).fetchone()[0]
        decrypted = service.get_source_credentials(conn, "haveibeenpwned")

    assert result["credential_state"] == "encrypted"
    assert "super-secret" not in token
    assert decrypted == {"api_key": "super-secret"}


def test_generate_due_reports_creates_each_cadence_once(isolated_home):
    with service.connect() as conn:
        created = service.generate_due_reports(conn, actor_role="admin", created_by="scheduler")
        skipped = service.generate_due_reports(conn, actor_role="admin", created_by="scheduler")
        report_runs = service.list_report_runs(conn, limit=20)

    assert {item["cadence"] for item in created} == {"weekly", "monthly", "quarterly", "annual"}
    assert len(created) == 4
    assert skipped == []
    assert len(report_runs) == 4


def test_stix_taxii_export_round_trips_through_import(isolated_home):
    from app.db import SessionLocal
    from app.models import AnalystNote, IntelligenceItem

    from sqlalchemy import func, select

    from app.db import Base, engine
    from app.main import app as full_app, seed_default_data

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)
        pre_items = db.execute(select(func.count(IntelligenceItem.id))).scalar_one()
        pre_notes = db.execute(select(func.count(AnalystNote.id))).scalar_one()

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            export_response = await client.get("/export", params={"format": "taxii", "q": "phish"})
            assert export_response.status_code == 200
            package = export_response.json()
            assert package["collection"]["result_count"] >= 1
            assert package["bundle"]["objects"]
            assert any(obj["type"] == "indicator" and obj.get("x_spook_shack_source_name") for obj in package["bundle"]["objects"])
            assert any(obj["type"] == "observed-data" for obj in package["bundle"]["objects"])
            assert any(obj["type"] == "note" for obj in package["bundle"]["objects"])
            import_response = await client.post("/stix/import", json=package)
            return import_response, package

    import_response, package = asyncio.run(run())
    assert import_response.status_code == 200
    payload = import_response.json()
    assert payload["imported"]["items"] >= 1
    assert payload["imported"]["notes"] >= 1

    with SessionLocal() as db:
        post_items = db.execute(select(func.count(IntelligenceItem.id))).scalar_one()
        post_notes = db.execute(select(func.count(AnalystNote.id))).scalar_one()

    assert post_items > pre_items
    assert post_notes > pre_notes
    assert payload["collection"]["name"] == package["collection"]["name"]


def test_stix_import_preview_shows_side_by_side_diff(isolated_home):
    import json

    from app.db import Base, SessionLocal, engine
    from app.main import app as full_app, seed_default_data
    from app.models import IntelligenceItem

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)
        pre_items = db.query(IntelligenceItem).count()

    bad_bundle = {
        "type": "bundle",
        "id": "bundle--test",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--test",
                "name": "New phishing lure",
                "description": "A lure impersonates software updates and uses credential harvesting.",
                "pattern_type": "stix",
                "pattern": "[url:value = 'hxxps://update-example[.]com']",
                "valid_from": "2026-07-21T00:00:00Z",
                "confidence": 91,
                "labels": ["PhishHunt", "feed", "true_positive", "url"],
                "x_spook_shack_source_name": "PhishHunt",
                "x_spook_shack_source_type": "feed",
                "x_spook_shack_verdict": "true_positive",
                "x_spook_shack_observable_type": "url",
                "x_spook_shack_observable_value": "hxxps://update-example[.]com",
            },
            {
                "type": "note",
                "spec_version": "2.1",
                "id": "note--test",
                "content": "Created from the synthetic diff test.",
                "object_refs": ["indicator--test"],
            },
        ],
    }

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            preview_response = await client.post(
                "/stix/import/preview",
                data={"raw_package_text": json.dumps(bad_bundle)},
            )
            return preview_response

    preview_response = asyncio.run(run())
    assert preview_response.status_code == 200
    assert "Preview package" in preview_response.text
    assert "Incoming object" in preview_response.text
    assert "Existing match" in preview_response.text
    assert "Decision" in preview_response.text

    with SessionLocal() as db:
        post_items = db.query(IntelligenceItem).count()

    assert post_items == pre_items


def test_stix_import_preview_suggests_merge_for_cross_source_duplicates(isolated_home):
    import json

    from app.db import Base, SessionLocal, engine
    from app.main import _stix_package_preview, app as full_app, seed_default_data

    bundle = {
        "type": "bundle",
        "id": "bundle--merge-test",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--merge-test",
                "name": "Shadow phishing lure",
                "description": "Same observable as an existing PhishHunt item, but from a different source.",
                "pattern_type": "stix",
                "pattern": "[url:value = 'hxxps://update-example[.]com']",
                "valid_from": "2026-07-21T00:00:00Z",
                "confidence": 82,
                "labels": ["ShadowFeed", "feed", "true_positive", "url"],
                "x_spook_shack_source_name": "ShadowFeed",
                "x_spook_shack_source_type": "feed",
                "x_spook_shack_verdict": "true_positive",
                "x_spook_shack_observable_type": "url",
                "x_spook_shack_observable_value": "hxxps://update-example[.]com",
            }
        ],
    }

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)
        preview = _stix_package_preview(db, bundle)
        merge_suggestion = preview["merge_suggestions"][0]
        merge_existing_item_id = merge_suggestion["existing_id"]
        merge_object_id = merge_suggestion["incoming_object_id"]

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            response = await client.post(
                "/stix/import/preview",
                data={"raw_package_text": json.dumps(bundle)},
            )
            merge_response = await client.post(
                "/stix/import/form",
                data={
                    "raw_package_text": json.dumps(bundle),
                    "merge_existing_item_id": str(merge_existing_item_id),
                    "merge_object_id": merge_object_id,
                },
            )
            return response, merge_response

    response, merge_response = asyncio.run(run())
    assert response.status_code == 200
    assert "Merge / dedupe suggestions" in response.text
    assert "Merge into existing item" in response.text
    assert "PhishHunt" in response.text
    assert "New phishing lure" in response.text
    assert merge_response.status_code == 200
    assert "Merged into existing item" in merge_response.text


def test_stix_import_merge_action_updates_existing_item_without_creating_duplicate(isolated_home):
    import json

    from app.db import Base, SessionLocal, engine
    from app.main import _stix_package_preview, app as full_app, seed_default_data
    from app.models import AnalystNote, IntelligenceItem

    bundle = {
        "type": "bundle",
        "id": "bundle--merge-test",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--merge-test",
                "name": "Shadow phishing lure",
                "description": "Same observable as an existing PhishHunt item, but from a different source.",
                "pattern_type": "stix",
                "pattern": "[url:value = 'hxxps://update-example[.]com']",
                "valid_from": "2026-07-21T00:00:00Z",
                "confidence": 82,
                "labels": ["ShadowFeed", "feed", "true_positive", "url"],
                "x_spook_shack_source_name": "ShadowFeed",
                "x_spook_shack_source_type": "feed",
                "x_spook_shack_verdict": "true_positive",
                "x_spook_shack_observable_type": "url",
                "x_spook_shack_observable_value": "hxxps://update-example[.]com",
            },
            {
                "type": "note",
                "spec_version": "2.1",
                "id": "note--merge-test",
                "content": "Merged from the ShadowFeed package.",
                "object_refs": ["indicator--merge-test"],
            },
        ],
    }

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)
        pre_items = db.query(IntelligenceItem).count()
        pre_notes = db.query(AnalystNote).count()
        preview = _stix_package_preview(db, bundle)
        merge_suggestion = preview["merge_suggestions"][0]
        merge_existing_item_id = merge_suggestion["existing_id"]
        merge_object_id = merge_suggestion["incoming_object_id"]

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            response = await client.post(
                "/stix/import/form",
                data={
                    "raw_package_text": json.dumps(bundle),
                    "merge_existing_item_id": str(merge_existing_item_id),
                    "merge_object_id": merge_object_id,
                },
            )
            return response

    response = asyncio.run(run())
    assert response.status_code == 200
    assert "Merged into existing item" in response.text
    with SessionLocal() as db:
        post_items = db.query(IntelligenceItem).count()
        post_notes = db.query(AnalystNote).count()
        merged_item = db.get(IntelligenceItem, merge_existing_item_id)
        assert merged_item is not None
        merged_note_texts = [note.note for note in merged_item.notes]

    assert post_items == pre_items
    assert post_notes == pre_notes + 2
    assert any("Merged from ShadowFeed" in note for note in merged_note_texts)
    assert any("Merged from the ShadowFeed package." in note for note in merged_note_texts)


def test_stix_import_rejects_non_importable_bundle_with_error_report(isolated_home):
    import json

    from app.db import Base, SessionLocal, engine
    from app.main import app as full_app, seed_default_data

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)

    bad_bundle = {
        "type": "bundle",
        "id": "bundle--test",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "note",
                "spec_version": "2.1",
                "id": "note--test",
                "content": "Only notes, no importable indicators.",
                "object_refs": [],
            }
        ],
    }

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            response = await client.post(
                "/stix/import/form",
                data={"raw_package_text": json.dumps(bad_bundle)},
            )
            return response

    response = asyncio.run(run())
    assert response.status_code == 200
    assert "Package rejected" in response.text
    assert "No importable indicator or observed-data objects were found." in response.text
    assert "Validation notes" in response.text


def test_stix_import_workspace_uploads_bundle_via_form(isolated_home):
    import json

    from app.db import Base, SessionLocal, engine
    from app.main import app as full_app, seed_default_data
    from app.models import IntelligenceItem

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_data(db)
        pre_items = db.query(IntelligenceItem).count()

    bundle = {
        "type": "bundle",
        "id": "bundle--test",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--test",
                "name": "New phishing lure",
                "description": "A lure impersonates software updates and uses credential harvesting.",
                "pattern_type": "stix",
                "pattern": "[url:value = 'hxxps://update-example[.]com']",
                "valid_from": "2026-07-21T00:00:00Z",
                "confidence": 91,
                "labels": ["PhishHunt", "feed", "true_positive", "url"],
                "x_spook_shack_source_name": "PhishHunt",
                "x_spook_shack_source_type": "feed",
                "x_spook_shack_verdict": "true_positive",
                "x_spook_shack_observable_type": "url",
                "x_spook_shack_observable_value": "hxxps://update-example[.]com",
            },
            {
                "type": "note",
                "spec_version": "2.1",
                "id": "note--test",
                "content": "Created from the synthetic import test.",
                "object_refs": ["indicator--test"],
            },
        ],
    }

    async def run():
        transport = httpx.ASGITransport(app=full_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=True) as client:
            await client.post("/login", data={"username": "admin", "password": "spookshack-admin"})
            page = await client.get("/stix/import")
            upload_response = await client.post(
                "/stix/import/form",
                files={"package_file": ("spook-shack-taxii.json", json.dumps(bundle), "application/json")},
            )
            return page, upload_response

    page, upload_response = asyncio.run(run())
    assert page.status_code == 200
    assert "Validate a STIX/TAXII package" in page.text
    assert upload_response.status_code == 200
    assert "Import complete" in upload_response.text
    assert "Sources created or refreshed" in upload_response.text

    with SessionLocal() as db:
        post_items = db.query(IntelligenceItem).count()

    assert post_items > pre_items


def test_admin_gate_blocks_source_upsert_and_queue(isolated_home):
    response = asyncio.run(
        _arequest(
            _app(),
            "POST",
            "/api/plugins/spook-shack/sources",
            headers={"X-Spook-Shack-Role": "analyst"},
            json={"source_key": "example", "display_name": "Example", "source_type": "api"},
        )
    )
    assert response.status_code == 403

    admin_response = asyncio.run(
        _arequest(
            _app(),
            "POST",
            "/api/plugins/spook-shack/sources",
            headers={"X-Spook-Shack-Role": "admin"},
            json={
                "source_key": "example",
                "display_name": "Example",
                "source_type": "api",
                "policy_note": "demo",
                "rate_limit_note": "demo",
            },
        )
    )
    assert admin_response.status_code == 200
    assert admin_response.json()["source"]["source_key"] == "example"

    queue_response = asyncio.run(
        _arequest(
            _app(),
            "POST",
            "/api/plugins/spook-shack/sources/example/queue",
            headers={"X-Spook-Shack-Role": "analyst"},
            json={"reason": "nope"},
        )
    )
    assert queue_response.status_code == 403


def test_real_connectors_feed_the_correlation_engine(isolated_home):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://api-pro.ransomware.live/victims/recent"):
            assert request.headers.get("X-API-KEY") == "pro-token"
            return httpx.Response(
                200,
                json=[
                    {
                        "victim": "Shared Example Ltd",
                        "group": "Qilin",
                        "attackdate": "2026-07-21",
                        "country": "US",
                        "press": [{"url": "https://phish.example/news"}],
                        "updates": [],
                    }
                ],
            )
        if url.startswith("https://phishunt.io/api/v1/domains"):
            return httpx.Response(
                200,
                json={
                    "count": 1,
                    "results": [
                        {
                            "url": "https://phish.example/login",
                            "domain": "phish.example",
                            "company": "shared example",
                            "date": "2026-07-21T00:00:00+00:00",
                            "first_seen": "2026-07-20T00:00:00+00:00",
                            "ip": "198.51.100.42",
                            "asn": "64496",
                            "org": "Example Hosting",
                            "cert": "Let's Encrypt",
                            "malicious_google": True,
                        }
                    ],
                },
            )
        if url.startswith("https://tweetfeed.live/rss.xml"):
            rss = """<?xml version='1.0' encoding='UTF-8'?>
<rss version='2.0'>
  <channel>
    <title>TweetFeed</title>
    <item>
      <title>IOC drop</title>
      <link>https://phish.example/login</link>
      <guid>tweetfeed-1</guid>
      <pubDate>Mon, 21 Jul 2026 00:00:00 GMT</pubDate>
      <description>Malicious URL https://phish.example/login and host phish.example</description>
    </item>
  </channel>
</rss>"""
            return httpx.Response(200, content=rss.encode("utf-8"), headers={"content-type": "application/rss+xml"})
        if url.startswith("https://haveibeenpwned.com/api/v3/breaches"):
            return httpx.Response(
                200,
                json=[
                    {
                        "Name": "SharedExample",
                        "Title": "Shared Example Breach",
                        "Domain": "phish.example",
                        "BreachDate": "2025-01-01",
                        "AddedDate": "2025-01-02",
                        "DataClasses": ["Email addresses", "Passwords"],
                    }
                ],
            )
        raise AssertionError(f"unexpected request: {url}")

    transport = httpx.MockTransport(handler)

    with service.connect() as conn:
        intel.ensure_intel_schema(conn)
        service.set_source_credentials(conn, "ransomware.live", {"api_key": "pro-token"}, actor_role="admin")
        results = intel.ingest_all_sources(conn, actor_role="admin", transport=transport)
        summary = intel.correlation_summary(conn)
        clusters = intel.cluster_rows(conn, limit=10)
        links = intel.link_rows(conn, limit=10)
        raw_count = conn.execute("SELECT COUNT(*) FROM raw_records").fetchone()[0]
        obs_count = conn.execute("SELECT COUNT(*) FROM normalized_observables").fetchone()[0]

    assert any(item["status"] == "success" for item in results)
    assert raw_count >= 3
    assert obs_count >= 3
    assert summary["shared_clusters"] >= 1
    assert any(cluster["cluster_value"] == "phish.example" and cluster["source_count"] >= 3 for cluster in clusters)
    assert any(link["relation_type"] in {"url_domain", "domain_apex_domain", "email_domain", "same_record"} for link in links)


def test_overview_and_correlation_endpoint_reflect_ingested_data(isolated_home):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://api-pro.ransomware.live/victims/recent"):
            return httpx.Response(200, json=[])
        if url.startswith("https://phishunt.io/api/v1/domains"):
            return httpx.Response(200, json={"count": 0, "results": []})
        if url.startswith("https://tweetfeed.live/rss.xml"):
            rss = """<?xml version='1.0' encoding='UTF-8'?><rss version='2.0'><channel><title>TweetFeed</title></channel></rss>"""
            return httpx.Response(200, content=rss.encode("utf-8"), headers={"content-type": "application/rss+xml"})
        if url.startswith("https://haveibeenpwned.com/api/v3/breaches"):
            return httpx.Response(200, json=[])
        raise AssertionError(f"unexpected request: {url}")

    transport = httpx.MockTransport(handler)

    with service.connect() as conn:
        intel.ensure_intel_schema(conn)
        service.set_source_credentials(conn, "ransomware.live", {"api_key": "pro-token"}, actor_role="admin")
        intel.ingest_all_sources(conn, actor_role="admin", transport=transport)

    response = asyncio.run(
        _arequest(
            _app(),
            "GET",
            "/api/plugins/spook-shack/overview",
            headers={"X-Spook-Shack-Role": "analyst"},
        )
    )
    correlation = asyncio.run(_arequest(_app(), "GET", "/api/plugins/spook-shack/correlation"))

    assert response.status_code == 200
    assert "correlation" in response.json()
    assert correlation.status_code == 200
    assert "summary" in correlation.json()


def test_generic_feed_source_uses_rss_connector(isolated_home):
    rss = """<?xml version='1.0' encoding='UTF-8'?>
<rss version='2.0'>
  <channel>
    <title>Open Research Feed</title>
    <link>https://example.test</link>
    <item>
      <title>New IOC bundle</title>
      <link>https://example.test/ioc</link>
      <guid>feed-1</guid>
      <pubDate>Mon, 21 Jul 2026 00:00:00 GMT</pubDate>
      <description>Observed 198.51.100.23 talking to phish.example</description>
    </item>
  </channel>
</rss>"""

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.test/rss.xml":
            return httpx.Response(200, content=rss.encode("utf-8"), headers={"content-type": "application/rss+xml"})
        raise AssertionError(f"unexpected request: {request.url}")

    transport = httpx.MockTransport(handler)

    with service.connect() as conn:
        intel.ensure_intel_schema(conn)
        service.upsert_source(
            conn,
            {
                "source_key": "custom-feed",
                "display_name": "Custom Feed",
                "source_type": "feed",
                "ingestion_mode": "rss",
                "schedule": "*/5 * * * *",
                "rate_limit_note": "Be polite and cache the feed.",
                "policy_note": "Approved public feed.",
                "credential_hint": "none",
                "enabled": True,
                "url": "https://example.test",
                "feed_url": "https://example.test/rss.xml",
            },
            actor_role="admin",
        )
        result = intel.ingest_source(conn, "custom-feed", actor_role="admin", transport=transport)
        raw_count = conn.execute("SELECT COUNT(*) FROM raw_records WHERE source_key = ?", ("custom-feed",)).fetchone()[0]
        observable_rows = conn.execute(
            "SELECT observable_type, observable_value FROM normalized_observables WHERE source_key = ? ORDER BY observable_type, observable_value",
            ("custom-feed",),
        ).fetchall()

    assert result["status"] == "success"
    assert raw_count == 1
    assert ("domain", "phish.example") in {(row[0], row[1]) for row in observable_rows}
    assert any(row[1] == "https://example.test/ioc" for row in observable_rows)


def test_discover_source_candidates_reads_rss_with_mock_client(isolated_home):
    from app.main import discover_source_candidates

    rss = """<?xml version='1.0' encoding='UTF-8'?>
<rss version='2.0'>
  <channel>
    <title>Open Research Feed</title>
    <link>https://example.test</link>
    <item>
      <title>IOC bundle</title>
      <link>https://example.test/ioc</link>
      <guid>feed-2</guid>
      <description>phish.example</description>
    </item>
  </channel>
</rss>"""
    robots = """User-agent: *
Allow: /
"""

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.test/robots.txt":
            return httpx.Response(200, content=robots.encode("utf-8"), headers={"content-type": "text/plain"})
        if str(request.url) == "https://example.test/feed.xml":
            return httpx.Response(200, content=rss.encode("utf-8"), headers={"content-type": "application/rss+xml"})
        raise AssertionError(f"unexpected request: {request.url}")

    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport, follow_redirects=True, headers={"user-agent": "Spook Shack/CTI"})

    discovery = discover_source_candidates("https://example.test/feed.xml", client=client)

    client.close()

    assert discovery["robots_allowed"] is True
    assert discovery["candidates"]
    assert discovery["candidates"][0]["candidate_url"] == "https://example.test/feed.xml"
    assert discovery["title"] == "Open Research Feed"
