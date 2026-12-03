"""The public status page: ``GET /status`` (a page) and ``GET /api/status`` (the same as JSON). See
:mod:`argus.accounts.status_page`. Public on a server that charges for Argus or shows its home page; incidents
are posted from the owner console (``/api/owner/console/incidents``)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from argus.accounts import status_page

router = APIRouter(tags=["status"])


def _enabled(request: Request) -> None:
    settings = request.app.state.settings
    if not (settings.hosted_plans or settings.home_page):
        raise HTTPException(status_code=404, detail="Not found")


@router.get("/api/status")
async def status_json(request: Request):
    """How Argus is doing: overall, each component, open incidents and those resolved in the last 30 days."""
    _enabled(request)
    return await status_page.snapshot(request.app.state)


@router.get("/status", response_class=HTMLResponse, include_in_schema=False)
async def status_html(request: Request):
    _enabled(request)
    settings = request.app.state.settings
    body = status_page.render(await status_page.snapshot(request.app.state), settings.support_email or "")
    return HTMLResponse(body, headers={"Cache-Control": "no-cache"})
