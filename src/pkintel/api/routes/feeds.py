"""
Feeds API endpoints.
"""

from typing import Any

from fastapi import APIRouter

from pkintel.db import fetch_all, fetch_one

router = APIRouter()


@router.get("/live")
async def get_live_feeds() -> list[dict[str, Any]]:
    """
    Get currently live phishing URLs.
    """
    query = """
        SELECT url, brand, phish_score, first_seen
        FROM urls
        WHERE is_phish = true AND is_live = true
        ORDER BY first_seen DESC
    """
    return fetch_all(query)


@router.get("/stats")
async def get_stats() -> dict[str, int]:
    """
    Get pipeline statistics.
    """
    queries = {
        "total_urls": "SELECT count(*) as c FROM urls",
        "phish_count": "SELECT count(*) as c FROM urls WHERE is_phish = true",
        "kits_collected": "SELECT count(*) as c FROM kits",
        "actors_identified": "SELECT count(*) as c FROM actors",
        "takedowns_sent": "SELECT count(*) as c FROM takedowns WHERE status = 'sent'",
    }
    stats: dict[str, int] = {}
    for name, query in queries.items():
        row = fetch_one(query)
        if row is None:
            raise RuntimeError(f"Missing count for {name}")
        stats[name] = row["c"]
    return stats


@router.get("/recent")
async def get_recent_triaged() -> list[dict[str, Any]]:
    """
    Get most recent 50 triaged URLs.
    """
    query = """
        SELECT url, brand, is_phish, triage_state, triaged_at
        FROM urls
        WHERE triage_state = 'triaged'
        ORDER BY triaged_at DESC
        LIMIT 50
    """
    return fetch_all(query)


@router.get("/takedowns")
async def get_takedown_logs() -> list[dict[str, Any]]:
    """
    Get recent sent takedown email logs.
    """
    query = """
        SELECT t.id, t.target_type, t.contact, t.subject, t.body, t.status, t.sent_at, u.url
        FROM takedowns t
        LEFT JOIN urls u ON t.url_id = u.id
        ORDER BY t.sent_at DESC NULLS LAST, t.id DESC
        LIMIT 50
    """
    return fetch_all(query)
