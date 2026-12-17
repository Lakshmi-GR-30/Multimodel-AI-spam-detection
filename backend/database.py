from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
import uuid

import aiosqlite
from pydantic import BaseModel

from config import get_settings


class ScanHistoryRecord(BaseModel):
    scan_id: str
    input_type: str
    overall_score: int
    risk_tier: str
    scam_category: str = ""
    created_at: str


class ScanHistoryResponse(BaseModel):
    scans: List[ScanHistoryRecord]


_DB_INIT_LOCK = asyncio.Lock()


def _resolve_db_path(db_path: Optional[str] = None) -> str:
    return db_path or get_settings().scan_history_db


async def init_db(db_path: Optional[str] = None) -> None:
    """Create the anonymized scan_history SQLite table if it does not exist."""
    path = _resolve_db_path(db_path)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    async with _DB_INIT_LOCK:
        async with aiosqlite.connect(path) as conn:
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    scan_id TEXT PRIMARY KEY,
                    input_type TEXT NOT NULL,
                    overall_score INTEGER NOT NULL,
                    risk_tier TEXT NOT NULL,
                    scam_category TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            await conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_history_created_at ON scan_history(created_at DESC)"
            )
            await conn.commit()


async def log_scan_history(
    *,
    input_type: str,
    overall_score: int,
    risk_tier: str,
    scam_category: str = "",
    scan_id: Optional[str] = None,
    created_at: Optional[str] = None,
    db_path: Optional[str] = None,
) -> ScanHistoryRecord:
    """Persist an anonymized scan summary (no raw user message text or PII)."""
    path = _resolve_db_path(db_path)
    await init_db(path)

    record = ScanHistoryRecord(
        scan_id=scan_id or str(uuid.uuid4()),
        input_type=input_type,
        overall_score=overall_score,
        risk_tier=risk_tier,
        scam_category=scam_category,
        created_at=created_at or datetime.now(timezone.utc).isoformat(),
    )

    async with aiosqlite.connect(path) as conn:
        await conn.execute(
            """
            INSERT INTO scan_history (scan_id, input_type, overall_score, risk_tier, scam_category, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                record.scan_id,
                record.input_type,
                record.overall_score,
                record.risk_tier,
                record.scam_category,
                record.created_at,
            ),
        )
        await conn.commit()
    return record


async def get_recent_scans(limit: int = 20, db_path: Optional[str] = None) -> List[ScanHistoryRecord]:
    """Return the most recent anonymized scan history entries."""
    path = _resolve_db_path(db_path)
    await init_db(path)

    async with aiosqlite.connect(path) as conn:
        conn.row_factory = aiosqlite.Row
        async with conn.execute(
            """
            SELECT scan_id, input_type, overall_score, risk_tier, scam_category, created_at
            FROM scan_history
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (max(1, min(limit, 100)),),
        ) as cursor:
            rows = await cursor.fetchall()

    return [
        ScanHistoryRecord(
            scan_id=row["scan_id"],
            input_type=row["input_type"],
            overall_score=row["overall_score"],
            risk_tier=row["risk_tier"],
            scam_category=row["scam_category"],
            created_at=row["created_at"],
        )
        for row in rows
    ]
