"""SQLite WAL persistence for 90-day SSCC-18 uniqueness and commercial webhook records."""

from __future__ import annotations

import contextlib
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path


class GuardStorage:
    """SQLite WAL storage backend for ASN Guard."""

    def __init__(self, db_path: str | Path = "edi_asn_guard.db") -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sscc18_registry (
                    sscc18 TEXT NOT NULL,
                    shipment_id TEXT NOT NULL,
                    seen_at TEXT NOT NULL,
                    PRIMARY KEY (sscc18, shipment_id)
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_sscc18_seen_at
                ON sscc18_registry (sscc18, seen_at)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )

    def check_and_record_sscc18(
        self,
        sscc_list: list[str],
        shipment_id: str,
        window_days: int = 90,
    ) -> list[tuple[str, str]]:
        """Check if any SSCC-18 was used by another shipment in the last `window_days` days, and record them."""
        if not sscc_list:
            return []
        now = datetime.now(UTC)
        cutoff = (now - timedelta(days=window_days)).isoformat()
        now_iso = now.isoformat()
        duplicates: list[tuple[str, str]] = []

        with contextlib.closing(self._connect()) as conn, conn:
            for sscc in sscc_list:
                row = conn.execute(
                    """
                    SELECT shipment_id FROM sscc18_registry
                    WHERE sscc18 = ? AND shipment_id != ? AND seen_at >= ?
                    LIMIT 1
                    """,
                    (sscc, shipment_id, cutoff),
                ).fetchone()
                if row is not None:
                    duplicates.append((sscc, str(row[0])))
                conn.execute(
                    """
                    INSERT OR REPLACE INTO sscc18_registry (sscc18, shipment_id, seen_at)
                    VALUES (?, ?, ?)
                    """,
                    (sscc, shipment_id, now_iso),
                )
        return duplicates

    def record_webhook_event(self, event_type: str, payload_json: str) -> None:
        """Persist a verified Merchant-of-Record webhook event."""
        now_iso = datetime.now(UTC).isoformat()
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO webhook_events (event_type, payload_json, received_at)
                VALUES (?, ?, ?)
                """,
                (event_type, payload_json, now_iso),
            )
