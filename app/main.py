"""Sanera Network Intelligence — satu proses: API (FastAPI) + kolektor terjadwal (APScheduler).

Jalankan dengan SATU worker uvicorn, supaya kolektor tidak berjalan ganda.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI

from app.api import auth, devices, sites
from app.core import db
from app.core.config import get_settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("sanera")


@asynccontextmanager
async def lifespan(_: FastAPI):
    s = get_settings()
    db.init_pool(s.database_url, max_size=s.poll_workers + 10)
    scheduler = None
    if s.collector_enabled:
        from apscheduler.schedulers.background import BackgroundScheduler

        from app.connect.collector import Collector, PgStore, purge_old_metrics

        collector = Collector(PgStore(), workers=s.poll_workers, timeout=s.router_timeout_s)
        scheduler = BackgroundScheduler(timezone="UTC")
        scheduler.add_job(collector.run_once, "interval", seconds=s.poll_interval_s, id="poll",
                          max_instances=1, coalesce=True, next_run_time=datetime.now(timezone.utc))
        scheduler.add_job(purge_old_metrics, "cron", hour=19, minute=10, args=[s.retention_days],
                          id="retention")  # 02:10 WIB
        scheduler.start()
        log.info("kolektor aktif, interval %ss", s.poll_interval_s)
    try:
        yield
    finally:
        if scheduler:
            scheduler.shutdown(wait=False)
        db.close_pool()


app = FastAPI(title="Sanera Network Intelligence", version="0.1.0", lifespan=lifespan)
app.include_router(auth.router)
app.include_router(sites.router)
app.include_router(devices.router)


@app.get("/health", tags=["system"])
def health():
    with db.system_tx() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}
