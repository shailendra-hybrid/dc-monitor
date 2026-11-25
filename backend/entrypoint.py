"""
Entrypoint for gunicorn — initializes DB, loads devices, starts scheduler,
then exposes the Flask app.
"""

import os
import logging
from datetime import datetime
from app import app, init_db, load_devices_deferred, poll_all, prune_history

from apscheduler.schedulers.background import BackgroundScheduler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("dcmonitor")

POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "30"))

os.makedirs(os.path.dirname(os.environ.get("DB_PATH", "/data/dcmonitor.db")), exist_ok=True)
init_db()
# Load device list immediately (no SNMP calls), defer MIB detection to first poll
load_devices_deferred()

scheduler = BackgroundScheduler(timezone="Asia/Kolkata")
scheduler.add_job(poll_all, "interval", seconds=POLL_INTERVAL,
                  id="poll", max_instances=1, next_run_time=datetime.now())
scheduler.add_job(prune_history, "interval", hours=6, id="prune")
scheduler.start()

logger.info(f"DC Monitor initialized — polling every {POLL_INTERVAL}s")
