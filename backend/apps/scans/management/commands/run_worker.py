"""python manage.py run_worker [--once]

Claims queued scans from the database and runs them, one at a time.
--once processes everything currently queued and exits (used by tests).
"""

from __future__ import annotations

import signal
import time

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import close_old_connections, connection

from apps.scans.services import claim_next_scan, execute_scan, fail_stuck_scans


class Command(BaseCommand):
    help = "Run the VeriHarden scan worker."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Process queued scans, then exit.")

    def handle(self, *args, **options):
        stopping = {"flag": False}

        def request_stop(signum, frame):
            stopping["flag"] = True

        previous = {sig: signal.signal(sig, request_stop) for sig in (signal.SIGTERM, signal.SIGINT)}
        try:
            self._loop(stopping, options["once"])
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    def _loop(self, stopping, once: bool) -> None:
        poll = settings.VERIHARDEN["WORKER_POLL_SECONDS"]
        if not once:
            self.stdout.write("Scan worker started.")
        while not stopping["flag"]:
            if not connection.in_atomic_block:
                close_old_connections()  # managed Postgres may drop idle connections
            fail_stuck_scans()
            scan = claim_next_scan()
            if scan is not None:
                self.stdout.write(f"Assessing {scan.hostname} (scan {scan.pk})")
                result = execute_scan(scan)
                self.stdout.write(f"Scan {scan.pk} finished: {result.status} {result.error_code}".rstrip())
                continue
            if once:
                break
            time.sleep(poll)
        if not once:
            self.stdout.write("Scan worker stopped.")
