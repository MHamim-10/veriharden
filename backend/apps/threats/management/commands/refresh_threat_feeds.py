"""python manage.py refresh_threat_feeds: fetch every threat feed now."""

from django.core.management.base import BaseCommand

from apps.threats.services import feed_config, refresh_feed


class Command(BaseCommand):
    help = "Refresh the Threat watch feeds (CISA KEV, CISA advisories, security news)."

    def handle(self, *args, **options):
        for config in feed_config():
            snapshot = refresh_feed(config)
            state = f"{len(snapshot.items)} items" if snapshot.ok else f"failed: {snapshot.error}"
            self.stdout.write(f"{config['id']}: {state}")
