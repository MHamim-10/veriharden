from django.db import models


class FeedSnapshot(models.Model):
    """The last good copy of one public threat feed, refreshed by the worker.

    Pages are always served from these snapshots, never by fetching a feed
    during a request, so visitors cannot make the server fetch anything.
    """

    source = models.CharField(max_length=32, primary_key=True)
    fetched_at = models.DateTimeField(null=True, blank=True)  # last successful fetch
    attempted_at = models.DateTimeField(null=True, blank=True)  # last attempt, successful or not
    ok = models.BooleanField(default=False)
    error = models.CharField(max_length=200, blank=True)
    items = models.JSONField(default=list, blank=True)
    extra = models.JSONField(default=dict, blank=True)

    def __str__(self) -> str:
        return f"{self.source} ({'ok' if self.ok else 'error'})"
