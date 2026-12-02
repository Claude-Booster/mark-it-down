"""One work budget and one wall-clock budget per document. Exceeding either fails closed."""

import time

from .models import MarkItDownError


class WorkBudget:
    def __init__(self, max_units, max_seconds):
        self.left = max_units
        self.deadline = time.monotonic() + max_seconds
        self.count = 0

    @classmethod
    def from_policy(cls, policy):
        return cls(policy["max_work_units"], policy["max_seconds"])

    def tick(self, units=1):
        self.left -= units
        if self.left < 0:
            raise MarkItDownError("INPUT_TOO_LARGE", "Document exceeds the per-document work limit.")
        self.count += 1
        if not self.count & 255:
            self.check()

    def check(self):
        if time.monotonic() > self.deadline:
            raise MarkItDownError("INPUT_TOO_LARGE", "Document exceeds the per-document time limit.")
