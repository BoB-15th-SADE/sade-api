"""Scan deadline (--analysis-timeout) and per-unit error isolation shared by the Java, Python and .NET adapters."""
import time

DEFAULT_TIMEOUT_SECONDS = 900


class Deadline:
    """Started when the adapter starts; `passed()` turns true once analysis_timeout_seconds have elapsed (0 = no deadline)."""

    def __init__(self, config):
        seconds = (config or {}).get('analysis_timeout_seconds', DEFAULT_TIMEOUT_SECONDS)
        self.at = time.monotonic() + float(seconds) if seconds else None
        self.skipped = {}       # unit kind -> number of units not analysed because of the deadline

    def passed(self):
        return self.at is not None and time.monotonic() > self.at

    def skip(self, unit):
        self.skipped[unit] = self.skipped.get(unit, 0) + 1

    def diagnostics(self):
        return [{'code': 'ANALYSIS_BUDGET_EXCEEDED', 'unit': unit, 'skipped': n,
                 'message': 'Scan deadline (--analysis-timeout) reached: ' + str(n) + ' ' + unit + ' not analysed; see the '
                            'operations or unresolved routes marked with this code.'}
                for unit, n in sorted(self.skipped.items())]


def error_message(what, exc):
    detail = str(exc)[:160]
    return what + ' could not be analysed (' + type(exc).__name__ + (': ' + detail if detail else '') + '); analysis continued without it.'
