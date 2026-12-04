"""Stateful mock for the Stamus Networks alerts cursor-progression system test.

Unlike the declarative elastic/stream config used by the default system test,
this mock keeps state across requests and asserts cursor-window invariants that
a plain round-robin response list cannot:

  1. The alert and stamus phases of a window share the same from_date.
  2. Each new window starts exactly at the prior window's to_date.
  3. After a failed evaluation, the retry evaluation starts at the identical
     from_date of the failed window (the input reverts to the cursor state
     prior to the eval) instead of recomputing a fresh lookback window.

The sustained failure serves 503 for every request that repeats the failed
window's exact from_date/to_date pair, which covers the whole failing
evaluation regardless of how many HTTP-level retries the client performs. The
retry evaluation is recognised by its recomputed to_date (the eval interval
guarantees it drifts by more than the tolerance below) and is answered with the
recovery event. Any invariant violation is answered with a persistent 409,
whose error events are indexed on every subsequent poll, so the data stream's
document count never stabilises and the test's hit_count assertion fails.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TO_DATE_DRIFT_TOLERANCE_MS = 1000

ALERT_WINDOW_ONE = {
    "event_type": "alert",
    "timestamp": "2024-01-15T17:00:00.000000+0000",
    "src_ip": "198.51.100.30",
    "dest_ip": "203.0.113.30",
    "flow_id": 2019054435055807,
    "alert": {
        "signature": "SN Cursor Baseline Alert",
        "severity": 2,
        "signature_id": 1000006,
        "category": "Unknown Traffic",
    },
}

ALERT_RECOVERY = {
    "event_type": "alert",
    "timestamp": "2024-01-15T18:00:00.000000+0000",
    "src_ip": "198.51.100.31",
    "dest_ip": "203.0.113.31",
    "flow_id": 2019054435055808,
    "alert": {
        "signature": "SN Cursor Recovery Alert",
        "severity": 2,
        "signature_id": 1000007,
        "category": "Unknown Traffic",
    },
}

ALERT_PROGRESSION = {
    "event_type": "alert",
    "timestamp": "2024-01-15T19:00:00.000000+0000",
    "src_ip": "198.51.100.32",
    "dest_ip": "203.0.113.32",
    "flow_id": 2019054435055809,
    "alert": {
        "signature": "SN Cursor Progression Alert",
        "severity": 2,
        "signature_id": 1000008,
        "category": "Unknown Traffic",
    },
}


class CursorState:
    def __init__(self):
        self.lock = threading.Lock()
        self.failed = None
        self.reset()

    def reset(self):
        self.stage = "first_alert"
        self.window_from = None
        self.completed_to = None
        self.failed_from = None
        self.failed_to = None
        self.fail_count = 0


STATE = CursorState()


def envelope(event=None):
    results = [] if event is None else [event]
    return {
        "count": len(results),
        "next": None,
        "previous": None,
        "results": results,
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        with STATE.lock:
            if STATE.failed is not None:
                self.respond(409, {"detail": STATE.failed})
                return

            try:
                status, body = self.handle_request()
            except (AssertionError, KeyError, TypeError, ValueError) as error:
                STATE.failed = str(error)
                print(f"cursor assertion failed: {STATE.failed}", flush=True)
                self.respond(409, {"detail": STATE.failed})
                return

            self.respond(status, body)

    def handle_request(self):
        request = urlparse(self.path)
        assert request.path == "/rest/rules/es/events_tail/", (
            f"unexpected path: {request.path}"
        )
        assert self.headers.get("Authorization") == "Token test-token", (
            "missing or invalid authorization"
        )

        query = parse_qs(request.query)
        assert query["page_number"] == ["1"], f"unexpected page: {query}"
        assert query["page_size"] == ["2"], f"unexpected page size: {query}"

        phase = query["qfilter"][0]
        from_date = query["from_date"][0]
        to_date = query["to_date"][0]
        assert int(to_date) >= int(from_date), f"inverted window: {from_date} -> {to_date}"

        if phase == "event_type:alert":
            return self.handle_alert(from_date, to_date)
        if phase == "event_type:stamus":
            return self.handle_stamus(from_date, to_date)
        raise AssertionError(f"unexpected phase: {phase}")

    def handle_alert(self, from_date, to_date):
        stage = STATE.stage
        if stage == "first_alert":
            STATE.window_from = from_date
            STATE.stage = "first_stamus"
            return 200, envelope(ALERT_WINDOW_ONE)
        if stage == "second_alert":
            assert from_date == STATE.completed_to, (
                f"window 2 did not start at the prior to_date: "
                f"{STATE.completed_to} -> {from_date}"
            )
            STATE.failed_from = from_date
            STATE.failed_to = to_date
            STATE.fail_count = 0
            STATE.stage = "failing"
            return 503, {"detail": "Service temporarily unavailable."}
        if stage == "failing":
            return self.handle_failing_alert(from_date, to_date)
        if stage == "third_alert":
            assert from_date == STATE.completed_to, (
                f"window 3 did not start at the prior to_date: "
                f"{STATE.completed_to} -> {from_date}"
            )
            STATE.window_from = from_date
            STATE.stage = "third_stamus"
            return 200, envelope(ALERT_PROGRESSION)
        if stage == "steady_alert":
            assert from_date == STATE.completed_to, (
                f"steady window did not start at the prior to_date: "
                f"{STATE.completed_to} -> {from_date}"
            )
            STATE.window_from = from_date
            STATE.stage = "steady_stamus"
            return 200, envelope()
        raise AssertionError(f"unexpected alert request in stage {stage}")

    def handle_failing_alert(self, from_date, to_date):
        assert from_date == STATE.failed_from, (
            f"failed window from_date changed (cursor was not retained): "
            f"{STATE.failed_from} -> {from_date}"
        )
        if abs(int(to_date) - int(STATE.failed_to)) <= TO_DATE_DRIFT_TOLERANCE_MS:
            # Same evaluation: the HTTP client is re-sending the identical
            # request after an internal retry.
            STATE.fail_count += 1
            assert STATE.fail_count < 100, "sustained failure did not terminate"
            return 503, {"detail": "Service temporarily unavailable."}

        # New evaluation: the to_date was recomputed from the current time while
        # the from_date was retained from the persisted cursor. Serve the
        # recovery event for this window.
        STATE.window_from = from_date
        STATE.stage = "retry_stamus"
        return 200, envelope(ALERT_RECOVERY)

    def handle_stamus(self, from_date, to_date):
        stage = STATE.stage
        if stage == "first_stamus":
            assert from_date == STATE.window_from, (
                f"stamus phase did not reuse the alert window: "
                f"{STATE.window_from} -> {from_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.stage = "second_alert"
            return 200, envelope()
        if stage == "retry_stamus":
            assert from_date == STATE.window_from, (
                f"stamus phase did not reuse the recovery window: "
                f"{STATE.window_from} -> {from_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.stage = "third_alert"
            return 200, envelope()
        if stage == "third_stamus":
            assert from_date == STATE.window_from, (
                f"stamus phase did not reuse the progression window: "
                f"{STATE.window_from} -> {from_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.stage = "steady_alert"
            return 200, envelope()
        if stage == "steady_stamus":
            assert from_date == STATE.window_from, (
                f"stamus phase did not reuse the steady window: "
                f"{STATE.window_from} -> {from_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.stage = "steady_alert"
            return 200, envelope()
        raise AssertionError(f"unexpected stamus request in stage {stage}")

    def respond(self, status, body):
        encoded = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):
        print(format % args, flush=True)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8091"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()