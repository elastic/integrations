"""Stateful mock for the Stamus Networks alerts cursor-progression system test.

Unlike the declarative elastic/stream config used by the default system test,
this mock keeps state across requests and asserts cursor-window invariants that
a plain round-robin response list cannot:

  1. A failed evaluation is retried with the byte-identical window: the CEL
     program checkpoints its cursor with list-valued error events, so even a
     cold-start failure (no persisted cursor yet) resumes the original lookback
     window instead of recomputing it from the current time.
  2. The stamus phase of a window reuses the alert phase's from_date and
     to_date.
  3. Each new window starts exactly at the prior window's to_date.

With EXPECT_DECLARATIONS=false the mock serves the same scenario to an input
whose declaration collection is disabled: any stamus-phase request is an
invariant violation, and each window completes with its alert phase.

The failure scenario serves 503 for the first six requests, which matches the
HTTP client's five retries plus the initial attempt, so the final 503 reaches
the CEL program. The seventh request is the input's next evaluation and must
repeat the identical window to be answered with the recovery event. Any
invariant violation is answered with a persistent 409, whose error events are
indexed on every subsequent poll, so the data stream's document count never
stabilises and the test's hit_count assertion fails.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SUSTAINED_FAILURE_REQUESTS = 6
EXPECT_DECLARATIONS = os.environ.get("EXPECT_DECLARATIONS", "true") == "true"

ALERT_RECOVERY = {
    "event_type": "alert",
    "timestamp": "2024-01-15T17:00:00.000000+0000",
    "src_ip": "198.51.100.30",
    "dest_ip": "203.0.113.30",
    "flow_id": 2019054435055807,
    "alert": {
        "signature": "SN Cursor Recovery Alert",
        "severity": 2,
        "signature_id": 1000006,
        "category": "Unknown Traffic",
    },
}

ALERT_PROGRESSION = {
    "event_type": "alert",
    "timestamp": "2024-01-15T18:00:00.000000+0000",
    "src_ip": "198.51.100.31",
    "dest_ip": "203.0.113.31",
    "flow_id": 2019054435055808,
    "alert": {
        "signature": "SN Cursor Progression Alert",
        "severity": 2,
        "signature_id": 1000007,
        "category": "Unknown Traffic",
    },
}


class CursorState:
    def __init__(self):
        self.lock = threading.Lock()
        self.failed = None
        self.stage = "first_alert"
        self.window_from = None
        self.window_to = None
        self.completed_to = None
        self.alert_requests = 0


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
            STATE.alert_requests += 1
            if STATE.window_from is None:
                STATE.window_from = from_date
                STATE.window_to = to_date
            assert from_date == STATE.window_from and to_date == STATE.window_to, (
                f"failed cold-start window changed across retries: "
                f"{STATE.window_from}/{STATE.window_to} -> {from_date}/{to_date}"
            )
            if STATE.alert_requests <= SUSTAINED_FAILURE_REQUESTS:
                return 503, {"detail": "Service temporarily unavailable."}
            assert STATE.alert_requests == SUSTAINED_FAILURE_REQUESTS + 1, (
                f"unexpected alert request {STATE.alert_requests} in stage {stage}"
            )
            self.complete_alert_phase(to_date, "first_stamus", "second_alert")
            return 200, envelope(ALERT_RECOVERY)
        if stage == "second_alert":
            assert from_date == STATE.completed_to, (
                f"window 2 did not start at the prior to_date: "
                f"{STATE.completed_to} -> {from_date}"
            )
            STATE.window_from = from_date
            STATE.window_to = to_date
            self.complete_alert_phase(to_date, "second_stamus", "steady_alert")
            return 200, envelope(ALERT_PROGRESSION)
        if stage == "steady_alert":
            assert from_date == STATE.completed_to, (
                f"steady window did not start at the prior to_date: "
                f"{STATE.completed_to} -> {from_date}"
            )
            STATE.window_from = from_date
            STATE.window_to = to_date
            self.complete_alert_phase(to_date, "steady_stamus", "steady_alert")
            return 200, envelope()
        raise AssertionError(f"unexpected alert request in stage {stage}")

    def complete_alert_phase(self, to_date, stamus_stage, next_window_stage):
        if EXPECT_DECLARATIONS:
            STATE.stage = stamus_stage
            return
        STATE.completed_to = to_date
        STATE.window_from = None
        STATE.window_to = None
        STATE.stage = next_window_stage

    def handle_stamus(self, from_date, to_date):
        assert EXPECT_DECLARATIONS, "stamus phase requested with declarations disabled"
        stage = STATE.stage
        if stage == "first_stamus":
            assert from_date == STATE.window_from and to_date == STATE.window_to, (
                f"stamus phase did not reuse the recovery window: "
                f"{STATE.window_from}/{STATE.window_to} -> {from_date}/{to_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.window_to = None
            STATE.stage = "second_alert"
            return 200, envelope()
        if stage == "second_stamus":
            assert from_date == STATE.window_from and to_date == STATE.window_to, (
                f"stamus phase did not reuse the progression window: "
                f"{STATE.window_from}/{STATE.window_to} -> {from_date}/{to_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.window_to = None
            STATE.stage = "steady_alert"
            return 200, envelope()
        if stage == "steady_stamus":
            assert from_date == STATE.window_from and to_date == STATE.window_to, (
                f"stamus phase did not reuse the steady window: "
                f"{STATE.window_from}/{STATE.window_to} -> {from_date}/{to_date}"
            )
            STATE.completed_to = to_date
            STATE.window_from = None
            STATE.window_to = None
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