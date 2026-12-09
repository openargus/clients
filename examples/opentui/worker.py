"""Serve pages from one native Argus reader over NDJSON."""

import argparse
from concurrent.futures import Future
import json
import math
import os
from pathlib import Path
from queue import Empty, Queue
import re
import sys
from threading import Event, Thread
import time
from sources import add_stored_source


MODELS = {"flows": "sid saddr daddr proto sport dport", "host-pairs": "sid saddr daddr"}
IDLE_SECONDS = 60
CAPACITY = 65536


def send(message):
    print(json.dumps(message, separators=(",", ":")), flush=True)


def read_startup_config(path):
    settings = {"startup_fields": [], "correlate_events": False}
    if not path.is_file():
        return settings
    text = path.read_text(encoding="utf-8", errors="replace")
    # Argus joins continued lines after stripping the next line's indentation.
    text = re.sub(r"\\\n[ \t]*", "", text)
    fields_valid = True
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or key not in ("RA_FIELD_SPECIFIER", "RA_CORRELATE_EVENTS"):
            continue
        value = value.strip()
        if value.startswith(('"', "'")):
            value, closing_quote, _ = value[1:].partition(value[0])
            if not closing_quote:
                settings["startup_warning"] = f"~/.rarc: unterminated {key} quote"
                if key == "RA_FIELD_SPECIFIER":
                    settings["startup_fields"] = []
                    fields_valid = False
                continue
        else:
            value = re.split(r"(?:^|\s)(?://|#)", value, maxsplit=1)[0]
        if key == "RA_CORRELATE_EVENTS":
            settings["correlate_events"] = value.lower().startswith("yes")
        elif fields_valid:
            settings["startup_fields"].extend(value.replace(",", " ").split())
    return settings


def page_reply(reader, models, line, status=None):
    try:
        request = json.loads(line)
        if not isinstance(request, dict):
            raise TypeError("expected a snapshot request object")
        op = request.pop("op", "page")
        if op == "status" and status is not None:
            return {"type": "status", **status}
        if op == "time":
            if status and status.get("replay_state") == "Playing":
                raise ValueError("finish playback before changing time (:U 0)")
            count = reader.replay(request["range"])
            changed_at = time.time()
            for config in models.values():
                config.update(generation=config["generation"] + 1, changed_at=changed_at)
            return {"type": "result", "op": op, "model_config": models, "records": count,
                    "time_window": reader.time_window, "message": f"Replayed {count} flows"}
        if op == "play":
            if not status or "replay_state" not in status:
                raise ValueError("event-time playback requires stored input")
            rate = float(request["rate"])
            if not math.isfinite(rate) or (rate != 0 and not 0.001 <= rate <= 1000000):
                raise ValueError("playback rate must be 0 or between 0.001 and 1000000")
            if rate == 0 and status["replay_state"] != "Playing":
                raise ValueError("no playback in progress")
            return {"type": "result", "op": op, "rate": rate,
                    "message": f"Playback {rate:g}×" if rate else "Finishing playback"}
        model = request.pop("model", None)
        index = request.pop("index", 0) if model is None else tuple(models).index(model)
        if not isinstance(index, int) or not 0 <= index < len(models):
            raise ValueError("unknown model index")
        model = tuple(models)[index]
        if op == "retention":
            if not status or "connections" not in status:
                raise ValueError("arrival retention applies only to live models")
            current = models[model]
            idle = request.get("idle_seconds", current["idle_seconds"])
            capacity = request.get("capacity", current["capacity"])
            reader.set_retention(index, idle_seconds=idle, capacity=capacity)
            current.update(idle_seconds=idle, capacity=capacity, retention_from_record=status["records"],
                           retention_changed_at=time.time())
            return {"type": "result", "op": op, "model": model, "config": current,
                    "message": f"{model}: idle {idle}s, capacity {capacity}"}
        if op == "model":
            config = models[model]
            key = request.get("key", config["key"])
            expression = request.get("filter", config["filter"])
            label = request.get("label", config["label"])
            if not all(isinstance(s, str) and "\0" not in s for s in (key, expression, label)):
                raise ValueError("model key, filter and label must be text")
            reader.replace_model(index, key, filter=expression, label=label)
            live = status and "connections" in status
            models[model] = {**config, "key": key, "filter": expression, "label": label, "generation": config["generation"] + 1,
                             "from_record": status["records"] if live else 0, "changed_at": time.time()}
            return {"type": "result", "model": model, "config": models[model], "op": op,
                    "message": f"{model}: {key} ({'from now' if live else 'files replayed'})"}
        if op == "export":
            count = reader.export(request["path"], index, request.get("filter", ""),
                                  request.get("sort", "pkts"), request.get("reverse", False))
            return {"type": "result", "op": op, "message": f"Wrote {count} aggregates to {request['path']}"}
        if op != "page":
            raise ValueError(f"unknown operation: {op}")
        fields = request.pop("fields", None)
        if fields is None:
            fields = reader.snapshot_fields
        elif isinstance(fields, str):
            fields = fields.split()
        page = reader.snapshot(index, fields=fields, **request)
        page["rows"] = [dict(zip(fields, row)) for row in page["rows"]]
        return {"type": "page", "model": model, "config": models[model], "time_window": reader.time_window,
                **page, **(status or {})}
    except (TypeError, ValueError, KeyError, IndexError, OSError, OverflowError) as exc:
        return {"type": "error", "message": str(exc), **(status or {})}


def start_exchange():
    # The reader stays on this thread. The pipe thread blocks on slow consumers;
    # at most one owned reply is in flight, regardless of the input/report rate.
    requests = Queue(maxsize=1)
    closed = Event()

    def exchange():
        try:
            with os.fdopen(os.dup(sys.stdin.fileno()), encoding="utf-8") as stream:
                for line in stream:
                    result = Future()
                    requests.put((line, result))
                    send(result.result())
        except BrokenPipeError:
            pass
        finally:
            closed.set()
            requests.put(None)

    Thread(target=exchange, daemon=True).start()
    return requests, closed


def serve_stored(reader, models, records):
    requests, closed = start_exchange()
    status = {"replay_state": "Complete", "records": records}

    def respond(item):
        line, future = item
        result = page_reply(reader, models, line, status)
        if result.get("op") == "time":
            status.clear()
            status.update(replay_state="Complete", records=result["records"])
        if result.get("op") == "play":
            if status["replay_state"] != "Playing":
                changed_at = time.time()
                for name, config in models.items():
                    models[name] = dict(config, generation=config["generation"] + 1, changed_at=changed_at)
                result["model_config"] = models.copy()
            status["rate"] = result["rate"]
        future.set_result(result)
        return result.get("op")

    def report(count, event_us):
        status.update(records=count, event_time_us=event_us)
        try:
            item = requests.get_nowait()
            if item:
                respond(item)
        except Empty:
            pass
        return False if closed.is_set() else status["rate"]

    while not closed.is_set():
        item = requests.get()
        if item is None:
            break
        previous_count = status["records"]
        previous_models = models.copy()
        if respond(item) == "play":
            status.update(replay_state="Playing", detail="", records=0)
            try:
                status["records"] = reader.play(status["rate"], report)
                status["replay_state"] = "Complete"
            except (OSError, ValueError) as exc:
                models.update(previous_models)
                status.update(replay_state="Failed", records=previous_count, detail=str(exc))
            status.pop("event_time_us", None)
            status.pop("rate", None)


def serve_live(reader, models):
    requests, closed = start_exchange()
    connections = 0
    state = "Connecting"
    diagnostic = ""

    def respond(item):
        if item is None:
            return
        line, future = item
        status = dict(reader.live_status(), state=state, connections=connections,
                      detail=diagnostic, local_filter_fallback=reader.remote_filter_fallback)
        future.set_result(page_reply(reader, models, line, status))

    def report():
        nonlocal state, connections, diagnostic
        if state != "Connected":
            state, diagnostic = "Connected", ""
            connections += 1
        try:
            respond(requests.get_nowait())
        except Empty:
            pass
        return not closed.is_set()

    delay = 1
    while not closed.is_set():
        state = "Connecting"
        try:
            reader.follow(report)
            diagnostic = "Source closed"
        except (OSError, ValueError) as exc:
            diagnostic = str(exc)
        if state == "Connected":
            delay = 1
        state = "Reconnecting"
        retry_at = time.monotonic() + delay
        while not closed.is_set() and (remaining := retry_at - time.monotonic()) > 0:
            try:
                respond(requests.get(timeout=min(remaining, 0.5)))
            except Empty:
                reader.live_status()  # expiry also advances during a source outage
        delay = min(30, delay * 2)


def serve(paths, server=None, input_filter="", time_range=""):
    # Prefer the extension built in this checkout to a system installation.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pythonlib"))
    from argusPython import Reader

    if not hasattr(Reader, "play"):
        raise RuntimeError("rebuild the Argus libraries and Python extension with make")

    try:
        settings = read_startup_config(Path.home() / ".rarc")
    except OSError as exc:
        settings = {"correlate_events": False, "startup_warning": f"~/.rarc: {exc}"}
    correlate_events = settings["correlate_events"]
    with Reader(filter=input_filter) as reader:
        started = time.time()
        models = {name: {"key": key, "filter": "", "label": "", "generation": 1, "from_record": 0, "changed_at": started}
                  for name, key in MODELS.items()}
        if server:
            reader.add_server(server).start_live(*MODELS.values(), idle_seconds=IDLE_SECONDS, capacity=CAPACITY,
                                                 correlate_events=correlate_events)
            for config in models.values():
                config.update(idle_seconds=IDLE_SECONDS, capacity=CAPACITY, retention_from_record=0, retention_changed_at=started)
            sources = [{"type": "server", "name": server, "replayable": False}]
            records = 0
        else:
            sources = [add_stored_source(reader, path) for path in paths]
            records = reader.aggregate(*MODELS.values(), time_range=time_range, correlate_events=correlate_events)
        config = os.environ.get("RA_COLOR_CONFIG")
        if config is None:
            default_config = Path.home() / ".racolor.conf"
            if default_config.is_file():
                config = str(default_config)
        if config:
            reader.set_color_config(os.path.expanduser(config))
        ready = {"type": "ready", "records": records, "fields": reader.print_fields,
                 "sort_fields": reader.sort_fields, "models": MODELS, "model_config": models, "time_window": reader.time_window,
                 "input_filter": input_filter, "sources": [s["name"] for s in sources], "source_info": sources,
                 "source_type": "server" if server else "files", "correction": False,
                 "idle_seconds": IDLE_SECONDS if server else 0, "capacity": CAPACITY if server else None}
        ready.update(settings)
        send(ready)
        if server:
            return serve_live(reader, models)
        return serve_stored(reader, models, records)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("-S", dest="server")
    cli.add_argument("-t", dest="time_range", default="")
    cli.add_argument("--input-filter", default="")
    cli.add_argument("paths", nargs="*")
    args = cli.parse_args()
    if bool(args.paths) == bool(args.server):
        cli.error("provide files or one -S server")
    try:
        if args.server and args.time_range:
            cli.error("historical time selection requires a stored source")
        serve(args.paths, args.server, args.input_filter, args.time_range)
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        sys.exit(f"Argus reader: {exc}")
