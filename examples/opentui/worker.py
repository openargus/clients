"""Serve pages from one native Argus reader over NDJSON."""

import argparse
from concurrent.futures import Future
import json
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


def read_startup_fields(path):
    """Read only the presentation directive, accumulating fields in file order as ra does."""
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    # Argus joins continued lines after stripping the next line's indentation.
    text = re.sub(r"\\\n[ \t]*", "", text)
    fields = []
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key.strip() != "RA_FIELD_SPECIFIER":
            continue
        value = value.strip()
        if value.startswith(('"', "'")):
            value, closing_quote, _ = value[1:].partition(value[0])
            if not closing_quote:
                raise ValueError("unterminated RA_FIELD_SPECIFIER quote")
        else:
            value = re.split(r"(?:^|\s)(?://|#)", value, maxsplit=1)[0]
        fields.extend(value.replace(",", " ").split())
    return fields


def page_reply(reader, models, line, status=None):
    try:
        request = json.loads(line)
        if not isinstance(request, dict):
            raise TypeError("expected a snapshot request object")
        op = request.pop("op", "page")
        if op == "status" and status is not None:
            return {"type": "status", **status}
        if op == "time":
            count = reader.replay(request["range"])
            changed_at = time.time()
            for config in models.values():
                config.update(generation=config["generation"] + 1, changed_at=changed_at)
            return {"type": "result", "op": op, "model_config": models, "records": count,
                    "time_window": reader.time_window, "message": f"Replayed {count} flows"}
        model = request.pop("model", None)
        index = request.pop("index", 0) if model is None else tuple(models).index(model)
        if not isinstance(index, int) or not 0 <= index < len(models):
            raise ValueError("unknown model index")
        model = tuple(models)[index]
        if op == "model":
            config = models[model]
            key = request.get("key", config["key"])
            expression = request.get("filter", config["filter"])
            label = request.get("label", config["label"])
            if not all(isinstance(s, str) and "\0" not in s for s in (key, expression, label)):
                raise ValueError("model key, filter and label must be text")
            reader.replace_model(index, key, filter=expression, label=label)
            models[model] = {"key": key, "filter": expression, "label": label, "generation": config["generation"] + 1,
                             "from_record": status["records"] if status else 0, "changed_at": time.time()}
            return {"type": "result", "model": model, "config": models[model], "op": op,
                    "message": f"{model}: {key} ({'from now' if status else 'files replayed'})"}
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


def serve_live(reader, models):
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

    Thread(target=exchange, daemon=True).start()
    connections = 0
    state = "Connecting"
    diagnostic = ""

    def respond(item):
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

    if not hasattr(Reader, "start_live"):
        raise RuntimeError("rebuild the Argus libraries and Python extension with make")

    with Reader(filter=input_filter) as reader:
        started = time.time()
        models = {name: {"key": key, "filter": "", "label": "", "generation": 1, "from_record": 0, "changed_at": started}
                  for name, key in MODELS.items()}
        if server:
            reader.add_server(server).start_live(*MODELS.values(), idle_seconds=IDLE_SECONDS, capacity=CAPACITY)
            sources = [{"type": "server", "name": server, "replayable": False}]
            records = 0
        else:
            sources = [add_stored_source(reader, path) for path in paths]
            records = reader.aggregate(*MODELS.values(), time_range=time_range)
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
        try:
            ready["startup_fields"] = read_startup_fields(Path.home() / ".rarc")
        except (OSError, ValueError) as exc:
            ready["startup_warning"] = f"~/.rarc: {exc}"
        send(ready)
        if server:
            return serve_live(reader, models)
        for line in sys.stdin:
            send(page_reply(reader, models, line))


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
