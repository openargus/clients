"""Own one native Reader for the lifetime of an OpenTUI file session."""

import json
import os
from pathlib import Path
import sys


def send(message):
    print(json.dumps(message, separators=(",", ":")), flush=True)


def serve(paths):
    # Prefer the extension built in this checkout to a system installation.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pythonlib"))
    from argusPython import Reader

    if not hasattr(Reader, "set_color_config"):
        raise RuntimeError("rebuild the Argus libraries and Python extension with make")

    with Reader() as reader:
        for path in paths:
            reader.add_file(path)
        records = reader.aggregate("sid saddr daddr proto sport dport", "sid saddr daddr")
        config = os.environ.get("RA_COLOR_CONFIG")
        if config is None:
            default_config = Path.home() / ".racolor.conf"
            if default_config.is_file():
                config = str(default_config)
        if config:
            reader.set_color_config(os.path.expanduser(config))
        send({"type": "ready", "records": records})
        for line in sys.stdin:
            try:
                page = reader.snapshot(**json.loads(line))
                page["rows"] = [dict(zip(reader.snapshot_fields, row)) for row in page["rows"]]
                send({"type": "page", **page})
            except (TypeError, ValueError, IndexError, OverflowError) as exc:
                send({"type": "error", "message": str(exc)})


if __name__ == "__main__":
    try:
        serve(sys.argv[1:])
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        sys.exit(f"Argus reader: {exc}")
