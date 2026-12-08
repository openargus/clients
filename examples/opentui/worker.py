"""Own one native Reader for the lifetime of an OpenTUI file session."""

import json
from pathlib import Path
import sys


def send(message):
    print(json.dumps(message, separators=(",", ":")), flush=True)


def serve(paths):
    # Prefer the extension built in this checkout to a system installation.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pythonlib"))
    from argusPython import Reader

    if not hasattr(Reader, "aggregate"):
        raise RuntimeError("rebuild the Python extension with make -C pythonlib")

    with Reader() as reader:
        for path in paths:
            reader.add_file(path)
        records = reader.aggregate("sid saddr daddr proto sport dport", "sid saddr daddr")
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
