"""Own one native Reader for the lifetime of an OpenTUI file session."""

import json
import os
from pathlib import Path
import re
import sys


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


def serve(paths):
    # Prefer the extension built in this checkout to a system installation.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pythonlib"))
    from argusPython import Reader

    if not hasattr(Reader, "print_fields"):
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
        ready = {"type": "ready", "records": records, "fields": reader.print_fields}
        try:
            ready["startup_fields"] = read_startup_fields(Path.home() / ".rarc")
        except (OSError, ValueError) as exc:
            ready["startup_warning"] = f"~/.rarc: {exc}"
        send(ready)
        for line in sys.stdin:
            try:
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise TypeError("expected a snapshot request object")
                fields = request.pop("fields", None)
                if fields is None:
                    fields = reader.snapshot_fields
                elif isinstance(fields, str):
                    fields = fields.split()
                page = reader.snapshot(fields=fields, **request)
                page["rows"] = [dict(zip(fields, row)) for row in page["rows"]]
                send({"type": "page", **page})
            except (TypeError, ValueError, IndexError, OverflowError) as exc:
                send({"type": "error", "message": str(exc)})


if __name__ == "__main__":
    try:
        serve(sys.argv[1:])
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        sys.exit(f"Argus reader: {exc}")
