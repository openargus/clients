"""Check a clean or staged CLI build without connecting to a database."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, default=Path(__file__).resolve().parents[2] / "bin")
    parser.add_argument("--mysql", action="store_true", help="expect MySQL/MariaDB")
    parser.add_argument("--postgresql", action="store_true", help="expect PostgreSQL")
    args = parser.parse_args()
    bindir = args.bindir.resolve()
    shared = ("rasql", "rasqlinsert", "rasqltimeindex")
    sql = args.mysql or args.postgresql

    def run(program, *options):
        return subprocess.run([bindir / program, "-X", *options], text=True,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=10)

    def rejected(program, message, *options):
        result = run(program, *options)
        assert result.returncode == 1 and message in result.stderr, (program, result)
        assert "test_user" not in result.stderr + result.stdout, result

    for program in (*shared, "rasqlcheckconf"):
        expected = args.mysql if program == "rasqlcheckconf" else sql
        assert (bindir / program).is_file() == expected, program
        if expected:
            help_text = run(program, "-h").stdout
            assert ("mysql://" in help_text) == args.mysql, program
            assert ("postgres://" in help_text) == (args.postgresql and program in shared), program

    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "rarc"
        for driver, scheme, flag, enabled in (
                ("MySQL", "mysql", "mysql", args.mysql),
                ("PostgreSQL", "postgres", "postgresql", args.postgresql),
                ("PostgreSQL", "postgresql", "postgresql", args.postgresql)):
            uri = f"{scheme}://test_user@localhost:1/unused/flows"
            config.write_text(f"RA_DATABASE={uri}\n")
            if enabled:
                if args.mysql and driver == "PostgreSQL":
                    rejected("rasqlcheckconf", "does not support PostgreSQL input", "-r", uri)
                continue
            message = f"{driver} unavailable in this build (rebuild with --with-{flag})"
            for program in ("ra", "ratop", "rabehave"):
                rejected(program, message, "-r", uri)
            rejected("ra", message, "-w", uri)
            if sql:
                rejected("rasql", message, "-r", uri)
                for program in ("rasqlinsert", "rasqltimeindex"):
                    rejected(program, message, "-w", uri)
                for program in (*shared, "rasqlcheckconf"):
                    if (bindir / program).is_file():
                        rejected(program, message, "-F", config)
                for program in ("rascore", "rasrvs"):
                    rejected(program, message, "-M", f"baseline={uri}")
    print(f"PASS SQL command availability and diagnostics (MySQL={args.mysql}, PostgreSQL={args.postgresql})")


if __name__ == "__main__":
    main()
