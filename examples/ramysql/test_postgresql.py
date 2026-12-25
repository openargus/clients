"""Run with PGDATABASE set to a disposable database and libpq connection settings."""
import concurrent.futures
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from urllib.parse import quote
import uuid

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("ARGUS_BINDIR", ROOT / "bin"))
FIXTURE = ROOT / "pythonlib/test/argus.2024.01.09.out"
SCHEMA = "argus_test_" + uuid.uuid4().hex
os.environ["TZ"] = "UTC"


def run(*args, fails=False):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=45)
    if result.returncode < 0 or bool(result.returncode) != fails:
        raise AssertionError(f"{args} exited {result.returncode}\n{result.stderr}")
    return result.stderr if fails else result.stdout.strip()


def sql(statement):
    return run("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", statement)


def target(name, schema=SCHEMA):
    table = f"{schema}.{name}" if schema else name
    return f"postgres:///{quote(os.environ['PGDATABASE'], safe='')}/{table}"


def writer(name, *opts, src=FIXTURE, mask="none", fields="stime pkts bytes", count=2,
           schema=SCHEMA):
    return [BIN / "rasqlinsert", "-X", "-nn", "-r", src, "-N", str(count),
            "-m", *mask.split(), "-s", *fields.split(), *opts, "-w", target(name, schema), "--", "ip"]


def read(name, *args, program="rasql", fails=False, schema=SCHEMA):
    return run(BIN / program, "-X", "-nn", "-c,", "-L", "-1", "-r", target(name, schema),
               *args, fails=fails)


def records(data):
    while data:
        size = int.from_bytes(data[2:4], "big") * 4
        assert 4 <= size <= len(data)
        yield data[:size]
        data = data[size:]


def test_create_database():
    # Run only on a disposable cluster. Exercise libpq decoding and identifier
    # quoting with a name that cannot be used as an unquoted SQL identifier.
    db = "Argus test_" + uuid.uuid4().hex
    uri = f"postgres:///{quote(db, safe='')}/argus_%Y_%m_%d?application_name=argus_test"
    exists = f"SELECT count(*) FROM pg_database WHERE datname='{db}'"
    assert sql(exists) == "0"

    def insert(*modes):
        return [BIN / "rasqlinsert", "-X", "-n", "-r", FIXTURE, "-N", "2",
                "-m", "none", "-M", *modes, "time", "1d", "-s", "stime", "pkts",
                "bytes", "-w", uri, "--", "ip"]

    reader = [BIN / "rasql", "-X", "-nn", "-L", "-1", "-c,", "-r", uri,
              "-M", "time", "1d", "-t", "2024/01/09", "-s", "sport"]
    try:
        run(*reader, fails=True)
        run(*insert("nocreate"), fails=True)
        run(*insert("drop", "nocreate"), fails=True)
        run(BIN / "rasqlinsert", "-X", "-M", "rewrite", "time", "1d",
            "-t", "2024/01/09", "-w", uri, fails=True)
        assert sql(exists) == "0"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: run(*insert()), range(2)))
        assert sorted(run(*reader).splitlines()) == ["57429", "57429", "58707", "58707"]
        run(*insert("drop"))
        assert sorted(run(*reader).splitlines()) == ["57429", "58707"]
    finally:
        sql(f'DROP DATABASE IF EXISTS "{db}"')
    print("PASS concurrent database creation, daily tables, drop and nocreate")


def test_default_schema():
    missing = "SELECT to_regnamespace('argus') IS NULL"
    if sql(missing) != "t":
        print("SKIP first use of the default schema (argus already exists)")
        return
    pattern = SCHEMA + "_%Y_%m_%d"
    daily = SCHEMA + "_2024_01_09"
    flat = SCHEMA + "_flat"
    try:
        read(flat, schema=None, fails=True)
        run(*writer(flat, "-M", "nocreate", schema=None), fails=True)
        run(BIN / "rasqlinsert", "-X", "-M", "rewrite", "-w", target(flat, None), fails=True)
        run(*writer(flat, schema="argus"), fails=True)
        assert sql(missing) == "t"

        # Distinct first tables take distinct table locks in the same schema.
        commands = [writer(pattern, "-M", "time", "1d", schema=None),
                    writer(flat, schema=None)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda cmd: run(*cmd), commands))
        assert sql(f"SELECT count(*) FROM argus.{daily}") == "2"
        assert sql(f"SELECT count(*) FROM argus.{flat}") == "2"
        ports = read(pattern, "-M", "time", "1d", "-t", "2024/01/09", "-s", "sport", schema=None)
        assert sorted(ports.splitlines()) == ["57429", "58707"]
        run(*writer(flat, "-M", "nocreate", schema=None))
        assert sql(f"SELECT count(*) FROM argus.{flat}") == "4"
    finally:
        sql(f"DROP TABLE IF EXISTS argus.{daily}, argus.{flat}")
        sql("DROP SCHEMA IF EXISTS argus RESTRICT")
    print("PASS default schema creation, daily replay, concurrent first use and nocreate")


def test(directory):
    schema = SCHEMA
    with FIXTURE.open("rb") as f:
        header, first, second = list(records(f.read(1712)))
    assert (len(header), len(first), len(second)) == (128, 792, 792)
    one, two = directory / "one.argus", directory / "two.argus"
    one.write_bytes(header + first)
    two.write_bytes(header + second)
    fields = "stime sid inf saddr daddr proto sport dport pkts bytes"
    run(*writer("flows", fields=fields))
    rows = sql(f"SELECT stime,sport,dport,pkts,bytes,octet_length(record) "
               f"FROM {schema}.flows ORDER BY sport")
    assert rows.splitlines() == ["1704796892.614705|57429|445|10777630|13169291315|824",
                                 "1704838144.266106|58707|445|20208520|24191491187|824"], rows
    assert read("flows", "-M", "sql=dport='445'", "-s", "sport", "dport", "pkts", "bytes",
                "--", "src", "port", "58707") == "58707,445,20208520,24191491187"
    assert len(read("flows", "-N", "1", "-s", "sport").splitlines()) == 1
    config = directory / "rarc"
    config.write_text("RA_DATABASE=" + target("flows") + "\n")
    configured = run(BIN / "rasql", "-X", "-F", config, "-nn", "-c,", "-L", "-1", "-s", "sport")
    assert sorted(configured.splitlines()) == ["57429", "58707"]
    # The original URI spelling must still open the same table in both directions.
    long_uri = target("flows").replace("postgres://", "postgresql://", 1)
    ports = run(BIN / "rasql", "-X", "-nn", "-L", "-1", "-c,", "-r", long_uri, "-s", "sport")
    assert sorted(ports.splitlines()) == ["57429", "58707"]
    assert not read("flows", "-t", "2023/01/10", "-s", "sport")
    read("flows", "-M", "sql=true); SELECT 1;--", fails=True)
    output = directory / "replay.argus"
    read("flows", "-w", output)
    replay = list(records(output.read_bytes()))[1:]
    db = [bytes.fromhex(s) for s in sql(f"SELECT encode(record,'hex') FROM {schema}.flows").splitlines()]
    assert sorted(db) == sorted(replay)
    assert all(r[0] & 15 == 5 and b"\0" in r for r in db)
    run(BIN / "rasqlinsert", "-X", "-nn", "-r", FIXTURE, "-N", "2", "-m", "none",
        "-s", *fields.split(), "-w", long_uri, "--", "ip")
    assert sql(f"SELECT count(*) FROM {schema}.flows") == "4"
    assert len(read("flows", "-s", "sport").splitlines()) == 4
    # A fixed table is replaced at startup, even when no record passes.
    run(*writer("flows", "-M", "drop", fields=fields), "and", "not", "ip")
    assert sql(f"SELECT count(*) FROM {schema}.flows") == "0"
    run(*writer("flows", "-M", "drop", fields=fields))
    assert sql(f"SELECT count(*) FROM {schema}.flows") == "2"
    run(*writer("flows", fields="stime bytes"), fails=True)
    run(*writer("legacy", "-3"))
    assert sql(f"SELECT DISTINCT get_byte(record,0)&15 FROM {schema}.legacy") == "3"
    assert sorted(read("legacy", "-s", "pkts").splitlines()) == ["10777630", "20208520"]
    print("PASS binary replay, filters, duplicate append, drop, schema check, v3/v5")

    # Extend the first source user DSR to 4096 bytes, including embedded NULs.
    assert first[464:472] == bytes.fromhex("5090002200800080")
    payload = bytes(range(256)) * 16
    extended = bytearray(first[:466] + struct.pack("!HHH", 1026, 4096, 4096)
                         + payload + first[600:])
    struct.pack_into("!H", extended, 2, len(extended) // 4)
    large = directory / "large.argus"
    large.write_bytes(header + extended + second)
    run(*writer("data", src=large, fields="autoid stime suser duser pkts"))
    assert sql(f"SELECT encode(suser,'hex') FROM {schema}.data WHERE autoid=1") == payload.hex()
    assert sql(f"SELECT position(suser in record)>0 FROM {schema}.data WHERE autoid=1") == "t"
    sql(f"ALTER TABLE {schema}.data ALTER COLUMN autoid RESTART WITH 512")
    run(*writer("data", src=one, fields="autoid stime suser duser pkts"))
    assert read("data", "-M", "sql=autoid=512", "-s", "autoid") == "512"
    run(BIN / "rasqlinsert", "-X", "-M", "rewrite", "dsrs=-suser,-duser", "sql=autoid=1",
        "-w", target("data"))
    assert sql(f"SELECT autoid,length(suser),length(record) FROM {schema}.data "
               "ORDER BY autoid").splitlines() == ["1||552", "2|128|824", "512|128|824"]
    run(*writer("only", fields="-record"))
    assert sql(f"SELECT count(*) FROM {schema}.only") == "2"
    read("only", fails=True)
    run(BIN / "rasqlinsert", "-X", "-M", "rewrite", "-w", target("only"), fails=True)
    print("PASS long user data, identity, selective rewrite and projection-only tables")

    key = dict(mask="sid inf saddr daddr", fields="stime sid inf saddr daddr pkts bytes")
    run(*writer("absent", "-M", "nocreate", **key), fails=True)
    run(*writer("aggregate", **key))
    run(*writer("aggregate", "-M", "cache", mask="sid inf saddr/24 daddr/24",
                fields=key["fields"]), fails=True)
    run(*writer("aggregate", **key), fails=True)
    run(*writer("cached", "-M", "cache", src=one, **key))
    run(*writer("cached", "-M", "cache", src=two, **key))
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda src: run(*writer("race", "-M", "cache", src=src, **key)), (one, two)))
    for name in ("aggregate", "cached", "race"):
        assert sql(f"SELECT stime,pkts,bytes FROM {schema}.{name}") == \
               "1704796892.614705|30986150|37360782502"
        assert read(name, "-s", "spkts", "dpkts", "pkts", "bytes") == \
               "19983730,11002420,30986150,37360782502"
    sql(f"UPDATE {schema}.cached SET record=decode('15000002','hex')")
    run(*writer("cached", "-M", "cache", src=one, **key), fails=True)
    assert sql(f"SELECT pkts,length(record) FROM {schema}.cached") == "30986150|4"
    read("cached", fails=True)
    run(*writer("rollback", src=one))
    sql(f"TRUNCATE {schema}.rollback; ALTER TABLE {schema}.rollback ADD CHECK (pkts>11000000)")
    run(*writer("rollback"), fails=True)
    assert sql(f"SELECT count(*) FROM {schema}.rollback") == "0"
    print("PASS aggregate, conflict, cache restart, concurrent writers, invalid payload and rollback")

    # Alter only the probe UUID or interface in the transport DSR.
    variants = directory / "probes.argus"
    assert first[24:28] == b"en0\0"
    sensor = first[:8] + bytes([first[8] ^ 1]) + first[9:]
    interface = first[:24] + b"en1\0" + first[28:]
    variants.write_bytes(header + first + sensor + interface)
    run(*writer("probes", "-M", "cache", src=variants, count=3, **key))
    assert sql(f"SELECT count(*),count(DISTINCT sid),count(DISTINCT inf),sum(pkts) "
               f"FROM {schema}.probes") == "3|2|2|60625560"
    # Swap IPv4 endpoints and ports to exercise matrix normalization.
    reverse = first[:36] + first[40:44] + first[36:40] + first[44:46] + \
        first[48:50] + first[46:48] + first[50:]
    variants.write_bytes(header + first + reverse)
    run(*writer("matrix", "-M", "cache", src=variants, mask="matrix",
                fields="saddr daddr pkts bytes"))
    assert sql(f"SELECT saddr,daddr,pkts FROM {schema}.matrix") == \
           "192.168.1.108|192.168.1.254|40417040"
    assert read("matrix", "-s", "pkts") == "40417040"
    print("PASS independent sensors, interfaces and reversed matrix endpoints")

    pattern = "daily_%Y_%m_%d"
    run(*writer(pattern, "-M", "time", "1d"))
    assert sql(f"SELECT count(*) FROM {schema}.daily_2024_01_09") == "2"
    sql(f"CREATE TABLE {schema}.daily_2024_01_08 AS SELECT 1 AS untouched")
    old_oid = sql(f"SELECT '{schema}.daily_2024_01_09'::regclass::oid")
    run(*writer(pattern, "-M", "drop", "time", "1d"), "and", "not", "ip")
    assert sql(f"SELECT '{schema}.daily_2024_01_09'::regclass::oid") == old_oid
    run(*writer(pattern, "-M", "drop", "time", "1d"))
    assert sql(f"SELECT '{schema}.daily_2024_01_09'::regclass::oid") != old_oid
    assert sql(f"SELECT untouched FROM {schema}.daily_2024_01_08") == "1"
    assert sorted(read(pattern, "-M", "time", "1d", "-t", "2024/01/09", "-s",
                       "sport").splitlines()) == ["57429", "58707"]
    read(pattern, "-M", "time", "1d", fails=True)
    run(*writer("by_$proto?application_name=test", fields=fields))
    assert read("by_tcp", "-s", "sport").count("\n") == 1
    for cmd in ("rascore", "rasrvs"):
        assert read("flows", "-M", "baseline=" + target("flows"), "sql=sport='58707'",
                    "-s", "sport", "pkts", program=cmd) == "58707,20208520"
    print("PASS time tables, field templates and scoring clients")

    archive = directory / "two records.argus"
    archive.write_bytes(header + first + second)
    for _ in range(2):
        run(BIN / "rasqltimeindex", "-X", "-n", "-r", archive, "-w", target("ranges"))
    assert sql(f"SELECT DISTINCT probe FROM {schema}.ranges") == "d91ba14b-e0e5-50e6-86de-534d5ede8b2c/en0"
    assert sql(f"SELECT ostart,ostop FROM {schema}.ranges ORDER BY ostart").splitlines() == [
        "128|920", "920|1712"]
    for date in ("2024/01/09", "2024/01/09.10", "2024/01/10.00"):
        direct = run(BIN / "ra", "-X", "-nn", "-L", "-1", "-c,", "-r", archive,
                     "-t", date, "-s", "sport", "pkts")
        replayed = read("ranges", "-M", "archive", "-t", date, "-s", "sport", "pkts")
        assert direct and direct == replayed, (date, direct, replayed)
    archive.write_bytes(header + first)
    read("ranges", "-M", "archive", "-t", "2024/01/09", fails=True)
    print("PASS re-index, archive offsets, cross-midnight flow and stale file detection")


if __name__ == "__main__":
    if not os.environ.get("PGDATABASE"):
        raise SystemExit("Set PGDATABASE to a disposable test database")
    if os.environ.get("ARGUS_TEST_CREATEDB") == "1":
        test_create_database()
    sql(f"CREATE SCHEMA {SCHEMA}")
    try:
        test_default_schema()
        with tempfile.TemporaryDirectory() as tmp:
            test(Path(tmp))
    finally:
        sql(f"DROP SCHEMA {SCHEMA} CASCADE")
