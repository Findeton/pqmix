#!/usr/bin/env python3
"""Measure the synthetic ML-KEM Go demo and its public terminal verifier."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def measure(command, n, env, names):
    started = datetime.now(timezone.utc).isoformat()
    begin = time.monotonic()
    with subprocess.Popen(command, stdout=subprocess.PIPE, env=env) as child:
        stdout = child.stdout.read()
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode:
            raise SystemExit(f"{command[1]} failed with exit {child.returncode}")
    wall = time.monotonic() - begin
    result = json.loads(stdout)
    if (result["terminal_openings"] != "verified" or result["ballots"] != n
        or result["counts"] != [(n + 2 - i) // 3 for i in range(3)]
        or result["cast_proofs_verified"] is not False
        or result["shuffle_proofs_verified"] is not False):
        raise ValueError("unexpected terminal verification result")
    return dict(role=command[1], ballots=n, command=names, GOMAXPROCS=1, started_utc=started,
                wall_s=wall, user_s=usage.ru_utime, system_s=usage.ru_stime,
                rss_bytes=usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024), output=result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="already built pqmix KEM binary")
    parser.add_argument("out", type=Path, help="new directory for the public JSON measurements")
    parser.add_argument("--sizes", type=int, nargs="+", default=[1000, 100000])
    args = parser.parse_args()
    if sys.platform not in ("darwin", "linux"):
        parser.error("wait4 RSS units are supported on macOS and Linux")
    if len(set(args.sizes)) != len(args.sizes) or any(n < 1 or n > 100000 for n in args.sizes):
        parser.error("use distinct sizes from 1 to 100000")
    binary = str(args.binary.resolve(strict=True))
    args.out.mkdir(mode=0o700)
    env = dict(os.environ, GOMAXPROCS="1")
    for n in args.sizes:
        with tempfile.TemporaryDirectory(dir=args.out, prefix="private-") as directory:
            archive = str(Path(directory) / "terminal.pqmx")
            options = ["demo", "-n", str(n), "-kem", "mlkem1024", "-quorum", "12"]
            demo = measure([binary, *options, "-tmp", directory, "-out", archive], n, env,
                           ["$BINARY", *options, "-tmp", "$SCRATCH", "-out", "$SCRATCH/terminal.pqmx"])
            pin = demo["output"]["terminal_root"]
            verify = measure([binary, "verify", "-in", archive, "-root", pin], n, env,
                             ["$BINARY", "verify", "-in", "$SCRATCH/terminal.pqmx", "-root", pin])
            size = Path(archive).stat().st_size
            if size != 335 + n * 5240 or verify["output"]["terminal_root"] != pin:
                raise ValueError("archive size or root mismatch")
            for record in (demo, verify):
                record["archive_bytes"] = size
                path = args.out / f"go-{record['role']}-{n}.json"
                with path.open("x") as fp:
                    json.dump(record, fp, indent=2)
                    fp.write("\n")
                print(path, flush=True)


if __name__ == "__main__":
    main()
