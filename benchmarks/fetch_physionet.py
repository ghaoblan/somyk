"""Fetch and cache PhysioNet MIT-BIH Arrhythmia (mitdb) and Noise Stress Test (nstdb) records.

Data are downloaded once into ``benchmarks/data/`` (gitignored) and never redistributed
with this repository.

    pip install -e .[bench]
    python benchmarks/fetch_physionet.py            # all 48 mitdb + nstdb records
    python benchmarks/fetch_physionet.py --verify   # only check the local cache

Licensing / attribution (both databases are ODC-By 1.0 / PhysioNet open access):
  * Moody GB, Mark RG. The impact of the MIT-BIH Arrhythmia Database.
    IEEE Eng in Med and Biol 20(3):45-50 (May-June 2001). doi:10.13026/C2F305
  * Moody GB, Muldrow WE, Mark RG. A noise stress test for arrhythmia detectors.
    Computers in Cardiology 1984; 11:381-384. doi:10.13026/C2HS3T
  * Goldberger AL et al. PhysioBank, PhysioToolkit, and PhysioNet. Circulation
    101(23):e215-e220 (2000).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

MITDB_RECORDS: tuple[str, ...] = (
    "100", "101", "102", "103", "104", "105", "106", "107", "108", "109",
    "111", "112", "113", "114", "115", "116", "117", "118", "119", "121",
    "122", "123", "124", "200", "201", "202", "203", "205", "207", "208",
    "209", "210", "212", "213", "214", "215", "217", "219", "220", "221",
    "222", "223", "228", "230", "231", "232", "233", "234",
)
NSTDB_SNRS: tuple[str, ...] = ("24", "18", "12", "06", "00", "_6")
NSTDB_RECORDS: tuple[str, ...] = (
    tuple(f"118e{s}" for s in NSTDB_SNRS)
    + tuple(f"119e{s}" for s in NSTDB_SNRS)
    + ("bw", "em", "ma")
)
SUFFIXES = {"mitdb": (".hea", ".dat", ".atr"), "nstdb": (".hea", ".dat")}


def _missing(db: str, records: tuple[str, ...]) -> list[str]:
    root = DATA_DIR / db
    out = []
    for rec in records:
        need = SUFFIXES[db] if not (db == "nstdb" and rec.startswith("11")) else (".hea", ".dat", ".atr")
        if not all((root / f"{rec}{suf}").is_file() for suf in need):
            out.append(rec)
    return out


def fetch(db: str, records: tuple[str, ...]) -> None:
    try:
        import wfdb
    except ImportError:  # pragma: no cover - optional dependency
        sys.exit("wfdb is required: pip install -e .[bench]")
    missing = _missing(db, records)
    if not missing:
        print(f"[{db}] cache complete ({len(records)} records) in {DATA_DIR / db}")
        return
    print(f"[{db}] downloading {len(missing)} record(s) -> {DATA_DIR / db}")
    wfdb.dl_database(db, dl_dir=str(DATA_DIR / db), records=list(missing), annotators="all")
    still = _missing(db, records)
    if still:
        sys.exit(f"[{db}] download incomplete, missing: {still}")
    print(f"[{db}] OK")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verify", action="store_true", help="Only check the local cache.")
    ap.add_argument("--db", choices=("mitdb", "nstdb", "all"), default="all")
    args = ap.parse_args(argv)
    targets = [("mitdb", MITDB_RECORDS), ("nstdb", NSTDB_RECORDS)]
    if args.db != "all":
        targets = [t for t in targets if t[0] == args.db]
    if args.verify:
        bad = {db: _missing(db, recs) for db, recs in targets}
        for db, miss in bad.items():
            print(f"[{db}] missing: {miss or 'none'}")
        return 1 if any(bad.values()) else 0
    for db, recs in targets:
        fetch(db, recs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
