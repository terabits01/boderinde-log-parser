from __future__ import annotations

import argparse
import json
from pathlib import Path

from .parser import parse_path, records_to_csv


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse logs from multiple formats into normalized readable fields."
    )
    parser.add_argument("input_path", help="Path to a supported log file or directory of logs")
    parser.add_argument(
        "-o",
        "--output",
        help="Optional path to export parsed records as CSV",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    records = parse_path(args.input_path)

    if args.output:
        output = records_to_csv(records, Path(args.output))
        print(f"Exported {len(records)} records to {output}")
    else:
        print(json.dumps(records, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
