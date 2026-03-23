# Log Parser

A small Python CLI for parsing logs from multiple file formats into a consistent set of readable fields and optionally exporting the results to CSV.

## Supported input formats

- Plain text log files (`.log`, `.txt`)
- JSON arrays (`.json`)
- JSON lines (`.jsonl`, `.ndjson`)
- CSV log files (`.csv`)

## Standard output fields

Each parsed record is normalized into these fields:

- `timestamp`
- `level`
- `source`
- `event`
- `message`
- `user`
- `ip_address`
- `request_id`
- `status_code`
- `raw`
- `extra`

## Installation

```bash
python -m pip install -e .
```

## Usage

Parse a single file and print JSON to stdout:

```bash
python -m log_parser.cli sample.log
```

Parse all supported files in a directory and export to CSV:

```bash
python -m log_parser.cli ./logs --output parsed_logs.csv
```

## Text parsing behavior

The parser can understand common line formats such as:

```text
2026-03-22T14:21:00Z INFO auth-service User login succeeded user=alice ip=10.0.0.2 request_id=req-100 status=200
[2026-03-22 14:25:01] ERROR api Payment failed for order 42 request_id=req-101 status=500
```

For text logs, the parser extracts a timestamp, log level, optional source, and message. It also scans key-value pairs and recognizable patterns to fill standard fields when possible.
