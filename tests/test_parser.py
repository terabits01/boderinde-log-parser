from __future__ import annotations

import csv
import json
from pathlib import Path

from log_parser.parser import parse_path, records_to_csv


def test_parse_mixed_directory_and_export_csv(tmp_path: Path) -> None:
    (tmp_path / "app.log").write_text(
        "2026-03-22T14:21:00Z INFO auth-service User login succeeded user=alice ip=10.0.0.2 request_id=req-100 status=200\n"
        "[2026-03-22 14:25:01] ERROR api Payment failed for order 42 request_id=req-101 status=500\n",
        encoding="utf-8",
    )
    (tmp_path / "events.jsonl").write_text(
        '{"timestamp":"2026-03-22T14:27:00Z","level":"warning","service":"worker","event":"retry","message":"Retry scheduled","request_id":"req-102"}\n',
        encoding="utf-8",
    )
    (tmp_path / "audit.csv").write_text(
        "time,severity,application,actor,client_ip,code,detail\n"
        "2026-03-22T15:00:00Z,INFO,portal,bob,192.168.1.8,201,User profile updated\n",
        encoding="utf-8",
    )
    (tmp_path / "bundle.json").write_text(
        json.dumps(
            {
                "logs": [
                    {
                        "@timestamp": "2026-03-22T16:00:00Z",
                        "log_level": "ERROR",
                        "component": "payments",
                        "description": "Charge failed",
                        "username": "carol",
                        "status_code": 402,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    records = parse_path(tmp_path)

    assert len(records) == 5
    assert records[0]["timestamp"] == "2026-03-22T14:21:00Z"
    assert records[0]["level"] == "INFO"
    assert records[0]["source"] == "auth-service"
    assert records[0]["user"] == "alice"
    assert records[0]["ip_address"] == "10.0.0.2"
    assert records[0]["request_id"] == "req-100"
    assert records[0]["status_code"] == "200"

    error_record = next(record for record in records if record["request_id"] == "req-101")
    assert error_record["level"] == "ERROR"
    assert error_record["source"] == "api"

    csv_record = next(record for record in records if record["user"] == "bob")
    assert csv_record["source"] == "portal"
    assert csv_record["status_code"] == "201"

    json_record = next(record for record in records if record["user"] == "carol")
    assert json_record["message"] == "Charge failed"
    assert json_record["status_code"] == "402"

    output_path = tmp_path / "parsed" / "output.csv"
    records_to_csv(records, output_path)

    with output_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    assert len(rows) == 5
    assert rows[0]["message"]
    assert set(rows[0]) >= {"timestamp", "level", "message", "extra", "raw"}
