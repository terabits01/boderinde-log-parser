from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

STANDARD_FIELDS = [
    "timestamp",
    "level",
    "source",
    "event",
    "message",
    "user",
    "ip_address",
    "request_id",
    "status_code",
    "raw",
    "extra",
]

LEVEL_NAMES = {"DEBUG", "INFO", "WARNING", "WARN", "ERROR", "CRITICAL", "TRACE", "FATAL"}
TIMESTAMP_KEYS = ("timestamp", "time", "datetime", "date", "@timestamp")
LEVEL_KEYS = ("level", "severity", "log_level")
SOURCE_KEYS = ("source", "service", "logger", "module", "component", "application", "app")
EVENT_KEYS = ("event", "action", "operation", "activity")
MESSAGE_KEYS = ("message", "msg", "detail", "description")
USER_KEYS = ("user", "username", "actor", "principal")
IP_KEYS = ("ip", "ip_address", "client_ip", "remote_addr", "remote_ip", "host")
REQUEST_ID_KEYS = ("request_id", "req_id", "trace_id", "correlation_id")
STATUS_KEYS = ("status", "status_code", "code", "http_status")

KV_RE = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)=(?P<value>\"[^\"]*\"|'[^']*'|[^\s]+)")
TEXT_LOG_RE = re.compile(
    r"^\[?(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?"
    r"\s+\[?(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|TRACE|FATAL)\]?"
    r"(?:\s+(?P<source>[A-Za-z0-9_.:/-]+))?"
    r"\s+(?P<message>.*)$",
    re.IGNORECASE,
)
BRACKET_TEXT_LOG_RE = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>[^\]]+)\]\s+(?:(?P<source>[A-Za-z0-9_.:/-]+)\s+)?(?P<message>.*)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
STATUS_RE = re.compile(r"\bstatus(?:_code)?[=: ](?P<value>\d{3})\b", re.IGNORECASE)
REQUEST_RE = re.compile(r"\b(?:request_id|req_id|trace_id|correlation_id)[=: ](?P<value>[A-Za-z0-9_.:-]+)", re.IGNORECASE)
USER_RE = re.compile(r"\b(?:user|username|actor)[=: ](?P<value>[A-Za-z0-9_.@-]+)", re.IGNORECASE)


@dataclass(slots=True)
class LogRecord:
    timestamp: str = ""
    level: str = ""
    source: str = ""
    event: str = ""
    message: str = ""
    user: str = ""
    ip_address: str = ""
    request_id: str = ""
    status_code: str = ""
    raw: str = ""
    extra: str = ""

    def to_dict(self) -> dict[str, str]:
        return {field: getattr(self, field) for field in STANDARD_FIELDS}


def parse_path(path: str | Path) -> list[dict[str, str]]:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    files = [target] if target.is_file() else sorted(file for file in target.rglob("*") if file.is_file())
    records: list[dict[str, str]] = []

    for file_path in files:
        suffix = file_path.suffix.lower()
        if suffix in {".jsonl", ".ndjson"}:
            records.extend(parse_jsonl(file_path))
        elif suffix == ".json":
            records.extend(parse_json(file_path))
        elif suffix == ".csv":
            records.extend(parse_csv(file_path))
        elif suffix in {".log", ".txt", ""}:
            records.extend(parse_text(file_path))

    return records


def parse_jsonl(path: Path) -> list[dict[str, str]]:
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        records.append(normalize_mapping(json.loads(line), raw=line))
    return records


def parse_json(path: Path) -> list[dict[str, str]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return [normalize_mapping(item, raw=json.dumps(item, sort_keys=True)) for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        if isinstance(payload.get("logs"), list):
            return [normalize_mapping(item, raw=json.dumps(item, sort_keys=True)) for item in payload["logs"] if isinstance(item, dict)]
        return [normalize_mapping(payload, raw=json.dumps(payload, sort_keys=True))]
    raise ValueError(f"Unsupported JSON payload in {path}")


def parse_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return [normalize_mapping(row, raw=json.dumps(row, sort_keys=True)) for row in reader]


def parse_text(path: Path) -> list[dict[str, str]]:
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        records.append(parse_text_line(stripped).to_dict())
    return records


def parse_text_line(line: str) -> LogRecord:
    match = TEXT_LOG_RE.match(line) or BRACKET_TEXT_LOG_RE.match(line)
    record = LogRecord(raw=line)

    if match:
        groups = match.groupdict(default="")
        record.timestamp = groups.get("timestamp", "").strip("[]")
        record.level = groups.get("level", "").upper()
        record.source = groups.get("source", "")
        record.message = groups.get("message", "").strip()
    else:
        record.message = line

    apply_message_inference(record, line)
    return record


def normalize_mapping(item: dict[str, Any], raw: str = "") -> dict[str, str]:
    lowered = {str(key).lower(): value for key, value in item.items()}

    extras = {
        str(key): stringify(value)
        for key, value in item.items()
        if str(key).lower() not in {
            *TIMESTAMP_KEYS,
            *LEVEL_KEYS,
            *SOURCE_KEYS,
            *EVENT_KEYS,
            *MESSAGE_KEYS,
            *USER_KEYS,
            *IP_KEYS,
            *REQUEST_ID_KEYS,
            *STATUS_KEYS,
            "raw",
            "extra",
        }
    }

    record = LogRecord(
        timestamp=pick_value(lowered, TIMESTAMP_KEYS),
        level=pick_value(lowered, LEVEL_KEYS).upper(),
        source=pick_value(lowered, SOURCE_KEYS),
        event=pick_value(lowered, EVENT_KEYS),
        message=pick_value(lowered, MESSAGE_KEYS),
        user=pick_value(lowered, USER_KEYS),
        ip_address=pick_value(lowered, IP_KEYS),
        request_id=pick_value(lowered, REQUEST_ID_KEYS),
        status_code=pick_value(lowered, STATUS_KEYS),
        raw=raw or stringify(item),
        extra=json.dumps(extras, sort_keys=True) if extras else "",
    )

    if not record.message:
        record.message = infer_message_from_mapping(item)

    apply_message_inference(record, record.message or record.raw)
    return record.to_dict()


def pick_value(mapping: dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return stringify(mapping[key])
    return ""


def stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return json.dumps(value, sort_keys=True)


def infer_message_from_mapping(item: dict[str, Any]) -> str:
    if "event" in item and "status" in item:
        return f"{item['event']} status={item['status']}"
    ordered_pairs = [f"{key}={stringify(value)}" for key, value in item.items()]
    return " ".join(ordered_pairs)


def apply_message_inference(record: LogRecord, text: str) -> None:
    kv_pairs = {
        match.group("key").lower(): match.group("value").strip("\"'")
        for match in KV_RE.finditer(text)
    }

    if not record.user:
        record.user = first_present(kv_pairs, USER_KEYS) or extract_group(USER_RE, text)
    if not record.ip_address:
        record.ip_address = first_present(kv_pairs, IP_KEYS) or extract_group(IP_RE, text, group=0)
    if not record.request_id:
        record.request_id = first_present(kv_pairs, REQUEST_ID_KEYS) or extract_group(REQUEST_RE, text)
    if not record.status_code:
        record.status_code = first_present(kv_pairs, STATUS_KEYS) or extract_group(STATUS_RE, text)
    if not record.event:
        record.event = first_present(kv_pairs, EVENT_KEYS)
    if not record.source:
        record.source = first_present(kv_pairs, SOURCE_KEYS)
    if not record.level and "level" in kv_pairs and kv_pairs["level"].upper() in LEVEL_NAMES:
        record.level = kv_pairs["level"].upper()

    extras = {key: value for key, value in kv_pairs.items() if key not in standard_key_set()}
    if extras and not record.extra:
        record.extra = json.dumps(extras, sort_keys=True)


def first_present(mapping: dict[str, str], keys: Iterable[str]) -> str:
    for key in keys:
        if key in mapping and mapping[key]:
            return mapping[key]
    return ""


def extract_group(pattern: re.Pattern[str], text: str, group: str | int = "value") -> str:
    match = pattern.search(text)
    return match.group(group) if match else ""


def standard_key_set() -> set[str]:
    return {
        *TIMESTAMP_KEYS,
        *LEVEL_KEYS,
        *SOURCE_KEYS,
        *EVENT_KEYS,
        *MESSAGE_KEYS,
        *USER_KEYS,
        *IP_KEYS,
        *REQUEST_ID_KEYS,
        *STATUS_KEYS,
    }


def records_to_csv(records: list[dict[str, str]], output_path: str | Path) -> Path:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=STANDARD_FIELDS)
        writer.writeheader()
        for record in records:
            writer.writerow({field: record.get(field, "") for field in STANDARD_FIELDS})
    return output
