"""Reading a flow log export."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

FIELDS = (
    "ts",
    "src_ip",
    "dst_ip",
    "src_subnet",
    "dst_subnet",
    "bytes",
    "action",
    "path",
)
ACTIONS = {"ACCEPT", "REJECT"}
PATHS = {"igw", "nat", "service_gateway", "peering"}


class FlowError(ValueError):
    """A flow log row that cannot be used."""


@dataclass(frozen=True)
class Record:
    ts: datetime
    src_ip: str
    dst_ip: str
    src_subnet: str
    dst_subnet: str
    nbytes: int
    action: str
    path: str

    @property
    def gigabytes(self) -> float:
        return round(self.nbytes / 1_000_000_000, 9)


def _row(raw: dict, line: int) -> Record:
    where = f"line {line}"
    missing = [field for field in FIELDS if field not in raw]
    if missing:
        raise FlowError(f"{where} is missing {', '.join(missing)}")
    stamp = raw["ts"].strip()
    try:
        ts = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FlowError(f"{where} ts {stamp!r} is not ISO 8601") from exc
    try:
        nbytes = int(raw["bytes"])
    except (TypeError, ValueError) as exc:
        raise FlowError(f"{where} bytes {raw['bytes']!r} is not a whole number") from exc
    if nbytes < 0:
        raise FlowError(f"{where} bytes must not be negative")
    action = raw["action"].strip().upper()
    if action not in ACTIONS:
        raise FlowError(f"{where} action {raw['action']!r} is not ACCEPT or REJECT")
    path = raw["path"].strip().lower()
    if path not in PATHS:
        raise FlowError(f"{where} path {raw['path']!r} is not one of {', '.join(sorted(PATHS))}")
    for field in ("src_ip", "dst_ip", "src_subnet"):
        if not raw[field].strip():
            raise FlowError(f"{where} {field} is empty")
    return Record(
        ts=ts,
        src_ip=raw["src_ip"].strip(),
        dst_ip=raw["dst_ip"].strip(),
        src_subnet=raw["src_subnet"].strip(),
        dst_subnet=raw["dst_subnet"].strip(),
        nbytes=nbytes,
        action=action,
        path=path,
    )


def load_flows(path: str | Path) -> list[Record]:
    """Read every row of a flow log CSV."""
    try:
        handle = open(path, newline="")
    except OSError as exc:
        raise FlowError(f"cannot read {path}: {exc}") from exc
    with handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise FlowError(f"{path} has no header row")
        rows = [_row(raw, index + 2) for index, raw in enumerate(reader)]
    if not rows:
        raise FlowError(f"{path} has no data rows")
    return rows
