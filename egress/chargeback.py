"""Classify egress and total the gigabytes and the money per subnet."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from .flows import Record

INTERNET = "INTERNET"
PEERING = "PEERING"
OCI_SERVICE = "OCI_SERVICE"

PRIVATE_BLOCKS = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
]


class RatesError(ValueError):
    """The rate card is missing a class or carries an unusable number."""


@dataclass(frozen=True)
class Rates:
    currency: str
    per_gb: dict[str, float]
    service_blocks: list[ipaddress.IPv4Network]

    def cost(self, gigabytes: float, klass: str) -> float:
        return round(gigabytes * self.per_gb.get(klass, 0.0), 4)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    target: str
    message: str

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "target": self.target,
            "message": self.message,
        }


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def load_rates(path: str | Path) -> Rates:
    """Read the rate card."""
    try:
        raw = json.loads(Path(path).read_text())
    except OSError as exc:
        raise RatesError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RatesError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise RatesError(f"{path} must hold a JSON object")
    currency = raw.get("currency")
    if not isinstance(currency, str) or not currency:
        raise RatesError("currency is required")
    per_gb = raw.get("per_gb")
    if not isinstance(per_gb, dict) or not per_gb:
        raise RatesError("per_gb is required")
    parsed: dict[str, float] = {}
    for klass, value in per_gb.items():
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise RatesError(f"per_gb.{klass} must be a number")
        if value < 0:
            raise RatesError(f"per_gb.{klass} must not be negative")
        parsed[str(klass).upper()] = float(value)
    blocks = raw.get("oci_service_cidrs", [])
    if not isinstance(blocks, list):
        raise RatesError("oci_service_cidrs must be a list")
    service_blocks = []
    for block in blocks:
        try:
            service_blocks.append(ipaddress.IPv4Network(block, strict=False))
        except ValueError as exc:
            raise RatesError(f"oci_service_cidrs entry {block!r} is not a CIDR block") from exc
    return Rates(currency=currency, per_gb=parsed, service_blocks=service_blocks)


def classify(record: Record, rates: Rates) -> str:
    """The class of the destination address."""
    try:
        destination = ipaddress.IPv4Address(record.dst_ip)
    except ValueError:
        return INTERNET
    for block in rates.service_blocks:
        if destination in block:
            return OCI_SERVICE
    for block in PRIVATE_BLOCKS:
        if destination in block:
            return PEERING
    return INTERNET


def chargeback(records: list[Record], rates: Rates, top_n: int = 3) -> dict:
    """Totals per subnet and per class, plus the findings that matter."""
    per_subnet: dict[str, dict[str, dict]] = {}
    total_gb = 0.0
    total_cost = 0.0
    rejects = 0
    zero_bytes = 0
    destinations: dict[tuple[str, str], dict[str, float]] = {}

    for record in records:
        klass = classify(record, rates)
        gb = record.gigabytes
        if record.action == "REJECT":
            rejects += 1
            continue
        if record.nbytes == 0:
            zero_bytes += 1
        bucket = per_subnet.setdefault(
            record.src_subnet,
            {name: {"gigabytes": 0.0, "cost": 0.0, "records": 0} for name in (INTERNET, PEERING, OCI_SERVICE)},
        )
        bucket[klass]["gigabytes"] = round(bucket[klass]["gigabytes"] + gb, 6)
        bucket[klass]["records"] += 1
        total_gb += gb
        total_cost += rates.cost(gb, klass)
        key = (record.src_subnet, record.dst_ip)
        destinations.setdefault(key, {"gigabytes": 0.0, "class": klass})
        destinations[key]["gigabytes"] = round(destinations[key]["gigabytes"] + gb, 6)

    for subnet, classes in per_subnet.items():
        for klass, values in classes.items():
            values["cost"] = rates.cost(values["gigabytes"], klass)

    findings = _findings(records, per_subnet, destinations, rejects, zero_bytes, rates)

    return {
        "currency": rates.currency,
        "records": len(records),
        "summary": {
            "gigabytes": round(total_gb, 6),
            "cost": round(total_cost, 4),
            "subnets": len(per_subnet),
            "rejected_records": rejects,
            "zero_byte_records": zero_bytes,
        },
        "per_subnet": [
            {
                "subnet": subnet,
                "classes": classes,
                "gigabytes": round(sum(values["gigabytes"] for values in classes.values()), 6),
                "cost": round(sum(values["cost"] for values in classes.values()), 4),
            }
            for subnet, classes in sorted(per_subnet.items())
        ],
        "top_destinations": [
            {"subnet": subnet, "destination": destination, "class": values["class"], "gigabytes": values["gigabytes"]}
            for (subnet, destination), values in sorted(
                destinations.items(), key=lambda item: item[1]["gigabytes"], reverse=True
            )[:top_n]
        ],
        "findings": [finding.as_dict() for finding in findings],
    }


def _findings(records, per_subnet, destinations, rejects, zero_bytes, rates) -> list[Finding]:
    out: list[Finding] = []

    # Service traffic that still leaves through a NAT gateway.
    service_via_nat = [
        record
        for record in records
        if record.action == "ACCEPT" and record.path == "nat" and classify(record, rates) == OCI_SERVICE
    ]
    if service_via_nat:
        subnets = sorted({record.src_subnet for record in service_via_nat})
        out.append(
            Finding(
                "EGRESS001",
                "high",
                ", ".join(subnets),
                f"{len(service_via_nat)} records send OCI service traffic through a NAT gateway; "
                "a service gateway keeps that traffic off the paid path",
            )
        )

    # A single destination dominating a subnet's internet egress.
    for (subnet, destination), values in destinations.items():
        if values["class"] != INTERNET:
            continue
        subnet_total = sum(
            item["gigabytes"] for (name, _), item in destinations.items() if name == subnet
        )
        if subnet_total <= 0:
            continue
        share = values["gigabytes"] / subnet_total
        if share >= 0.25:
            out.append(
                Finding(
                    "EGRESS002",
                    "medium",
                    f"{subnet} -> {destination}",
                    f"{share:.0%} of this subnet's egress goes to one address",
                )
            )

    if rejects:
        out.append(
            Finding(
                "EGRESS003",
                "low",
                f"{rejects} records",
                "rejected flows are still logged; a security list change may be hiding traffic",
            )
        )

    if records and zero_bytes / len(records) >= 0.10:
        out.append(
            Finding(
                "EGRESS004",
                "medium",
                "flow log",
                f"{zero_bytes} of {len(records)} accepted records carry zero bytes",
            )
        )

    return sorted(out, key=lambda finding: (SEVERITY_ORDER[finding.severity], finding.code))
