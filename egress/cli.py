"""Command line entry point for the egress chargeback."""

from __future__ import annotations

import argparse
import json
import sys

from .chargeback import RatesError, chargeback, load_rates
from .flows import FlowError, load_flows

SEVERITIES = ("high", "medium", "low")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="egress", description="Attribute VCN egress spend to subnets from flow logs."
    )
    parser.add_argument("flows", help="flow log CSV (ts,src_ip,dst_ip,src_subnet,dst_subnet,bytes,action,path)")
    parser.add_argument("--rates", default="samples/rates.json", help="rate card JSON")
    parser.add_argument("--top", type=int, default=3, help="how many top destinations to list")
    parser.add_argument(
        "--fail-on",
        choices=("none",) + SEVERITIES,
        default="none",
        help="exit 2 when a finding at this severity or worse is present",
    )
    parser.add_argument("--json", action="store_true")
    return parser


def render(report: dict) -> str:
    summary = report["summary"]
    lines = [
        f"egress chargeback: {summary['gigabytes']:.3f} GB, {summary['cost']:.2f} {report['currency']}",
        f"records: {report['records']} across {summary['subnets']} subnets "
        f"(rejected={summary['rejected_records']} zero-byte={summary['zero_byte_records']})",
        "",
        f"{'subnet':<18}{'internet GB':>13}{'peering GB':>12}{'service GB':>12}{'cost':>10}",
    ]
    lines.append("-" * 65)
    for item in report["per_subnet"]:
        classes = item["classes"]
        lines.append(
            f"{item['subnet'][:17]:<18}{classes['INTERNET']['gigabytes']:>13.3f}"
            f"{classes['PEERING']['gigabytes']:>12.3f}{classes['OCI_SERVICE']['gigabytes']:>12.3f}"
            f"{item['cost']:>10.2f}"
        )
    if report["top_destinations"]:
        lines.append("")
        lines.append("top destinations:")
        for item in report["top_destinations"]:
            lines.append(
                f"  {item['subnet']} -> {item['destination']} ({item['class']}) {item['gigabytes']:.3f} GB"
            )
    if report["findings"]:
        lines.append("")
        for finding in report["findings"]:
            lines.append(f"  [{finding['severity']}] {finding['code']} {finding['target']}: {finding['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        records = load_flows(args.flows)
        rates = load_rates(args.rates)
    except (FlowError, RatesError) as exc:
        print(f"egress: {exc}", file=sys.stderr)
        return 1

    report = chargeback(records, rates, top_n=args.top)
    print(json.dumps(report, indent=2) if args.json else render(report))

    if args.fail_on != "none":
        limit = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f["severity"]) <= limit for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
