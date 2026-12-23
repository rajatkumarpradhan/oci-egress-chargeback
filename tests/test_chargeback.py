"""Flow parsing, classification, totals, findings and the CLI."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from egress.chargeback import (
    INTERNET,
    OCI_SERVICE,
    PEERING,
    Rates,
    RatesError,
    chargeback,
    classify,
    load_rates,
)
from egress.cli import main
from egress.flows import FlowError, Record, load_flows

HEADER = "ts,src_ip,dst_ip,src_subnet,dst_subnet,bytes,action,path\n"
RATES = Rates(
    currency="USD",
    per_gb={INTERNET: 0.01, PEERING: 0.0, OCI_SERVICE: 0.0},
    service_blocks=[],
)


def record(dst_ip="203.0.113.5", nbytes=2_000_000_000, action="ACCEPT", path="igw", subnet="web"):
    return Record(
        ts=datetime(2026, 12, 23, tzinfo=timezone.utc),
        src_ip="10.20.1.10",
        dst_ip=dst_ip,
        src_subnet=subnet,
        dst_subnet="internet",
        nbytes=nbytes,
        action=action,
        path=path,
    )


class ParseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "flows.csv"

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, body):
        self.path.write_text(HEADER + body)
        return self.path

    def test_reads_a_row(self):
        rows = load_flows(self._write("2026-12-23T00:05:00Z,10.0.0.1,203.0.113.5,web,internet,1000,ACCEPT,igw\n"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].src_subnet, "web")
        self.assertEqual(rows[0].action, "ACCEPT")
        self.assertAlmostEqual(rows[0].gigabytes, 0.000001)

    def test_lower_case_action_is_normalised(self):
        rows = load_flows(self._write("2026-12-23T00:05:00Z,10.0.0.1,203.0.113.5,web,internet,10,accept,IGW\n"))
        self.assertEqual(rows[0].action, "ACCEPT")
        self.assertEqual(rows[0].path, "igw")

    def test_bad_timestamp_is_rejected(self):
        with self.assertRaises(FlowError):
            load_flows(self._write("yesterday,10.0.0.1,203.0.113.5,web,internet,10,ACCEPT,igw\n"))

    def test_negative_bytes_are_rejected(self):
        with self.assertRaises(FlowError):
            load_flows(self._write("2026-12-23T00:05:00Z,10.0.0.1,203.0.113.5,web,internet,-5,ACCEPT,igw\n"))

    def test_unknown_action_is_rejected(self):
        with self.assertRaises(FlowError):
            load_flows(self._write("2026-12-23T00:05:00Z,10.0.0.1,203.0.113.5,web,internet,5,DROP,igw\n"))

    def test_unknown_path_is_rejected(self):
        with self.assertRaises(FlowError):
            load_flows(self._write("2026-12-23T00:05:00Z,10.0.0.1,203.0.113.5,web,internet,5,ACCEPT,vpn\n"))

    def test_missing_column_is_rejected(self):
        self.path.write_text("ts,src_ip,dst_ip\n2026-12-23T00:05:00Z,10.0.0.1,203.0.113.5\n")
        with self.assertRaises(FlowError):
            load_flows(self.path)

    def test_empty_file_is_rejected(self):
        with self.assertRaises(FlowError):
            load_flows(self._write(""))

    def test_missing_file_is_rejected(self):
        with self.assertRaises(FlowError):
            load_flows(Path(self.tmp.name) / "absent.csv")


class RatesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "rates.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _load(self, payload):
        self.path.write_text(json.dumps(payload))
        return load_rates(self.path)

    def test_reads_a_rate_card(self):
        rates = self._load({"currency": "USD", "per_gb": {"INTERNET": 0.0085}, "oci_service_cidrs": ["130.35.0.0/16"]})
        self.assertEqual(rates.currency, "USD")
        self.assertEqual(len(rates.service_blocks), 1)

    def test_missing_currency_is_rejected(self):
        with self.assertRaises(RatesError):
            self._load({"per_gb": {"INTERNET": 0.01}})

    def test_negative_rate_is_rejected(self):
        with self.assertRaises(RatesError):
            self._load({"currency": "USD", "per_gb": {"INTERNET": -1}})

    def test_bad_service_block_is_rejected(self):
        with self.assertRaises(RatesError):
            self._load({"currency": "USD", "per_gb": {"INTERNET": 0.01}, "oci_service_cidrs": ["all-services"]})

    def test_cost_rounds_to_four_places(self):
        self.assertEqual(RATES.cost(1.23456, INTERNET), 0.0123)


class ClassifyTest(unittest.TestCase):
    def test_a_public_address_is_internet(self):
        self.assertEqual(classify(record(dst_ip="203.0.113.5"), RATES), INTERNET)

    def test_a_private_address_is_peering(self):
        self.assertEqual(classify(record(dst_ip="10.20.3.30"), RATES), PEERING)

    def test_a_service_block_wins_over_private(self):
        rates = Rates(currency="USD", per_gb={INTERNET: 0.01}, service_blocks=[__import__("ipaddress").IPv4Network("10.20.9.0/24")])
        self.assertEqual(classify(record(dst_ip="10.20.9.7"), rates), OCI_SERVICE)

    def test_a_garbage_address_is_internet(self):
        self.assertEqual(classify(record(dst_ip="not-an-ip"), RATES), INTERNET)


class ChargebackTest(unittest.TestCase):
    def test_totals_per_subnet_and_class(self):
        report = chargeback([record(nbytes=3_000_000_000), record(dst_ip="10.20.3.30", nbytes=1_000_000_000)], RATES)
        self.assertEqual(report["summary"]["gigabytes"], 4.0)
        self.assertEqual(report["summary"]["cost"], 0.03)
        self.assertEqual(len(report["per_subnet"]), 1)
        classes = report["per_subnet"][0]["classes"]
        self.assertEqual(classes[INTERNET]["gigabytes"], 3.0)
        self.assertEqual(classes[PEERING]["gigabytes"], 1.0)

    def test_rejected_records_are_counted_but_not_billed(self):
        report = chargeback([record(action="REJECT", nbytes=5_000_000_000)], RATES)
        self.assertEqual(report["summary"]["rejected_records"], 1)
        self.assertEqual(report["summary"]["gigabytes"], 0.0)

    def test_service_traffic_through_nat_is_a_finding(self):
        rates = Rates(currency="USD", per_gb={INTERNET: 0.01}, service_blocks=[__import__("ipaddress").IPv4Network("130.35.0.0/16")])
        report = chargeback([record(dst_ip="130.35.1.2", path="nat")], rates)
        codes = [f["code"] for f in report["findings"]]
        self.assertIn("EGRESS001", codes)
        self.assertEqual(report["findings"][0]["severity"], "high")

    def test_service_traffic_through_the_gateway_is_clean(self):
        rates = Rates(currency="USD", per_gb={INTERNET: 0.01}, service_blocks=[__import__("ipaddress").IPv4Network("130.35.0.0/16")])
        report = chargeback([record(dst_ip="130.35.1.2", path="service_gateway")], rates)
        self.assertNotIn("EGRESS001", [f["code"] for f in report["findings"]])

    def test_one_destination_dominating_is_medium(self):
        report = chargeback([record(nbytes=9_000_000_000), record(dst_ip="203.0.113.99", nbytes=1_000_000_000)], RATES)
        share = [f for f in report["findings"] if f["code"] == "EGRESS002"]
        self.assertEqual(share[0]["severity"], "medium")

    def test_zero_byte_rows_are_a_finding(self):
        rows = [record(nbytes=0) for _ in range(2)] + [record(nbytes=1_000_000)]
        report = chargeback(rows, RATES)
        self.assertIn("EGRESS004", [f["code"] for f in report["findings"]])

    def test_top_destinations_are_ordered(self):
        report = chargeback(
            [record(dst_ip="203.0.113.1", nbytes=1_000_000_000), record(dst_ip="203.0.113.2", nbytes=5_000_000_000)],
            RATES,
        )
        self.assertEqual(report["top_destinations"][0]["destination"], "203.0.113.2")

    def test_findings_are_ordered_worst_first(self):
        rows = [record(nbytes=0), record(path="nat", dst_ip="130.35.1.1"), record(action="REJECT")]
        rates = Rates(currency="USD", per_gb={INTERNET: 0.01}, service_blocks=[__import__("ipaddress").IPv4Network("130.35.0.0/16")])
        severities = [f["severity"] for f in chargeback(rows, rates)["findings"]]
        self.assertEqual(severities, sorted(severities, key=["high", "medium", "low"].index))


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.flows = self.root / "flows.csv"
        self.flows.write_text(
            HEADER
            + "2026-12-23T00:05:00Z,10.20.1.10,203.0.113.40,web,internet,2000000000,ACCEPT,igw\n"
            + "2026-12-23T00:15:00Z,10.20.1.11,130.35.10.7,web,objectstorage,1000000000,ACCEPT,nat\n"
        )
        self.rates = self.root / "rates.json"
        self.rates.write_text(json.dumps({
            "currency": "USD",
            "per_gb": {"INTERNET": 0.0085, "PEERING": 0.0, "OCI_SERVICE": 0.0},
            "oci_service_cidrs": ["130.35.0.0/16"],
        }))

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_text_report_exits_zero(self):
        code, out, _ = self._run(str(self.flows), "--rates", str(self.rates))
        self.assertEqual(code, 0)
        self.assertIn("egress chargeback", out)

    def test_json_report_parses(self):
        code, out, _ = self._run(str(self.flows), "--rates", str(self.rates), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["gigabytes"], 3.0)

    def test_fail_on_high_exits_two(self):
        code, _, _ = self._run(str(self.flows), "--rates", str(self.rates), "--fail-on", "high")
        self.assertEqual(code, 2)

    def test_missing_flows_file_is_a_usage_error(self):
        code, _, err = self._run(str(self.root / "absent.csv"), "--rates", str(self.rates))
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    def test_missing_rate_file_is_a_usage_error(self):
        code, _, err = self._run(str(self.flows), "--rates", str(self.root / "absent.json"))
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)
