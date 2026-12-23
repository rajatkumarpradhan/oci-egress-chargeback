# oci-egress-chargeback

Attribute VCN egress spend to the subnets that cause it, from a flow log
export and a rate card. The tool classifies every egress record as internet,
peering or OCI service traffic, totals the gigabytes and the money per subnet,
and names the two mistakes that show up in almost every VCN: service traffic
leaving through a paid NAT gateway, and one chatty destination carrying a
subnet's whole bill.

```
egress chargeback: 89.185 GB, 0.63 USD
records: 38 across 3 subnets (rejected=3 zero-byte=2)

subnet              internet GB  peering GB  service GB      cost
-----------------------------------------------------------------
app                       0.000       1.819       6.418      0.00
db                        0.634       0.000       0.000      0.01
web                      73.401       0.000       6.914      0.62

top destinations:
  web -> 203.0.113.40 (INTERNET) 73.401 GB
  web -> 130.35.10.7 (OCI_SERVICE) 6.914 GB
  app -> 134.70.3.9 (OCI_SERVICE) 6.418 GB

  [high] EGRESS001 web: 6 records send OCI service traffic through a NAT gateway; a service gateway keeps that traffic off the paid path
  [medium] EGRESS002 web -> 203.0.113.40: 91% of this subnet's egress goes to one address
  [medium] EGRESS002 db -> 198.51.100.9: 100% of this subnet's egress goes to one address
  [low] EGRESS003 3 records: rejected flows are still logged; a security list change may be hiding traffic
```

Those numbers come from `samples/flows.csv`, 38 records across three subnets,
and `samples/rates.json`. The rates are illustrative numbers chosen for the
sample run, not a quoted OCI price list.

## How a record is classified

A destination inside an OCI service CIDR from the rate card is service
traffic. A destination inside 10/8, 172.16/12 or 192.168/16 is peering. Anything
else is internet, including a destination that does not parse, because guessing
there would understate a bill. Only accepted flows are billed; a rejected flow
is counted and reported separately, since a security list change that starts
dropping traffic is worth seeing even though it costs nothing.

The flow log columns are `ts,src_ip,dst_ip,src_subnet,dst_subnet,bytes,action,path`,
where `path` is `igw`, `nat`, `service_gateway` or `peering`. The loader rejects
a row with a bad timestamp, a negative byte count, an unknown action or an
unknown path, and names the line number.

## The findings

| code | severity | what it catches |
| --- | --- | --- |
| EGRESS001 | high | OCI service traffic going through a NAT gateway, so it is paid for and slower than a service gateway |
| EGRESS002 | medium | one destination carrying 25% or more of a subnet's egress |
| EGRESS003 | low | rejected flows in the log, which usually means a security list changed |
| EGRESS004 | medium | 10% or more of accepted records carrying zero bytes |

EGRESS001 is the one worth acting on first: a service gateway is free and it
removes that traffic from the NAT path, which is exactly what the Terraform
here builds.

## Quick start

```bash
git clone https://github.com/rajatkumarpradhan/oci-egress-chargeback
cd oci-egress-chargeback

make test     # unit tests
make report   # the sample report above
```

```bash
python3 -m egress.cli flows.csv --rates rates.json --json
python3 -m egress.cli flows.csv --rates rates.json --fail-on high
```

Exit codes: `0` reported, `1` bad input, `2` findings at the chosen severity or
worse. `--top 5` widens the destination list.

## The fix in Terraform

`terraform/` builds the service gateway and the route table that sends the
service CIDRs to it, so internet traffic keeps its own path. The variables
reject an empty service list, a service id that is not an OCID, an invalid
subnet CIDR and more than ten services.

```bash
cd terraform
terraform init -backend=false
terraform validate
terraform test     # five mocked runs, three of them expected validation failures
```

## Tests

```
python3 -m unittest discover -s tests -t . -v    # 31 tests
terraform test                                   # 5 runs, 5 assertions, 3 expected failures
```

The tests cover the flow parser and each rejection, the rate card and each
rejection, classification including the service block winning over a private
block, the per subnet totals, rejected and zero byte handling, every finding,
the destination ordering and the CLI exit codes.

## Deployment status

**Not deployed.** No VCN, gateway or tenancy is involved: the tests and CI run
offline, the Terraform tests plan against a mocked provider, and
`samples/flows.csv` is a written example rather than an export. The report is a
review artefact built from whatever is in the file: it does not read OCI
Monitoring or the billing export, it does not know about free egress
allowances, cross-region pricing or peering agreements, and the rates are
illustrative.

## Limits

- IPv4 flow records only; there is no IPv6 or per-port breakdown.
- Costs are linear per GB from one rate card, with no free tier or tiering.
- One file per run; there is no multi-day trend or month-to-date reconciliation.

MIT licensed.
