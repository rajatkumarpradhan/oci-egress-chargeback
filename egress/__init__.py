"""egress - attribute VCN egress spend to subnets from flow logs.

The package reads a VCN flow log export and a rate card, classifies every
egress record as internet, peering or OCI service traffic, and totals the
gigabytes and the money per subnet. It reads files only; nothing here calls the
OCI API.
"""

__version__ = "1.0.0"
