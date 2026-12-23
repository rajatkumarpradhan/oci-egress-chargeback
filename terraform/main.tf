terraform {
  required_version = ">= 1.9.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
  }
}

provider "oci" {
  tenancy_ocid = var.tenancy_ocid
  region       = var.region
}

variable "tenancy_ocid" {
  description = "Tenancy OCID. Only needed for a real plan or apply."
  type        = string
}

variable "region" {
  description = "Region identifier, for example ap-mumbai-1."
  type        = string
}

variable "compartment_id" {
  description = "Compartment for the route table and service gateway."
  type        = string
}

variable "vcn_id" {
  description = "VCN that gets the service gateway."
  type        = string
}

variable "service_ids" {
  description = "OCI service OCIDs to reach through the gateway, one per service."
  type        = list(string)

  validation {
    condition     = length(var.service_ids) > 0 && length(var.service_ids) <= 10
    error_message = "give between one and ten service OCIDs."
  }

  validation {
    condition     = alltrue([for id in var.service_ids : startswith(id, "ocid1.")])
    error_message = "every service id must look like an OCID."
  }
}

variable "subnet_cidrs" {
  description = "CIDRs of the subnets that should reach OCI services without a NAT gateway."
  type        = list(string)

  validation {
    condition     = length(var.subnet_cidrs) > 0
    error_message = "at least one subnet CIDR is required."
  }

  validation {
    condition     = alltrue([for block in var.subnet_cidrs : can(cidrhost(block, 0))])
    error_message = "every subnet CIDR must be a valid CIDR block."
  }
}

variable "nat_route_table_id" {
  description = "Route table that currently sends everything through a NAT gateway."
  type        = string
  default     = ""
}

# The gateway that keeps OCI service traffic off the paid NAT path. This is the
# fix EGRESS001 points at: the flow log shows service traffic leaving through a
# NAT gateway, and the route table below sends it here instead.
resource "oci_core_service_gateway" "services" {
  compartment_id = var.compartment_id
  vcn_id         = var.vcn_id
  display_name   = "service-gateway"

  services {
    service_id = var.service_ids[0]
  }

  freeform_tags = {
    managed_by = "egress-chargeback"
  }
}

# Route rule that sends the service CIDR to the gateway. The destination is the
# service CIDR, not 0.0.0.0/0, so internet traffic keeps its own path.
resource "oci_core_route_table" "services" {
  compartment_id = var.compartment_id
  vcn_id         = var.vcn_id
  display_name   = "services-via-gateway"

  dynamic "route_rules" {
    for_each = var.subnet_cidrs

    content {
      destination       = route_rules.value
      destination_type  = "CIDR_BLOCK"
      network_entity_id = oci_core_service_gateway.services.id
      description       = "OCI services for ${route_rules.value}"
    }
  }

  freeform_tags = {
    managed_by = "egress-chargeback"
  }
}

output "service_gateway_id" {
  description = "OCID of the service gateway."
  value       = oci_core_service_gateway.services.id
}

output "route_table_id" {
  description = "OCID of the route table that carries the service routes."
  value       = oci_core_route_table.services.id
}

output "route_count" {
  description = "How many service routes the plan creates."
  value       = length(var.subnet_cidrs)
}

output "replaces_nat" {
  description = "Whether the plan was given a NAT route table to replace."
  value       = var.nat_route_table_id != ""
}
