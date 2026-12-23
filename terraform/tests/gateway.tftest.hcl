# The provider is mocked, so the tests plan the gateway and route table without
# credentials or a real tenancy.
mock_provider "oci" {}

variables {
  tenancy_ocid   = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region         = "ap-mumbai-1"
  compartment_id = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  vcn_id         = "ocid1.vcn.oc1.ap-mumbai-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  service_ids    = ["ocid1.service.oc1.ap-mumbai-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
  subnet_cidrs   = ["10.20.1.0/24", "10.20.2.0/24"]
}

run "plans_a_service_gateway_and_two_routes" {
  command = plan

  assert {
    condition     = output.route_count == 2
    error_message = "one service route per subnet CIDR."
  }

  assert {
    condition     = output.replaces_nat == false
    error_message = "no NAT route table was given, so nothing is being replaced."
  }
}

run "accepts_a_nat_route_table_to_replace" {
  command = plan

  variables {
    nat_route_table_id = "ocid1.routetable.oc1.ap-mumbai-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  assert {
    condition     = output.replaces_nat == true
    error_message = "the flag should follow the variable."
  }
}

run "rejects_an_empty_service_list" {
  command = plan

  variables {
    service_ids = []
  }

  expect_failures = [var.service_ids]
}

run "rejects_a_service_id_that_is_not_an_ocid" {
  command = plan

  variables {
    service_ids = ["all-services"]
  }

  expect_failures = [var.service_ids]
}

run "rejects_an_invalid_subnet_cidr" {
  command = plan

  variables {
    subnet_cidrs = ["not-a-block"]
  }

  expect_failures = [var.subnet_cidrs]
}
