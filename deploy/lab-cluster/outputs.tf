# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
output "machines" {
  description = "Each machine's public address, for ssh root@<address>."
  value       = { for k, s in hcloud_server.m : k => s.ipv4_address }
}

output "siem_a" {
  description = "The first server's web page."
  value       = "https://${hcloud_server.m["siem-a"].ipv4_address}:9000"
}
