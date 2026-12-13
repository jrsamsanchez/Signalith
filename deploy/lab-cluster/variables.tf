# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# The Hetzner Cloud API token is read from the HCLOUD_TOKEN environment
# variable, never from a file in this folder.

variable "location" {
  description = "Hetzner location: nbg1, fsn1 or hel1."
  type        = string
  default     = "nbg1"
}

variable "home_ip" {
  description = "The only address allowed in (SSH and the web page). Empty: this computer's public IPv4 address."
  type        = string
  default     = ""
}

variable "ssh_key_name" {
  description = "The name of an SSH key already in the Hetzner project, put on every machine for root."
  type        = string
  default     = "signalith-lab"
}
