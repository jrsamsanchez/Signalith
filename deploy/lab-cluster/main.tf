# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# A small lab of several Signalith servers on Hetzner Cloud, set up from
# the released packages the way docs/multi-server.md tells a person to:
# see README.md. Its own Terraform state, apart from deploy/lab.
#
#   terraform apply     makes the machines (about $0.04 an hour)
#   terraform destroy   deletes them, so nothing is billed

provider "hcloud" {}

data "http" "home_ip" {
  count = var.home_ip == "" ? 1 : 0
  url   = "https://ipv4.icanhazip.com"
}

data "hcloud_ssh_key" "you" {
  name = var.ssh_key_name
}

locals {
  home_ip = var.home_ip != "" ? var.home_ip : chomp(data.http.home_ip[0].response_body)
  domain  = "cluster.internal"
  # siem-a keeps OpenSearch (signalith opensearch install) and is the
  # first server; siem-b joins from Ubuntu with the .deb, siem-c from
  # Rocky Linux with the .rpm; client sends agent and syslog traffic and
  # runs the drills against the servers.
  machines = {
    "siem-a" = { type = "cx33", image = "ubuntu-24.04", ip = "10.0.2.11" }
    "siem-b" = { type = "cx23", image = "ubuntu-24.04", ip = "10.0.2.12" }
    "siem-c" = { type = "cx23", image = "rocky-9", ip = "10.0.2.13" }
    "client" = { type = "cx23", image = "ubuntu-24.04", ip = "10.0.2.21" }
  }
  hosts = join("\n", [for k, v in local.machines : "${v.ip} ${k}.${local.domain} ${k}"])
}

resource "hcloud_network" "lab" {
  name     = "signalith-cluster-lab"
  ip_range = "10.0.0.0/16"
}

resource "hcloud_network_subnet" "lab" {
  network_id   = hcloud_network.lab.id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = "10.0.2.0/24"
}

# Only your address gets in; the machines reach each other on the private
# network.
resource "hcloud_firewall" "lab" {
  name = "signalith-cluster-lab"
  rule {
    description = "SSH"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = ["${local.home_ip}/32"]
  }
  rule {
    description = "Signalith web page"
    direction   = "in"
    protocol    = "tcp"
    port        = "9000"
    source_ips  = ["${local.home_ip}/32"]
  }
}

resource "hcloud_server" "m" {
  for_each     = local.machines
  name         = "cl-${each.key}"
  server_type  = each.value.type
  image        = each.value.image
  location     = var.location
  ssh_keys     = [data.hcloud_ssh_key.you.id]
  firewall_ids = [hcloud_firewall.lab.id]
  labels       = { lab = "signalith-cluster" }
  # The other machines' names, on the private network.
  user_data = "#cloud-config\nhostname: ${each.key}\nruncmd:\n  - [sh, -c, \"echo ${base64encode(local.hosts)} | base64 -d >> /etc/hosts\"]\n"
  network {
    network_id = hcloud_network.lab.id
    ip         = each.value.ip
  }
  public_net {
    ipv4_enabled = true
    ipv6_enabled = false
  }
  lifecycle {
    ignore_changes = [user_data]
  }
  depends_on = [hcloud_network_subnet.lab]
}
