# Cluster lab

Three Signalith servers on Hetzner Cloud, set up from the released packages by following
[Adding servers](../../docs/multi-server.md) step by step, then a week of faults under a
steady stream of events. It checks what CI cannot: joins from the real `.deb` and `.rpm` on
separate machines, traffic between machines, a rolling upgrade of the packages, and a long
run.

| Machine | System | What it is |
| --- | --- | --- |
| siem-a | Ubuntu 24.04, 4 cores | The first server, with OpenSearch (`signalith opensearch install`) |
| siem-b | Ubuntu 24.04 | Joins with the Linux line, the `.deb` installed first |
| siem-c | Rocky Linux 9 | Joins with the Linux line, the `.rpm` installed first |
| client | Ubuntu 24.04 | Sends events and runs the soak (`soak.sh`) |

About €0.12 an hour, so about $22 a week (siem-c is a dedicated-core ccx13 when the
project's shared-core limit is full). It has its own Terraform state, apart from
`deploy/lab`, and makes nothing that lab uses.

## Make it

From this folder, with the Hetzner token in `HCLOUD_TOKEN` and the `signalith-lab` SSH key
already in the project:

```sh
terraform init
terraform apply
```

`terraform output machines` lists the addresses. Only your address may connect.

## Set it up

Follow the docs, as a person would, and write down every place they are wrong or unclear:

1. **siem-a:** add the apt repository and install the previous release's package
   ([Install packages](../../docs/install-packages.md)), then
   `sudo signalith opensearch install`.
2. **Prepare OpenSearch** for a second server. The OpenSearch that
   `signalith opensearch install` set up serves only siem-a
   ([Adding servers](../../docs/multi-server.md#opensearch-that-signalith-installed)), so
   for this lab only: add siem-b and siem-c to its service with a systemd drop-in
   (`IPAddressAllow=10.0.2.0/24`), and set `network.host` and its certificate as the Linux
   steps say. Don't run `signalith opensearch install` again afterwards: it writes its
   settings again and undoes both, and so may a package upgrade that runs it.
3. **siem-b:** install the same version's `.deb`; on siem-a, make a token
   (`sudo signalith cluster token -url https://10.0.2.11:9000 -node-url https://10.0.2.12:9000`,
   or the **Add a server** dialog) and run the Linux line on siem-b.
4. **siem-c:** the same with the `.rpm` and `-node-url https://10.0.2.13:9000`. Open its
   ports in firewalld first:
   `firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.2.0/24 port port=9000 protocol=tcp accept'`
   (and 7779, and 8088 for HEC), then `firewall-cmd --reload`.
5. **Agents and HEC:** turn on HEC, make a token, and put it in `/root/soak/token` on the
   client with the cluster's CA in `/root/soak/ca.pem`. Give the client root SSH to the
   three servers.
6. **Drills**, each checked on the Servers page and with `soak.sh check`: kill the job
   server, cut a server off from OpenSearch, drain and remove siem-c (the key rotates),
   add it back with `signalith cluster new-identity` and a new token, rotate the key by
   hand, and a rolling upgrade to the newest release with `apt`/`dnf`
   ([Rolling upgrade](../../docs/servers.md#rolling-upgrade-one-server-at-a-time)).

## The soak

On the client, run `soak.sh send` every minute, `soak.sh check` every 5 minutes and
`soak.sh chaos` every 3 hours, with systemd timers. After a week, `soak.sh verify` says how
many events were sent and stored (none may be lost or stored twice), how many faults the
cluster took and whether it was whole again within 3 minutes of each.

## Take it down

```sh
terraform destroy
```

Check that the plan lists only the `cl-*` machines and this lab's network and firewall.
