# Post-quantum protection

A large enough quantum computer would break the public-key cryptography most of the
internet uses today: RSA, elliptic-curve Diffie-Hellman (X25519, P-256) and
elliptic-curve signatures. None exists yet, but traffic recorded today could be
decrypted once one does ("record now, decrypt later"). This page says exactly which
parts of Signalith are protected against that and which are not yet.

## Summary

| What | Protection | Post-quantum? |
| --- | --- | --- |
| Web page, API, agent port, syslog over TLS (key exchange) | Hybrid X25519MLKEM768 over TLS 1.3, with clients that offer it | Yes, on TLS 1.3 |
| The same connections over TLS 1.2 | ECDHE (X25519 or P-256) | No: choose [TLS 1.3 only](#tls-13-only) (from the release after 0.4.3) |
| Signalith to OpenSearch, and between OpenSearch nodes | X25519 or P-256 over TLS 1.3 | No: OpenSearch's Java does not offer ML-KEM yet |
| Certificates (who a server is) | ECDSA P-256 (Signalith), RSA 3072 (OpenSearch) | No: see [Certificates](#certificates) |
| Cluster key sharing and join answers | Hybrid MLKEM768-X25519 (HPKE), AES-256-GCM, from the release after 0.4.3 | Yes, see [Cluster key sharing](#cluster-key-sharing) |
| Stored passwords, keys and archives | AES-256-GCM | Yes |
| Release and content signatures | Ed25519 and Sigstore | No |

## Connections to Signalith

Signalith's web page and API, the agent port and syslog over TLS use hybrid
post-quantum key exchange by default: **X25519MLKEM768**, which combines classical
X25519 with ML-KEM-768 (FIPS 203). A connection is safe unless both are broken. It
comes from the Go version Signalith is built with, needs no setting, and is checked by
Signalith's tests on every change.

It applies when the client offers it, over TLS 1.3:

| Client | Key exchange we saw |
| --- | --- |
| The Signalith agent's own connection (configuration, health) | X25519MLKEM768 |
| Fluent Bit 5.1.4 (official container image, used by the network sensor) | X25519MLKEM768 |
| Current Chrome, Edge, Firefox and Safari | X25519MLKEM768 |
| curl, rsyslog, syslog-ng and other programs built on OpenSSL 3.4 or older | X25519 (classical) |
| Anything on TLS 1.2 | X25519 or P-256 (classical) |

Programs built on OpenSSL 3.5 or newer offer X25519MLKEM768 by default. The Fluent Bit
the agent runs on Windows (4.0.3) and on Linux (the computer's OpenSSL) has not been
measured; assume classical until it is.

### TLS 1.3 only

!!! note "Arriving with the next release"
    The TLS 1.3 only setting is on `main` and comes with the release after 0.4.3.

TLS 1.2 has no post-quantum key exchange. To refuse it, set **Oldest TLS version** to
**TLS 1.3 only** on the **HTTPS** card of the **Settings** page, or in `signalith.yaml`:

```yaml
server:
  tls:
    min_version: "1.3"
```

and restart Signalith. It applies to the web page, the API, the agent port and syslog
over TLS. Browsers and Signalith agents already use TLS 1.3. Before you turn it on,
check that every syslog sender, load balancer and reverse proxy that connects with TLS
speaks TLS 1.3; one that does not is refused. The default stays TLS 1.2 or newer
because many network devices still send syslog over TLS 1.2 only.

## Signalith to OpenSearch

OpenSearch 3.9 runs on Java 25, which does not offer ML-KEM in TLS (it is planned for a
later Java). We measured both of its ports: the REST port Signalith uses and the
transport port its nodes use between themselves negotiate classical X25519 over TLS 1.3,
even though Signalith offers X25519MLKEM768. OpenSearch 2.17 runs on an older Java and
is no better.

Until OpenSearch's Java offers it, keep the OpenSearch network private: on the same
computer, a private network, or a VPN or cloud network you control (see
[Securing OpenSearch](opensearch-security.md)).

## Certificates

Certificates prove who a server is; they do not encrypt traffic. Breaking one later
does not decrypt traffic recorded earlier: an attacker would need a quantum computer at
the time of the connection, to pretend to be the server. That makes them less urgent
than key exchange, which is why standards bodies move key exchange first.

Signalith's own certificate authority makes ECDSA P-256 certificates, and OpenSearch's
are RSA 3072. Post-quantum certificates (ML-DSA, FIPS 204) are not usable yet: browsers,
operating systems and OpenSearch do not accept them, and Go cannot make them. Signalith
will move when they can. If you bring your own certificate files, the same applies to
them.

## Cluster key sharing

!!! note "Arriving with the next release"
    Post-quantum sealing of cluster keys is on `main` and comes with the release after
    0.4.3. 0.4.3 and earlier seal them with X25519 alone.

When a server joins a [cluster](cluster-cli.md), or the cluster key is rotated, the
cluster key is sealed to each server's node key, and the sealed copies travel through
or are kept in OpenSearch. Someone who keeps a copy of OpenSearch's data, such as a
backup, must not be able to open them later.

Each server's node key has two halves: an X25519 key and an ML-KEM-768 key (FIPS 203),
kept in `keys/node.key` and `keys/node-pq.key` in its state folder, each sealed under
its master key. The cluster key is sealed to both with HPKE (RFC 9180) using the hybrid
KEM MLKEM768-X25519, HKDF-SHA256 and AES-256-GCM: opening a copy takes both private
keys. A join answer also mixes in the join token's secret, as before.

- **The fingerprint** you compare when you approve a server covers the X25519 key only,
  so it reads the same on every version. The ML-KEM key is bound to the join token when
  a server joins with one. With approval by fingerprint it is not covered; if someone
  changed it in OpenSearch, the copy is still as strong as X25519 alone, and the server
  puts its own ML-KEM key back in the keyring once it is a member.
- **Servers on older versions** have no ML-KEM key. They still get copies sealed with
  X25519 alone, which they can open, so mixed versions keep working.
- **Key rotations** seal with the hybrid KEM once every server runs a version that
  reads it (cluster level 15, shown on the **Servers** page). After that, an older
  version refuses to start in the cluster, as with every level; see
  [Going back to the previous version](servers.md#going-back-to-the-previous-version).
- **A server upgraded** from an older version makes its ML-KEM key at its next start and
  adds it to the keyring by itself. Copies made before that stay sealed with X25519
  alone: rotate the cluster key (`signalith cluster rotate-key`, see
  [cluster-cli.md](cluster-cli.md#rotate-key)) once every server is upgraded, so no
  copy of the key in use is sealed classically any more.
- **If `keys/node-pq.key` is damaged** or does not match its public key, the server
  refuses to start its cluster part and says so. Delete the file and start Signalith
  again: it makes a new one and lists it in the keyring by itself. A copy of the cluster
  key already sealed to the old one can no longer be opened, so if the server asks for
  the key, give it again with `signalith cluster import-key`.

## Data at rest

Signalith encrypts the passwords, keys and archives it stores with AES-256-GCM (see
[Encryption](encryption.md)). A quantum computer at best halves the strength of a
symmetric key, which leaves AES-256 with a large margin.

## Signatures on releases and content

Release files are signed with Sigstore, and detection content updates and agent
releases with Ed25519. These are classical. A forged signature needs a quantum computer
at the time of the forgery, not a recording, so this is not a record-now risk. Signalith
will add post-quantum signatures when the signing tools support them.
