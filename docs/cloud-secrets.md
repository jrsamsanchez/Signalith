---
description: Keep Signalith's passwords and keys in AWS Secrets Manager, Azure Key Vault or Google Secret Manager, on Kubernetes or on a cloud VM, without giving Signalith cloud credentials.
---

# Secrets from a cloud secret store

Signalith reads each of its secrets from a file (the `SIGNALITH_..._FILE` variables, see
[Configuration](configuration.md#environment-variables)). So a cloud secret store can hand
them over without Signalith ever calling the cloud itself: a small, well-known tool
fetches the secret and puts it in a file only Signalith can read. Signalith holds no cloud
credentials, and the secret store's own audit trail records every read.

This page shows two ways:

- [Kubernetes](#kubernetes): the External Secrets Operator copies secrets from the
  store into Kubernetes Secrets, which the [Helm chart](kubernetes.md) already reads.
- [A Linux VM](#a-linux-vm): a short systemd service fetches them at boot into memory,
  and systemd hands them to Signalith as credentials.

## What to keep in the store

| Secret | Variable | Notes |
| --- | --- | --- |
| OpenSearch password | `SIGNALITH_OPENSEARCH_PASSWORD_FILE` | For an OpenSearch you run yourself, or a managed one |
| Single sign-on client secret | `SIGNALITH_OIDC_CLIENT_SECRET_FILE` | See [Single sign-on](sso.md) |
| AI model API key | `SIGNALITH_ASSISTANT_API_KEY_FILE` | See [AI tools](ai-tools.md) |
| Directory (LDAP) bind password | `SIGNALITH_LDAP_BIND_PASSWORD_FILE` | |
| Okta API token, private key | `SIGNALITH_OKTA_API_TOKEN_FILE`, `SIGNALITH_OKTA_PRIVATE_KEY_FILE` | See [Okta](okta.md) |
| NVD API key | `SIGNALITH_NVD_API_KEY_FILE` | See [Vulnerability scanning](vulnerabilities.md) |
| Master key | `LoadCredential=master.key` on Linux | See [Encryption](encryption.md#the-master-key). On Kubernetes, see [below](#the-master-key-on-kubernetes) |

A setting that comes from a file is shown locked on the **Settings** page, so nobody
changes it there by mistake. Signalith reads these files when it starts: after you change a
secret in the store, restart Signalith.

Name the secrets with a common prefix, such as `signalith/`, so one read-only permission
covers them all and nothing else.

## Kubernetes

The [External Secrets Operator](https://external-secrets.io) (ESO) runs in the cluster,
reads secrets from AWS Secrets Manager, Azure Key Vault, Google Secret Manager and others,
and keeps Kubernetes Secrets up to date with them. It signs in to the cloud with the
cluster's workload identity, so no cloud key is stored anywhere.

1. **Install ESO** in its own namespace:

    ```
    helm repo add external-secrets https://charts.external-secrets.io
    helm install external-secrets external-secrets/external-secrets \
      -n external-secrets --create-namespace
    ```

2. **Let it read the secrets, and nothing else.** On AWS, make an IAM role for a service
   account (IRSA) named `signalith-secrets` in Signalith's namespace, with this policy
   (`eksctl create iamserviceaccount` does both in one step):

    ```json
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
      "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
      "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:signalith/*"}]}
    ```

    On Azure, give a workload identity the **Key Vault Secrets User** role on the vault.
    On Google Cloud, give a workload identity service account
    **Secret Manager Secret Accessor** on each secret.

3. **Point a SecretStore at the store**, in Signalith's namespace. For AWS:

    ```yaml
    apiVersion: external-secrets.io/v1
    kind: SecretStore
    metadata: { name: cloud, namespace: signalith }
    spec:
      provider:
        aws:
          service: SecretsManager
          region: us-east-1
          auth:
            jwt:
              serviceAccountRef: { name: signalith-secrets }
    ```

    For Azure the provider is `azurekv` with the vault's URL and
    `authType: WorkloadIdentity`; for Google Cloud it is `gcpsm` with the project ID and
    `auth.workloadIdentity`. ESO's documentation has the details for each.

4. **Make the Secrets the chart reads.** The OpenSearch sign-in goes in the Secret named
   by `opensearch.external.existingSecret` (with `username`, `password` and `ca.crt`):

    ```yaml
    apiVersion: external-secrets.io/v1
    kind: ExternalSecret
    metadata: { name: signalith-opensearch, namespace: signalith }
    spec:
      refreshInterval: 1h
      secretStoreRef: { name: cloud, kind: SecretStore }
      target: { name: signalith-opensearch }
      data:
        - { secretKey: username, remoteRef: { key: signalith/opensearch, property: username } }
        - { secretKey: password, remoteRef: { key: signalith/opensearch, property: password } }
        - { secretKey: ca.crt,   remoteRef: { key: signalith/opensearch, property: ca } }
    ```

    The other secrets go in a Secret of their own, here `signalith-extra`, made the same
    way. The chart can't mount another Secret as files yet, so they reach Signalith as
    environment variables through `server.extraEnv`. That is the fallback here: only the
    Signalith process and people who can exec into its pod can read them.

    ```yaml
    server:
      extraEnv:
        - name: SIGNALITH_OIDC_CLIENT_SECRET
          valueFrom: { secretKeyRef: { name: signalith-extra, key: oidc-client-secret } }
        - name: SIGNALITH_ASSISTANT_API_KEY
          valueFrom: { secretKeyRef: { name: signalith-extra, key: assistant-api-key } }
    ```

5. **After a change in the store**, wait for ESO to copy it (up to `refreshInterval`),
   then restart the servers: `kubectl -n signalith rollout restart statefulset signalith`.

### The master key on Kubernetes

Each server keeps its own master key on its own volume (see
[Kubernetes](kubernetes.md)). Protect it by putting the volumes on storage encrypted with a
key from the cloud's key service: on AWS, an EBS StorageClass with `encrypted: "true"` and
your KMS key's `kmsKeyId`; on Azure, a disk encryption set with a customer-managed key; on
Google Cloud, a StorageClass with `disk-encryption-kms-key`. Set it in
`server.persistence.storageClass` before the first install: a volume's StorageClass can't
change afterwards.

## A Linux VM

On a VM, the VM's own identity reads the store: an EC2 instance profile, an Azure managed
identity or a Google Cloud service account. Give it read access to the `signalith/`
secrets only, as in step 2 above.

A one-shot service fetches the secrets at each boot into `/run/credstore`, which is in
memory and readable by root alone. systemd then passes them to Signalith as
[credentials](https://systemd.io/CREDENTIALS/), which only the service can read. This
needs systemd 248 or later (Ubuntu 22.04, Debian 12, RHEL 9 and newer have it).

1. **Make the fetching service**, `/etc/systemd/system/signalith-secrets.service`. This
   one uses the AWS CLI:

    ```ini
    [Unit]
    Description=Fetch Signalith's secrets from AWS Secrets Manager
    Before=signalith.service
    Wants=network-online.target
    After=network-online.target

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    UMask=0077
    ExecStart=/bin/sh -ec 'mkdir -p /run/credstore; chmod 700 /run/credstore; \
      aws secretsmanager get-secret-value --secret-id signalith/opensearch \
        --query SecretString --output text > /run/credstore/signalith-opensearch.json; \
      jq -er .password /run/credstore/signalith-opensearch.json > /run/credstore/signalith-opensearch-password; \
      rm -f /run/credstore/signalith-opensearch.json'

    [Install]
    RequiredBy=signalith.service
    ```

    It reads the same secret as the Kubernetes example, `signalith/opensearch`, a JSON
    object with `username`, `password` and `ca`, so it needs `jq`. On Azure, use `az keyvault secret show --vault-name <vault> --name <name> --query value -o tsv`
    after `az login --identity`. On Google Cloud, use
    `gcloud secrets versions access latest --secret=<name>`.

2. **Hand it to Signalith.** Run `sudo systemctl edit signalith` and add:

    ```ini
    [Unit]
    Requires=signalith-secrets.service
    After=signalith-secrets.service

    [Service]
    LoadCredential=opensearch-password:/run/credstore/signalith-opensearch-password
    Environment=SIGNALITH_OPENSEARCH_PASSWORD_FILE=%d/opensearch-password
    ```

    `%d` is the folder systemd puts the service's credentials in. Add one
    `LoadCredential` and one `Environment` line for each secret.

3. **Start it:** `sudo systemctl daemon-reload`, `sudo systemctl enable signalith-secrets`,
   then `sudo systemctl restart signalith`. `sudo signalith secrets status` shows where
   each value comes from.

**The master key** works the same way: fetch it to `/run/credstore/signalith-master.key`
and add `LoadCredential=master.key:/run/credstore/signalith-master.key`. Signalith looks
for `master.key` among its credentials before anything else. Put the key you already use
in the store first (`/var/lib/signalith/keys/master.key`): a different key can't read the
passwords already stored. Then remove the old file, as
[Keeping the key elsewhere](encryption.md#keeping-the-key-elsewhere) describes.

## Security notes

- **Read-only, and only these secrets.** The identity that reads them never needs to
  write, list every secret, or reach any other service.
- **No cloud keys on disk.** Use workload identity on Kubernetes and the VM's own
  identity on a VM, never an access key in a file.
- **Watch the reads.** AWS CloudTrail, Azure's activity log and Google Cloud's audit
  logs record each read of a secret. Send them to Signalith
  ([AWS CloudTrail](aws-cloudtrail.md), [Entra ID and Azure](azure.md),
  [Google Cloud](google-cloud.md)) to see who read what.
- **Rotate on a schedule.** Change the secret in the store, then restart Signalith. For
  the OpenSearch password, change it in OpenSearch and in the store, then restart
  Signalith at once: between the change and the restart Signalith can't write to
  OpenSearch, and agents hold their events and send them again. To avoid even that gap,
  give Signalith a second OpenSearch user with the same role, switch to it, then remove
  the first.
- **Not in plain environment variables on a VM.** Other programs can sometimes read a
  program's environment; files and credentials are safer.
