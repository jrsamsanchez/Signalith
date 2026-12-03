#!/bin/bash
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# A one-off test of Signalith on AWS, in an account kept for testing:
#   - the Helm chart on EKS with the chart's own OpenSearch (release "sig",
#     namespace signalith), checked by the chart's smoke test;
#   - the chart against Amazon OpenSearch Service with a password user
#     (release "aos", namespace sig-aos), its sign-in delivered from AWS
#     Secrets Manager by the External Secrets Operator (docs/cloud-secrets.md);
#   - GuardDuty findings shaped by an EventBridge input transformer and read
#     by a custom parser (docs/aws-guardduty.md).
#
# Run it from AWS CloudShell or any shell signed in to the test account:
#   bash aws.sh up       makes everything (about 40 minutes); safe to run again
#   bash aws.sh test     runs the checks and writes ~/signalith-cloudtest/results.txt
#   bash aws.sh down     deletes everything it made, so nothing keeps costing
#   bash aws.sh cost     what is still running
# Everything it makes is tagged purpose=signalith-test, in REGION.
set -euo pipefail
# Files this script writes (passwords among them) are its user's alone.
umask 077
REGION=${REGION:-us-east-1}
NAME=signalith-test
VER=${VER:-0.4.2}
# Free-plan AWS accounts allow only free-tier instance types: use
# NODE_TYPE=m7i-flex.large there.
NODE_TYPE=${NODE_TYPE:-t3.large}
OS_TYPE=${OS_TYPE:-t3.medium.search}
DIR=$HOME/signalith-cloudtest
BIN=$DIR/bin
RES=$DIR/results.txt
export PATH=$BIN:$PATH AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
mkdir -p "$BIN" && chmod 700 "$DIR"
say() { printf '\n== %s\n' "$*"; }
ok() { echo "ok: $*" | tee -a "$RES"; }
bad() { echo "FAIL: $*" | tee -a "$RES"; }
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)

tools() {
  # Pinned versions, each checked against its project's published SHA-256.
  arch=amd64; [ "$(uname -m)" = aarch64 ] && arch=arm64
  if ! command -v kubectl >/dev/null; then
    sum=c2ba72c115d524b72aaee9aab8df8b876e1596889d2f3f27d68405262ce86ca1; [ $arch = arm64 ] && sum=76cd7a2aa59571519b68c3943521404cbce55dafb7d8866f8d0ea2995b396eef
    curl -fsSLo "$DIR/kubectl" "https://dl.k8s.io/release/v1.33.4/bin/linux/$arch/kubectl"
    echo "$sum  $DIR/kubectl" | sha256sum -c --quiet && install -m 0755 "$DIR/kubectl" "$BIN/kubectl" && rm -f "$DIR/kubectl"
  fi
  if ! command -v helm >/dev/null; then
    f=helm-v3.18.6-linux-$arch.tar.gz
    curl -fsSLo "$DIR/$f" "https://get.helm.sh/$f"
    echo "$(curl -fsSL "https://get.helm.sh/$f.sha256sum" | cut -d' ' -f1)  $DIR/$f" | sha256sum -c --quiet
    tar -xzf "$DIR/$f" -C "$BIN" --strip-components=1 "linux-$arch/helm" && rm -f "$DIR/$f"
  fi
  if ! command -v eksctl >/dev/null; then
    sum=07c6d0c2168056fdcb3e6869afc872ae36b5a1e91ae0d07307fdd6269bae7328; [ $arch = arm64 ] && sum=1b30f0aa6b08f7c89f67d724ba66c809829661b3843b54cb235cafd2b73007ee
    f=eksctl_Linux_$arch.tar.gz
    curl -fsSLo "$DIR/$f" "https://github.com/eksctl-io/eksctl/releases/download/v0.220.0/$f"
    echo "$sum  $DIR/$f" | sha256sum -c --quiet && tar -xzf "$DIR/$f" -C "$BIN" eksctl && rm -f "$DIR/$f"
  fi
  [ -d "$DIR/repo" ] || git clone -q --depth 1 --branch "v$VER" https://github.com/jrsamsanchez/Signalith.git "$DIR/repo"
}

cluster() {
  say "EKS cluster (about 20 minutes)"
  cat >"$DIR/cluster.yaml" <<EOF
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata: { name: $NAME, region: $REGION, tags: { purpose: signalith-test } }
iam: { withOIDC: true }
addons:
  - { name: vpc-cni, configurationValues: '{"enableNetworkPolicy":"true"}' }
  - { name: aws-ebs-csi-driver, wellKnownPolicies: { ebsCSIController: true } }
  - { name: coredns }
  - { name: kube-proxy }
managedNodeGroups:
  - name: nodes
    instanceType: $NODE_TYPE
    desiredCapacity: 5
    maxSize: 5
    privateNetworking: true
    volumeEncrypted: true
    disableIMDSv1: true
EOF
  eksctl get cluster --name $NAME >/dev/null 2>&1 || eksctl create cluster -f "$DIR/cluster.yaml"
  # A run cut short (CloudShell ends idle sessions) may have left the
  # control plane without its nodes or add-ons: finish them.
  until [ "$(aws eks describe-cluster --name $NAME --query cluster.status --output text)" = ACTIVE ]; do sleep 30; done
  eksctl utils associate-iam-oidc-provider --cluster $NAME --approve >/dev/null
  eksctl get nodegroup --cluster $NAME 2>/dev/null | grep -q nodes || eksctl create nodegroup -f "$DIR/cluster.yaml"
  eksctl create addon -f "$DIR/cluster.yaml" 2>/dev/null || true
  # Without kube-proxy no Service address works, DNS included. eksctl
  # skips the rest of the add-ons once one exists, so check each.
  for a in kube-proxy coredns; do
    aws eks describe-addon --cluster-name $NAME --addon-name $a >/dev/null 2>&1 || aws eks create-addon --cluster-name $NAME --addon-name $a >/dev/null
    aws eks wait addon-active --cluster-name $NAME --addon-name $a
  done
  eksctl utils write-kubeconfig --cluster $NAME >/dev/null
  # Volumes encrypted at rest, the default for every claim.
  kubectl apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: { name: gp3-encrypted, annotations: { storageclass.kubernetes.io/is-default-class: "true" } }
provisioner: ebs.csi.aws.com
parameters: { type: gp3, encrypted: "true" }
volumeBindingMode: WaitForFirstConsumer
allowVolumeExpansion: true
EOF
  kubectl annotate sc gp2 storageclass.kubernetes.io/is-default-class- >/dev/null 2>&1 || true
}

# Amazon OpenSearch Service, in the cluster's private subnets, reachable
# only from the cluster's nodes, with fine-grained access control.
opensearch() {
  say "Amazon OpenSearch Service domain (about 20 minutes)"
  vpc=$(aws eks describe-cluster --name $NAME --query cluster.resourcesVpcConfig.vpcId --output text)
  csg=$(aws eks describe-cluster --name $NAME --query cluster.resourcesVpcConfig.clusterSecurityGroupId --output text)
  if ! aws opensearch describe-domain --domain-name sig-test >/dev/null 2>&1; then
    # A domain in a VPC needs OpenSearch's service-linked role, once per account.
    aws iam get-role --role-name AWSServiceRoleForAmazonOpenSearchService >/dev/null 2>&1 ||
      aws iam create-service-linked-role --aws-service-name opensearchservice.amazonaws.com >/dev/null
    # 2.17 is the 2.x version Signalith is tested with; otherwise the newest 2.x.
    ver=$(aws opensearch list-versions --query 'Versions[?starts_with(@, `OpenSearch_2.`)]' --output text | tr '\t' '\n' | sort -V)
    echo "$ver" | grep -qx OpenSearch_2.17 && ver=OpenSearch_2.17 || ver=$(echo "$ver" | tail -1)
    subnets=$(aws ec2 describe-subnets --filters Name=vpc-id,Values=$vpc Name=tag:kubernetes.io/role/internal-elb,Values=1 --query 'Subnets[:2].SubnetId' --output text | tr '\t' ',')
    sg=$(aws ec2 describe-security-groups --filters Name=group-name,Values=sig-test-opensearch Name=vpc-id,Values=$vpc --query 'SecurityGroups[0].GroupId' --output text)
    if [ "$sg" = None ]; then
      sg=$(aws ec2 create-security-group --group-name sig-test-opensearch --description "Signalith test OpenSearch" --vpc-id $vpc --query GroupId --output text)
      aws ec2 authorize-security-group-ingress --group-id $sg --protocol tcp --port 443 --source-group $csg >/dev/null
    fi
    master=$(openssl rand -base64 24 | tr -d '/+=')A1!
    umask 077; printf '%s' "$master" >"$DIR/master-password"
    # The master password goes to the AWS CLI in a file, never in argv.
    M=$master python3 -c 'import json,os;print(json.dumps({"Enabled":True,"InternalUserDatabaseEnabled":True,"MasterUserOptions":{"MasterUserName":"admin","MasterUserPassword":os.environ["M"]}}))' >"$DIR/advanced-security.json"
    unset master
    aws opensearch create-domain --domain-name sig-test --engine-version "$ver" \
      --cluster-config InstanceType=$OS_TYPE,InstanceCount=2,ZoneAwarenessEnabled=true,ZoneAwarenessConfig={AvailabilityZoneCount=2} \
      --ebs-options EBSEnabled=true,VolumeType=gp3,VolumeSize=20 \
      --vpc-options SubnetIds=$subnets,SecurityGroupIds=$sg \
      --encryption-at-rest-options Enabled=true --node-to-node-encryption-options Enabled=true \
      --domain-endpoint-options EnforceHTTPS=true,TLSSecurityPolicy=Policy-Min-TLS-1-2-PFS-2023-10 \
      --advanced-security-options "file://$DIR/advanced-security.json" \
      --access-policies "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"*\"},\"Action\":\"es:ESHttp*\",\"Resource\":\"arn:aws:es:$REGION:$ACCOUNT:domain/sig-test/*\"}]}" \
      --tag-list Key=purpose,Value=signalith-test >/dev/null
    rm -f "$DIR/advanced-security.json"
  fi
  until [ "$(aws opensearch describe-domain --domain-name sig-test --query 'DomainStatus.Endpoints.vpc' --output text)" != None ]; do sleep 30; done
  until [ "$(aws opensearch describe-domain --domain-name sig-test --query 'DomainStatus.Processing' --output text)" = False ]; do sleep 30; done
  echo "endpoint: $(endpoint)"
}
endpoint() { aws opensearch describe-domain --domain-name sig-test --query 'DomainStatus.Endpoints.vpc' --output text; }

# os_call METHOD PATH [BODY]: a call to the domain as its master user, from
# a pod in the cluster (the domain has no public address).
os_call() {
  # The master password reaches the pod as a Secret file, a curl config
  # that curl reads with -K: never in its spec or on a command line.
  if ! kubectl -n default get pod os-client >/dev/null 2>&1; then
    P=$(cat "$DIR/master-password") python3 -c 'import os;print("user = \"admin:%s\"" % os.environ["P"].replace("\\","\\\\").replace("\"","\\\""))' >"$DIR/master-curl"
    kubectl -n default create secret generic os-master --from-file=k="$DIR/master-curl" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    rm -f "$DIR/master-curl"
    kubectl -n default run os-client --restart=Never --image=curlimages/curl:8.15.0 --overrides='{"spec":{"containers":[{"name":"os-client","image":"curlimages/curl:8.15.0","command":["sleep","3600"],"volumeMounts":[{"name":"m","mountPath":"/m","readOnly":true}]}],"volumes":[{"name":"m","secret":{"secretName":"os-master","defaultMode":288}}],"securityContext":{"fsGroup":101}}}' >/dev/null
    kubectl -n default wait pod/os-client --for=condition=Ready --timeout=120s >/dev/null
  fi
  # Amazon OpenSearch Service resets TLS handshakes that offer X25519 key
  # shares (seen 2026-12 with Policy-Min-TLS-1-2-PFS-2023-10): use P-256.
  printf '%s' "${3:-}" | kubectl -n default exec -i os-client -- sh -c \
    "curl -sS --curves prime256v1 -K /m/k -X $1 -H 'Content-Type: application/json' 'https://$(endpoint)$2' ${3:+--data-binary @-}"
  echo
}
os_done() { kubectl -n default delete pod/os-client secret/os-master --ignore-not-found >/dev/null; }

# Signalith's two least-privilege users, as internal/ospki/security/roles.yml
# defines their roles: signalith (signalith_server) and signalith-audit
# (signalith_audit_writer, which only adds audit records), kept in Secrets
# Manager; and the audit retention policy, which only the master user may
# change, as deploy/docker/opensearch/load-security.sh makes it.
aos_user() {
  say "Signalith's users on the domain"
  if aws secretsmanager describe-secret --secret-id signalith/opensearch >/dev/null 2>&1; then
    aws secretsmanager get-secret-value --secret-id signalith/opensearch --query SecretString --output text >"$DIR/os-secret.json"
    store=put
  else
    echo '{}' >"$DIR/os-secret.json"
    store=create
  fi
  CA=$(for n in 1 2 3 4; do curl -fsSL "https://www.amazontrust.com/repository/AmazonRootCA$n.pem"; done) python3 - "$DIR/os-secret.json" <<'PY'
import json, os, secrets, sys
p = sys.argv[1]
s = json.load(open(p))
s.setdefault("username", "signalith")
s.setdefault("password", secrets.token_urlsafe(24) + "B2!")
s.setdefault("auditUsername", "signalith-audit")
s.setdefault("auditPassword", secrets.token_urlsafe(24) + "C3!")
s["ca"] = s.get("ca") or os.environ["CA"]
json.dump(s, open(p, "w"))
PY
  os_call PUT /_plugins/_security/api/roles/signalith_server '{"cluster_permissions":["cluster_monitor","cluster_composite_ops","indices:data/read/scroll*","indices:admin/index_template/*","cluster:admin/opendistro/ism/policy/get"],"index_permissions":[{"index_patterns":["/signalith(?!.*_audit-).*/"],"allowed_actions":["crud","create_index","manage"]},{"index_patterns":["signalith*_audit-*"],"allowed_actions":["read","indices:monitor/*","indices:admin/mappings/get","indices:admin/refresh*"]}]}'
  os_call PUT /_plugins/_security/api/roles/signalith_audit_writer '{"cluster_permissions":["indices:data/write/bulk"],"index_permissions":[{"index_patterns":["signalith*_audit-*"],"allowed_actions":["indices:data/write/bulk*","indices:data/write/index","indices:admin/create","indices:admin/auto_create","indices:admin/mapping/auto_put"]}]}'
  # The passwords go to the pod through stdin (os_call), never argv.
  for u in username:password auditUsername:auditPassword; do
    name=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$DIR/os-secret.json" "${u%:*}")
    body=$(python3 -c 'import json,sys;print(json.dumps({"password":json.load(open(sys.argv[1]))[sys.argv[2]]}))' "$DIR/os-secret.json" "${u#*:}")
    os_call PUT "/_plugins/_security/api/internalusers/$name" "$body"
    unset body
  done
  os_call PUT /_plugins/_security/api/rolesmapping/signalith_server '{"users":["signalith"]}'
  os_call PUT /_plugins/_security/api/rolesmapping/signalith_audit_writer '{"users":["signalith-audit"]}'
  # The policy of internal/audit/ism.go, ISMPolicy("signalith", 400).
  os_call PUT /_plugins/_ism/policies/signalith_audit-retention '{"policy":{"description":"Signalith audit records (signalith_audit-*): keep_days 400, deleted 445 days after the month began","default_state":"keep","states":[{"name":"keep","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"445d"}}]},{"name":"delete","actions":[{"delete":{}}],"transitions":[]}],"ism_template":[{"index_patterns":["signalith_audit-*"],"priority":100}]}}'
  os_done
  if [ $store = create ]; then
    aws secretsmanager create-secret --name signalith/opensearch --secret-string "file://$DIR/os-secret.json" --tags Key=purpose,Value=signalith-test >/dev/null
  else
    aws secretsmanager put-secret-value --secret-id signalith/opensearch --secret-string "file://$DIR/os-secret.json" >/dev/null
  fi
  rm -f "$DIR/os-secret.json"
}

# The External Secrets Operator, as docs/cloud-secrets.md shows.
eso() {
  say "External Secrets Operator"
  helm upgrade --install external-secrets oci://ghcr.io/external-secrets/charts/external-secrets -n external-secrets --create-namespace --wait >/dev/null
  pol=arn:aws:iam::$ACCOUNT:policy/signalith-test-secrets
  aws iam get-policy --policy-arn $pol >/dev/null 2>&1 || aws iam create-policy --policy-name signalith-test-secrets --policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"secretsmanager:GetSecretValue\",\"secretsmanager:DescribeSecret\"],\"Resource\":\"arn:aws:secretsmanager:$REGION:$ACCOUNT:secret:signalith/*\"}]}" >/dev/null
  kubectl create namespace sig-aos --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  eksctl create iamserviceaccount --cluster $NAME --namespace sig-aos --name signalith-secrets \
    --attach-policy-arn $pol --role-name signalith-test-secrets --approve --override-existing-serviceaccounts >/dev/null
  kubectl apply -f - <<EOF
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: { name: cloud, namespace: sig-aos }
spec:
  provider:
    aws:
      service: SecretsManager
      region: $REGION
      auth: { jwt: { serviceAccountRef: { name: signalith-secrets } } }
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: { name: signalith-opensearch, namespace: sig-aos }
spec:
  refreshInterval: 1h
  secretStoreRef: { name: cloud, kind: SecretStore }
  target: { name: signalith-opensearch }
  data:
    - { secretKey: username, remoteRef: { key: signalith/opensearch, property: username } }
    - { secretKey: password, remoteRef: { key: signalith/opensearch, property: password } }
    - { secretKey: auditUsername, remoteRef: { key: signalith/opensearch, property: auditUsername } }
    - { secretKey: auditPassword, remoteRef: { key: signalith/opensearch, property: auditPassword } }
    - { secretKey: ca.crt,   remoteRef: { key: signalith/opensearch, property: ca } }
EOF
  kubectl -n sig-aos wait externalsecret/signalith-opensearch --for=condition=Ready --timeout=120s
}

# Test-only values: the smoke test signs in with a password over HTTP
# Basic, which two-step sign-in for admins refuses. Every value lives in this
# file, not in --set, because the smoke test upgrades with this file alone:
# an upgrade without opensearch.replicas=3 would shrink OpenSearch to one node.
values() {
  cat >"$DIR/values-test.yaml" <<EOF
opensearch:
  replicas: 3
server:
  replicas: 2
  config: { auth: { mfa_required: "off" } }
scanner:
  enabled: true
EOF
}

install_charts() {
  values
  say "Signalith $VER with the chart's own OpenSearch"
  helm upgrade --install sig oci://ghcr.io/jrsamsanchez/charts/signalith --version "$VER" -n signalith --create-namespace \
    -f "$DIR/values-test.yaml" --wait --timeout 20m
  say "Signalith $VER with Amazon OpenSearch Service"
  helm upgrade --install aos oci://ghcr.io/jrsamsanchez/charts/signalith --version "$VER" -n sig-aos \
    -f "$DIR/values-test.yaml" --set opensearch.enabled=false \
    --set "opensearch.external.urls[0]=https://$(endpoint):443" \
    --set opensearch.external.existingSecret=signalith-opensearch --set opensearch.external.auth=password \
    --wait --timeout 20m || bad "aos release did not become ready"
}

up() { tools; cluster; opensearch; aos_user; eso; install_charts; say "Made. Next: bash aws.sh test"; }

test_sig() {
  say "Chart smoke test on EKS"
  cd "$DIR/repo"
  # The smoke test runs probe pods from the image it was built with; here
  # that is the published image.
  img=ghcr.io/jrsamsanchez/signalith:$VER
  sed -e "s#signalith:local#$img#g" -e 's#"imagePullPolicy":"Never"#"imagePullPolicy":"IfNotPresent"#g' \
    -e "s#--image-pull-policy=Never#--image-pull-policy=IfNotPresent#g" deploy/helm/smoke-test.sh >"$DIR/smoke.sh"
  if NS=signalith REL=sig CHART=oci://ghcr.io/jrsamsanchez/charts/signalith VALUES="$DIR/values-test.yaml" \
      sh "$DIR/smoke.sh" >"$DIR/smoke.log" 2>&1; then ok "chart smoke test on EKS"; else bad "chart smoke test on EKS (see smoke.log)"; tail -20 "$DIR/smoke.log"; fi
  cd - >/dev/null
}

# api NS PATH [BODY] as the built-in admin of the release in NS, through a
# port-forward on 29000.
# api signs in as the built-in admin: with the password test_aos chose, or
# else with the first one, which only lets the admin choose a new one.
api() {
  if [ -s "$DIR/admin-pw-$1" ]; then pw=$(cat "$DIR/admin-pw-$1")
  else pw=$(kubectl -n "$1" get secret "$( [ "$1" = signalith ] && echo sig || echo aos)-signalith-secrets" -o jsonpath='{.data.initial-admin-password}' | base64 -d); fi
  P=$pw python3 -c 'import os;print("user = \"signalithadmin:%s\"" % os.environ["P"].replace("\\","\\\\").replace("\"","\\\""))' >"$DIR/curl-admin"
  chmod 600 "$DIR/curl-admin"
  if [ $# -ge 3 ]; then
    # The body goes through stdin, never argv: it can hold a password.
    # api NS PATH BODY [METHOD [curl options...]]
    path=$2 body=$3 m=${4:-POST}; shift $(( $# >= 4 ? 4 : 3 ))
    printf '%s' "$body" | curl -sk -K "$DIR/curl-admin" -H "Origin: https://localhost:29000" -H 'Content-Type: application/json' -X "$m" "$@" --data-binary @- "https://localhost:29000$path"
    unset body
  else
    curl -sk -K "$DIR/curl-admin" "https://localhost:29000$2"
  fi
}
# ingest_curl writes the release's ingest token as a curl config (0600),
# so it never shows in curl's argv.
ingest_curl() {
  T=$(kubectl -n sig-aos get secret aos-signalith-secrets -o jsonpath='{.data.ingest-token}' | base64 -d) \
    python3 -c 'import os;print("header = \"Authorization: Bearer %s\"" % os.environ["T"].strip().replace("\\","\\\\").replace("\"","\\\""))' >"$DIR/curl-ingest"
  chmod 600 "$DIR/curl-ingest"
}
forward() {
  rel=$( [ "$1" = signalith ] && echo sig || echo aos)
  kubectl -n "$1" port-forward "service/$rel-signalith" 29000:9000 29779:7779 >/dev/null 2>&1 &
  PF=$!; sleep 5
}

test_aos() {
  say "Signalith on Amazon OpenSearch Service"
  forward sig-aos
  api sig-aos /readyz | grep -q '"ready":true' && ok "ready on Amazon OpenSearch Service" || bad "not ready on Amazon OpenSearch Service"
  if [ ! -s "$DIR/admin-pw-sig-aos" ]; then
    new=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
    body=$(CUR=$(kubectl -n sig-aos get secret aos-signalith-secrets -o jsonpath='{.data.initial-admin-password}' | base64 -d) NEW=$new \
      python3 -c 'import json,os;print(json.dumps({"current_password":os.environ["CUR"],"new_password":os.environ["NEW"]}))')
    # Kept only once the server took it, so a refused change can't leave a
    # wrong password behind for the next run.
    if [ "$(api sig-aos /api/me/password "$body" POST -w '%{http_code}' -o /dev/null)" = 200 ]; then printf '%s' "$new" >"$DIR/admin-pw-sig-aos"
    else bad "the first admin password could not be changed"; fi
    unset body new
  fi
  ingest_curl
  host=aos$(date +%s)
  for i in 1 2 3; do
    curl -sfk -o /dev/null -K "$DIR/curl-ingest" "https://localhost:29779/api/ingest?tag=linux_secure" \
      -d "[{\"log\":\"$(date -u '+%b %e %H:%M:%S') $host sshd[1]: Failed password for bob from 10.9.9.$i port 22 ssh2\"}]" || bad "ingest $i"
  done
  sleep 20
  n=$(api sig-aos /api/search "{\"query\":\"host=$host\",\"earliest\":\"-1h\",\"latest\":\"now\"}" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("matched",0))')
  [ "$n" -ge 3 ] && ok "events stored in and searched from Amazon OpenSearch Service" || bad "search found $n of 3 events"
  api sig-aos /api/health >"$DIR/aos-health.json"; ok "health saved to aos-health.json"
  api sig-aos /api/security >"$DIR/aos-security.json" || true
  kubectl -n sig-aos logs statefulset/aos-signalith -c signalith --tail=2000 | grep -iE 'level=(WARN|ERROR)' | sort | uniq -c | sort -rn | head -40 >"$DIR/aos-warnings.txt" || true
  echo "warnings and errors in aos-warnings.txt: $(wc -l <"$DIR/aos-warnings.txt") kinds" | tee -a "$RES"
  kill $PF 2>/dev/null || true
}

guardduty() {
  say "GuardDuty: input transformer and custom parser"
  if ! det=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text 2>"$DIR/gd-error.txt"); then
    echo "NOT RUN: GuardDuty is not allowed in this account ($(grep -o 'service control policy\|AccessDenied[A-Za-z]*' "$DIR/gd-error.txt" | head -1)); the parser half runs with the sample from docs/aws-guardduty.md" | tee -a "$RES"
    printf '%s\n' "$GD_SAMPLE" >"$DIR/gd-lines.json"
    gd_parse; return 0
  fi
  if [ "$det" = None ]; then det=$(aws guardduty create-detector --enable --tags purpose=signalith-test --query DetectorId --output text); touch "$DIR/made-detector"; fi
  aws logs create-log-group --log-group-name /aws/events/signalith-guardduty 2>/dev/null || true
  aws logs put-retention-policy --log-group-name /aws/events/signalith-guardduty --retention-in-days 1
  aws logs put-resource-policy --policy-name signalith-test-events --policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"events.amazonaws.com\"},\"Action\":[\"logs:CreateLogStream\",\"logs:PutLogEvents\"],\"Resource\":\"arn:aws:logs:$REGION:$ACCOUNT:log-group:/aws/events/signalith-guardduty:*\"}]}" >/dev/null
  aws events put-rule --name signalith-test-guardduty --event-pattern '{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}' >/dev/null
  # The same input path and template as docs/aws-guardduty.md.
  cat >"$DIR/targets.json" <<EOF
[{"Id":"logs","Arn":"arn:aws:logs:$REGION:$ACCOUNT:log-group:/aws/events/signalith-guardduty",
  "InputTransformer":{"InputPathsMap":{"id":"\$.detail.id","type":"\$.detail.type","severity":"\$.detail.severity","title":"\$.detail.title","account":"\$.detail.accountId","region":"\$.detail.region","instance":"\$.detail.resource.instanceDetails.instanceId","user":"\$.detail.resource.accessKeyDetails.userName","ip":"\$.detail.service.action.networkConnectionAction.remoteIpDetails.ipAddressV4","updated":"\$.detail.updatedAt"},
  "InputTemplate":"{\"id\": \"<id>\", \"type\": \"<type>\", \"severity\": <severity>, \"title\": \"<title>\", \"account\": \"<account>\", \"region\": \"<region>\", \"instance\": \"<instance>\", \"access_key_user\": \"<user>\", \"remote_ip\": \"<ip>\", \"updated\": \"<updated>\"}"}}]
EOF
  aws events put-targets --rule signalith-test-guardduty --targets "file://$DIR/targets.json" >/dev/null
  aws guardduty create-sample-findings --detector-id "$det"
  echo "waiting 3 minutes for sample findings"; sleep 180
  aws logs filter-log-events --log-group-name /aws/events/signalith-guardduty --query 'events[].message' --output json >"$DIR/gd-events.json"
  n=$(python3 -c 'import json,sys
ok=0
for m in json.load(open(sys.argv[1])):
    try: json.loads(m); ok+=1
    except Exception: pass
print(ok)' "$DIR/gd-events.json")
  total=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$DIR/gd-events.json")
  [ "$total" -gt 0 ] && [ "$n" = "$total" ] && ok "input transformer made $n valid JSON findings" || bad "input transformer: $n of $total findings are valid JSON"
  python3 -c 'import json,sys
for m in json.load(open(sys.argv[1])):
    try: print(json.dumps(json.loads(m)))
    except Exception: pass' "$DIR/gd-events.json" >"$DIR/gd-lines.json"
  gd_parse
}

# The sample finding of docs/aws-guardduty.md, as the rule's template makes it.
GD_SAMPLE='{"id":"a1b2c3","type":"UnauthorizedAccess:EC2/SSHBruteForce","severity":8,"title":"203.0.113.7 is performing SSH brute force attacks against i-0abc.","account":"123456789012","region":"us-east-1","instance":"i-0abc","access_key_user":"","remote_ip":"203.0.113.7","updated":"2026-12-02T18:04:11.000Z"}'

# gd_parse makes the documented parser and sends gd-lines.json with the
# custom.guardduty tag, on the release whose admin password test_aos chose.
gd_parse() {
  forward sig-aos
  parser='{"name":"guardduty","sourcetype":"aws:guardduty","vendor_product":"GuardDuty","model":"Alerts","format":"json","time_field":"updated","time_format":"iso8601","mappings":[{"from":"title","to":"description"},{"from":"severity","to":"severity_id"},{"from":"instance","to":"dest"},{"from":"remote_ip","to":"src"},{"from":"access_key_user","to":"user"}]}'
  api sig-aos /api/parsers/guardduty "$parser" PUT >"$DIR/gd-parser.json"
  ingest_curl
  code=$(curl -sk -o "$DIR/gd-ingest.json" -w '%{http_code}' -K "$DIR/curl-ingest" -H "X-Signalith-Tag: custom.guardduty" \
    --data-binary "@$DIR/gd-lines.json" https://localhost:29779/api/ingest)
  [ "$code" = 200 ] && ok "findings accepted with the custom.guardduty tag" || bad "ingest answered $code"
  sleep 20
  api sig-aos /api/search '{"query":"sourcetype=aws:guardduty | stats count by datamodel","earliest":"-30d","latest":"+1d"}' >"$DIR/gd-search.json"
  grep -q Alerts "$DIR/gd-search.json" && ok "findings searchable as Alerts" || bad "findings not found as Alerts (gd-search.json)"
  kill $PF 2>/dev/null || true
}

test_all() { # test_all [sig] [aos] [guardduty]: all three by default
  tools; eksctl utils write-kubeconfig --cluster $NAME >/dev/null
  : >"$RES"; echo "Signalith $VER on AWS, $(date -u)" >>"$RES"
  echo "Amazon OpenSearch Service: $(aws opensearch describe-domain --domain-name sig-test --query DomainStatus.EngineVersion --output text)" >>"$RES"
  echo "GuardDuty: findings sent through a port-forward; the EventBridge API destination itself is not exercised" >>"$RES"
  rm -f "$DIR/gd-lines.json"
  for t in ${@:-sig aos guardduty}; do case $t in sig) test_sig ;; aos) test_aos ;; guardduty) guardduty ;; esac; done
  say "Results"; cat "$RES"
}

down() {
  say "Deleting everything this script made"
  eksctl utils write-kubeconfig --cluster $NAME >/dev/null 2>&1 && {
    helm uninstall sig -n signalith 2>/dev/null || true
    helm uninstall aos -n sig-aos 2>/dev/null || true
    # Delete the volumes while the EBS driver still runs, and wait for
    # them, so no EBS volume outlives the cluster.
    kubectl delete pvc --all -n signalith --timeout=5m 2>/dev/null || true
    kubectl delete pvc --all -n sig-aos --timeout=5m 2>/dev/null || true
    for _ in $(seq 60); do [ -z "$(kubectl get pv -o name 2>/dev/null)" ] && break; sleep 10; done
    os_done 2>/dev/null || true
  }
  aws events remove-targets --rule signalith-test-guardduty --ids logs >/dev/null 2>&1 || true
  aws events delete-rule --name signalith-test-guardduty 2>/dev/null || true
  aws logs delete-log-group --log-group-name /aws/events/signalith-guardduty 2>/dev/null || true
  aws logs delete-resource-policy --policy-name signalith-test-events 2>/dev/null || true
  if [ -f "$DIR/made-detector" ]; then aws guardduty delete-detector --detector-id "$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)" && rm -f "$DIR/made-detector" || true; fi
  aws secretsmanager delete-secret --secret-id signalith/opensearch --force-delete-without-recovery >/dev/null 2>&1 || true
  aws opensearch delete-domain --domain-name sig-test >/dev/null 2>&1 || true
  echo "waiting for the domain to go (it holds a network interface in the VPC)"
  while aws opensearch describe-domain --domain-name sig-test >/dev/null 2>&1; do sleep 30; done
  sg=$(aws ec2 describe-security-groups --filters Name=group-name,Values=sig-test-opensearch --query 'SecurityGroups[0].GroupId' --output text)
  # The domain's network interfaces linger for minutes after it goes, and
  # the group can't be deleted until they do.
  if [ "$sg" != None ]; then
    for _ in $(seq 30); do aws ec2 delete-security-group --group-id "$sg" 2>/dev/null && break; sleep 20; done
  fi
  eksctl delete iamserviceaccount --cluster $NAME --namespace sig-aos --name signalith-secrets --wait >/dev/null 2>&1 || true
  # eksctl turns termination protection on for its stacks; turn it off so
  # they can go.
  for st in $(aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE CREATE_FAILED UPDATE_COMPLETE ROLLBACK_COMPLETE --query "StackSummaries[?starts_with(StackName, 'eksctl-$NAME-')].StackName" --output text); do
    aws cloudformation update-termination-protection --no-enable-termination-protection --stack-name "$st" >/dev/null || true
  done
  eksctl delete cluster --name $NAME --wait || true
  aws iam delete-policy --policy-arn arn:aws:iam::$ACCOUNT:policy/signalith-test-secrets 2>/dev/null || true
  # Volumes the cluster tagged as its own, should any be left.
  for v in $(aws ec2 describe-volumes --filters Name=tag:KubernetesCluster,Values=$NAME Name=status,Values=available --query 'Volumes[].VolumeId' --output text); do aws ec2 delete-volume --volume-id "$v"; done
  rm -f "$DIR/master-password" "$DIR/curl-admin" "$DIR/curl-ingest" "$DIR"/admin-pw-*
  cost
}

cost() {
  say "Still running in $REGION"
  echo "EKS clusters:   $(aws eks list-clusters --query clusters --output text)"
  echo "OpenSearch:     $(aws opensearch list-domain-names --query 'DomainNames[].DomainName' --output text)"
  echo "EC2 instances:  $(aws ec2 describe-instances --filters Name=instance-state-name,Values=running --query 'length(Reservations[].Instances[])')"
  echo "Load balancers: $(aws elbv2 describe-load-balancers --query 'length(LoadBalancers)' 2>/dev/null) + $(aws elb describe-load-balancers --query 'length(LoadBalancerDescriptions)' 2>/dev/null) classic"
  echo "NAT gateways:   $(aws ec2 describe-nat-gateways --filter Name=state,Values=available --query 'length(NatGateways)')"
  echo "EBS volumes:    $(aws ec2 describe-volumes --query 'length(Volumes)')"
}

case "${1:-}" in
  up) up ;;
  test) shift; test_all "$@" ;;
  down) down ;;
  cost) cost ;;
  *) sed -n '14,20p' "$0"; exit 2 ;;
esac
