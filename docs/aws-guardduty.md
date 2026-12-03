---
description: Bring Amazon GuardDuty findings into Signalith as alerts, with an EventBridge rule and a custom parser, so they sit next to CloudTrail and your other events.
---

# Amazon GuardDuty

Amazon GuardDuty watches your AWS accounts and raises **findings**: an EC2 instance
talking to a known bad address, credentials used from an unusual place, a bucket made
public, and so on. Signalith has no built-in GuardDuty source (see the
[roadmap](roadmap.md#freeze)), but it can take the findings in with two things it
already has: an [agent token](agent-tokens.md) and a [custom parser](custom-logs.md).
Each finding then becomes an **Alerts** event, which you can search, put on a dashboard,
and look at next to the [CloudTrail](aws-cloudtrail.md) records of the same account.

## How it works

GuardDuty sends every finding to Amazon EventBridge. An EventBridge rule passes each one
to Signalith's agent port as it happens, with an agent token, through an **API
destination**. EventBridge keeps the token in AWS Secrets Manager and retries for up to a
day while Signalith can't be reached.

```
  GuardDuty ──finding──▶ EventBridge rule ──HTTPS + agent token──▶ Signalith agent port
                                                                   (custom parser "guardduty")
```

## What you need

- GuardDuty turned on in the account (or in the delegated administrator account of your
  AWS Organization, which sees every account's findings).
- Signalith's **agent port** (7779 by default) reachable from EventBridge, with a
  certificate from a public certificate authority (see [HTTPS](https.md)): EventBridge
  doesn't accept Signalith's own CA. To keep the port off the internet, use an EventBridge
  connection to a private API in your VPC instead of a public address.

## Set it up

1. **Make the parser.** On **Add data**, pick **Any other log** and paste this sample
   (it is what the rule in step 5 sends: the parts of a finding that matter, as one flat
   JSON object):

    ```json
    {"id":"a1b2c3","type":"UnauthorizedAccess:EC2/SSHBruteForce","severity":8,"title":"203.0.113.7 is performing SSH brute force attacks against i-0abc.","account":"123456789012","region":"us-east-1","instance":"i-0abc","access_key_user":null,"remote_ip":"203.0.113.7","updated":"2026-12-02T18:04:11.000Z"}
    ```

    Set:
    - Format: **JSON**; event time: `updated`, ISO 8601.
    - Data model: **Alerts**; sourcetype: `aws:guardduty`; product: `GuardDuty`.
    - Fields: `title` → `description`, `severity` → `severity_id`, `instance` → `dest`,
      `remote_ip` → `src`, `access_key_user` → `user`.
    - Name it `guardduty` and save.
2. **Make an agent token** for it on **Add data**, under **Agent tokens**: click
   **New token** and name it `guardduty`. A token made there has no purpose, which the
   `/api/ingest` intake takes.
3. **Make the EventBridge connection.** In the AWS console, open EventBridge, then **API
   destinations**, then **Connections**, then **Create connection**. Pick **API key**, with
   the key name `Authorization` and the value `Bearer ` followed by the token.
4. **Make the API destination** on that connection: the URL
   `https://siem.example.com:7779/api/ingest`, method **POST**, and a rate of 10 a second.
5. **Make the rule.** Under **Rules**, create a rule on the default event bus with this
   pattern:

    ```json
    {"source": ["aws.guardduty"], "detail-type": ["GuardDuty Finding"]}
    ```

    Its target is the API destination. Under **Additional settings**, pick **Input
    transformer**, with this input path:

    ```json
    {"id": "$.detail.id", "type": "$.detail.type", "severity": "$.detail.severity",
     "title": "$.detail.title", "account": "$.detail.accountId", "region": "$.detail.region",
     "instance": "$.detail.resource.instanceDetails.instanceId",
     "user": "$.detail.resource.accessKeyDetails.userName",
     "ip": "$.detail.service.action.networkConnectionAction.remoteIpDetails.ipAddressV4",
     "updated": "$.detail.updatedAt"}
    ```

    and this template:

    ```json
    {"id": <id>, "type": <type>, "severity": <severity>, "title": <title>,
     "account": <account>, "region": <region>, "instance": <instance>,
     "access_key_user": <user>, "remote_ip": <ip>, "updated": <updated>}
    ```

    Leave the placeholders without quotes. EventBridge then writes each value as JSON,
    escaping quotes and backslashes, so a finding whose title holds a `"` still arrives.
    Inside quotes it pastes the text as it is, and such a finding would be refused.
    A field the finding does not have (an EC2 finding has no access key, an IAM one no
    instance) is expected to arrive as `null`, as in the sample above, and the parser
    leaves a `null` field out.

    Add the header parameter
    `X-Signalith-Tag` with the value `custom.guardduty`, and give it a dead-letter queue
    so nothing is lost if Signalith is away for more than a day. The queue holds
    findings, so turn on its encryption (SSE-SQS or a KMS key) and let only EventBridge
    write to it and only your admins read it.

In GuardDuty's console, open **Settings** and select **Generate sample findings**: they
appear in Signalith within a minute. The whole finding stays in GuardDuty, one click away
by its `id`.

```
sourcetype=aws:guardduty | stats count by severity, type
```

GuardDuty's severity is a number from 1 to 8.9: 7 and above is high, 4 to 6.9 medium, and
below 4 low.

## Security notes

- **The token can only send events.** It can't read anything or sign in. Give
  GuardDuty a token of its own, so you can revoke it without touching the agents.
- **The port.** If the agent port has to be on the internet, allow only HTTPS to it, and
  watch for failed token checks on the **Agent tokens** page. A private connection keeps it
  off the internet entirely.
- **Who can change the rule.** Anyone who can edit the rule or the connection can stop
  findings from arriving. CloudTrail records those changes; Signalith's CloudTrail rules
  can alert on them.
