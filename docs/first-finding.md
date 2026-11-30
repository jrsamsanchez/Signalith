---
description: From a new install to your first triaged finding in about half an hour, using the built-in sample data.
---

# Your first finding

This page takes a new install from "running" to a finding you have looked at, triaged
and closed, in about half an hour. It uses the built-in [sample data](sample-data.md), so
you need no agents yet, and everything it adds comes out again in one click.

## 1. Load the sample data

Sign in as an admin and open **Add data** (under **Data** in the menu). On the **Try it
with sample data** card, click **Load sample data**. It writes a week of made-up activity
for a fictional company, with attacks hidden in it, and runs the detections over that
week, so findings appear as soon as it finishes (a minute or two).

From the shell instead: `sudo signalith sample-data load` (in Docker,
`docker compose -f deploy/docker/docker-compose.yml exec signalith signalith sample-data load`).

## 2. Open Findings

Open **Findings** (under **Monitor**). The queue is sorted by urgency, so the most
pressing findings are at the top, and the counts above it show how many are open at each
severity.

![The Findings page with the sample data loaded: a queue sorted by urgency, and one finding open in the side panel](assets/first-finding/findings.webp)

Click **Credential dumping tool on ws-fin-07**. The panel on the right shows what the
detection looked for, the ATT&CK technique, and the **Evidence** tab holds the events
that made it fire. Click a host or user name to see everything else it did that week.

## 3. Triage it

In the panel:

1. Click **Assign to me**, so nobody else picks it up at the same time.
2. Set **Status** to **In progress** and add a note of what you checked.
3. Click **Save**.

The finding belongs to a phishing story. The sample data already holds an investigation
for it: click **In a case** (or open **Investigations**) to see
*Sample: phishing intrusion on ws-fin-07*, with the story's findings in the order they
fired.

![The sample investigation: a timeline of the phishing story's findings and an analyst's note](assets/first-finding/investigation.webp)

When you are done, set each finding's **Status** to **Closed** with a **Disposition**
(**True positive**, **Benign true positive**, **False positive** or **Undetermined**), and
click **Resolve case** on the investigation.
[The findings queue](detections.md#the-findings-queue) explains each field.

## 4. Take the sample data out

Back on **Add data**, **Remove sample data** deletes everything the sample wrote, and
nothing else. Then bring in your own logs: the same page gives the one line that
installs the [Signalith Agent](signalith-agent.md) on each computer.

## Next

- [A guided tour of the attacks](sample-data.md#a-guided-tour-of-the-attacks) in the
  sample data, story by story.
- [Detections](detections.md): which are on, and how to turn on more.
- [Notifications](notifications.md), so a new critical finding reaches you.
