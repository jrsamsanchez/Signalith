# Releasing

How a Signalith release is made, for maintainers. Users want
[Install from packages](install-packages.md).

## What a release contains

The **Release** workflow (`.github/workflows/release.yml`) runs when a tag such as
`v0.1.0` is pushed. It:

1. Checks that the tagged commit is on `main` and that its CI run on `main` passed, and
   stops otherwise: tag a green commit, or wait for CI and re-run the workflow.
2. Builds the programs for Linux (amd64, arm64) and Windows (amd64), the `.deb` and
   `.rpm` packages (`deploy/packages`, built with [nFPM](https://nfpm.goreleaser.com)) and
   the `.msi` (`deploy/windows/msi`, built with the [WiX Toolset](https://wixtoolset.org) v5).
3. Tests each package: installs the latest earlier release, upgrades it to the new one,
   signs in, removes it and installs it again, on Ubuntu with systemd, in Rocky Linux 9
   and Fedora containers, and on Windows Server. CI runs the same tests on every pull
   request (the **Packages** workflow), upgrading from the latest release.
4. Builds the container image for amd64 and arm64 and pushes it by digest, with no tag.
   Only after a Trivy scan of that digest passes does it tag it
   `ghcr.io/jrsamsanchez/signalith:<version>` (and `:latest` unless the version has a
   `-` suffix such as `-rc.1`), sign it with Sigstore and attach its provenance; the
   Helm chart is pushed after that. (Between releases, the **Image (main)** workflow publishes the same kind
   of signed image as `:main` on every push to `main`; the public demo runs it.)
5. Packages the Helm chart (`deploy/helm/signalith`) with the release's version, which
   also picks the image it runs, pushes it to `oci://ghcr.io/jrsamsanchez/charts/signalith`
   and signs it with Sigstore. Its `.tgz` goes on the release page with the other files.
   (The **Helm chart** workflow installs the chart on kind for pull requests that change
   it, and weekly; see [Kubernetes](kubernetes.md).)
6. Writes the SBOM (SPDX and CycloneDX, made by [Syft](https://github.com/anchore/syft)
   from the Linux program), `SHA256SUMS`, its Sigstore signature, its GPG signature when
   the key is set up (below), and GitHub build provenance for every file. Before the
   checksums it makes `signalith-<version>-docker.tar.gz`, the Docker quick start with
   the image locked to the digest pushed in step 3 (`.github/scripts/docker-release.sh`).
7. Publishes it all on the [Releases page](https://github.com/jrsamsanchez/Signalith/releases),
   with the version's own notes (`.github/releases/<version>.md`, such as `0.3.0.md`,
   when there is one), install and verify steps (`.github/release-notes.md`) and the
   generated list of changes. A version with a `-` suffix is marked as a pre-release
   and uses the notes of the version it leads to.
8. Once it has published, the **Website** workflow adds the new packages to the apt and
   dnf repositories on signalith.io (below), so `apt upgrade` and `dnf upgrade` find them.

**Run workflow** on the Release workflow's page (Actions > Release) is a dry run: it
builds and tests everything for the version you enter and keeps the files as a workflow
artifact named `release`, and publishes nothing: no image, no Sigstore signature and no
build provenance, which only a tag gets. Its summary shows the release notes the version
would get. On a tag, the image is tagged, signed and published only after a Trivy scan of it,
which fails on a known critical or high vulnerability that has a fix. The **Image (main)**
workflow scans every build of `main` and lists such findings in the repository's Security
tab, so fix those before you tag.

## Making a release

1. In one pull request (the release commit), write `.github/releases/<version>.md`, saying
   what's new and what to do before upgrading, and move the Docker quick start to the
   new version: set `${SIGNALITH_VERSION:-<version>}` in `deploy/docker/docker-compose.yml`
   and `docker-compose.server.yml`, then run `python3 tools/learn/build.py` (the course
   pages name the release they were checked against, read from that file, and a test
   fails until they are rebuilt). The Release workflow refuses a tag whose quick start
   names another version, so someone who checks out the tag runs that release. In the
   same commit, set `LEARNSVC=v<version>` in `deploy/learnsvc/cloud-init.yaml` and add a
   line to the release notes with that file's SHA-256, worded
   `Course sign-up server cloud config (deploy/learnsvc/cloud-init.yaml) SHA-256: <hash>`
   (`sha256sum deploy/learnsvc/cloud-init.yaml`, after setting `LEARNSVC`): the [course sign-up server](learn-service.md) is
   built from the file at the tag, and its owner compares the hash on a phone. A test
   fails until both are set, so a change to that file between releases waits for the
   next release commit. For each release tag, the separate **Learn server release**
   workflow checks that the Go module proxy holds the tagged commit (if it fails, do
   not build a learn server from that release), then waits for the owner's approval in
   the `learn-release` environment. The release itself never waits for it. The owner
   approves it (Review deployments, on that run's page) only for a release they made;
   until then the learn server does not offer that release. A run nobody approves
   turns red after 30 days, which is harmless. Merge it
   and wait for CI on `main` to pass. Until the tag's image is published, which takes
   about an hour, `docker compose pull` on `main` cannot find the new image yet, so tag
   soon after merging.
2. Run a dry run on `main` at that commit (below) and wait for it to pass: the Release
   workflow refuses a tag on a commit without a passing dry run. Then tag that commit
   and push the tag:

    ```sh
    git checkout main && git pull
    git tag -a v0.1.0 -m "Signalith 0.1.0"
    git push origin v0.1.0
    ```

   Or, from a phone or any browser: on the Releases page choose **Draft a new release**,
   type the new tag (`v0.1.0`) under **Choose a tag** and pick **Create new tag on
   publish**, keep **Target** on `main` (check that `main` is still the commit the dry
   run tested), give it any title, and choose **Publish release**. That creates the tag
   and starts the Release workflow, which takes the empty release down as soon as its
   checks pass and publishes the real one, with its files and notes, at the end. If the
   workflow stops at its first checks, delete that empty release and its tag by hand.

3. Watch Actions > Release. When it is green, the release is on the Releases page and
   the image on GHCR. The release's own `signalith-<version>-docker.tar.gz` always runs
   its own image, pinned by digest.
4. Move the load balancer lab (`deploy/docker/docker-compose.cluster.yml`) to the new
   release's image by digest, in a pull request of its own: the digest exists only once
   the release is published, so this can't be part of the release commit.

    ```sh
    .github/scripts/pin-cluster-image.sh 0.1.0
    ```

   It reads the digest the release locked its quick start to, checked against the
   release's `SHA256SUMS`. The weekly **Pins** workflow fails until this is done, and
   also when the osquery the Windows and macOS agent installers pin falls more than one
   minor version behind.

The first time an image is pushed, check that the package is public: the repository's
**Packages** list > **signalith** > **Package settings** > **Change visibility** >
**Public**.

## Signing keys

Every release is signed with [Sigstore](https://www.sigstore.dev) and has GitHub build
provenance without any setup: GitHub vouches for the workflow that built it.

[Key management](key-management.md) lists every key, how to replace each one, and
what to do when one leaks.

### Where the keys are kept

The signing keys are secrets of two GitHub environments, never of the whole repository,
so no branch or pull request can read them, even one that changes a workflow:

| Environment | Who may use it | Its secrets |
| --- | --- | --- |
| `release` | runs of a version tag (`v*`) | `SIGNALITH_GPG_PRIVATE_KEY`, `SIGNALITH_GPG_PASSPHRASE`, `SIGNALITH_AGENT_KEY`, `SIGNPATH_API_TOKEN` |
| `signing` | runs of `main` | `SIGNALITH_GPG_PRIVATE_KEY`, `SIGNALITH_GPG_PASSPHRASE` (the apt and dnf repositories), `SIGNALITH_CONTENT_KEY` |

To set them up, on GitHub open **Settings** > **Environments**, open (or make with **New
environment**) each one, and under **Deployment branches and tags** choose **Selected
branches and tags**: for `release` add a rule of type **Tag** with the pattern `v*`, for
`signing` a rule of type **Branch** with the pattern `main`. For `release`, also tick
**Required reviewers**, add the project owner, and untick **Prevent self-review**: a tag
run then waits until the owner presses **Review deployments** > **Approve and deploy** on
the run's page, so a tag pushed by anyone else signs nothing. Then add its secrets there
with **Add environment secret**, and delete any copy of them under **Settings** >
**Secrets and variables** > **Actions** > **Repository secrets**. The repository's own
tests (`internal/repocheck`) fail when a workflow job reads one of these secrets outside
these environments.

Protect the tags too: under **Settings** > **Rules** > **Rulesets**, add a tag ruleset
for `v*` with **Restrict creations**, **Restrict updates** and **Restrict deletions**, and
the owner alone in the bypass list. Only the owner can then push, move or delete a release
tag. Once releases are no longer published first from the web page and then replaced by
the release run, also turn on **Immutable releases** under **Settings** > **General**, so a
published release's files cannot be swapped.

### GPG (Linux packages and checksums)

`apt`, `dnf` and `rpm` check packages with GPG keys. When the repository has a
`SIGNALITH_GPG_PRIVATE_KEY` secret, the `.rpm` and `.deb` packages and `SHA256SUMS` are
signed with it, and the public key is published with each release as
`signalith-release-key.asc`. It also signs the apt and dnf repositories at
`https://signalith.io/apt` and `https://signalith.io/rpm`, which the **Website** workflow
rebuilds from the three newest releases after every **Release** run
(`deploy/repos/build.sh`; packages from before the key existed are signed there). Until
the secret is set, the website has no repositories. The **Package repositories** workflow then
installs the latest release from them on four Linux distributions, after every website
publish and daily, so a broken publish or an expiring key shows up there.
The apt repository's `Release` file carries a `Valid-Until` 14 days ahead, so an old
signed copy cannot hold servers on an old release. The **Website** workflow also runs
every Monday and Thursday to renew it: if it fails for 14 days, `apt update` refuses the
repository until a run succeeds, so a failed **Website** run (it opens a CI alert issue)
needs fixing within that time. The daily **Package repositories** workflow fails once
fewer than 9 days are left, which means a renewal was missed. dnf has no such bound: the
`.repo` file makes it fetch the repository again every 6 hours, and the same check fails
when the dnf repository is more than 5 days old.

To make the key (with Docker, on any computer), in an empty folder:

```sh
docker run --rm -v "${PWD}:/out" alpine:3.20 sh -c "apk add -q gnupg && gpg --batch --passphrase '' --quick-gen-key 'Signalith releases <releases@signalith.io>' rsa4096 sign 3y && gpg --armor --export-secret-keys > /out/signalith-release-private.asc && gpg --armor --export > /out/signalith-release-key.asc"
```

Then on GitHub add it to both environments above as the secret
`SIGNALITH_GPG_PRIVATE_KEY`: paste the whole of
`signalith-release-private.asc` (from `-----BEGIN` to the last `-----`). Keep a copy of
that file somewhere safe and offline, then delete it from the computer. If the key has a
passphrase, add it as `SIGNALITH_GPG_PASSPHRASE`. The key expires after three years;
make a new one before then.

### Content updates

To take in newer upstream rules, a maintainer rebuilds the SigmaHQ and Splunk packs
from checkouts of the upstream repositories
(`go run ./internal/detect/packgen -sigma <checkout>` and
`go run ./internal/detect/splunkgen -splunk <checkout>`) and opens the result as a
pull request, which is reviewed like any other and never auto-merged. The packs' `pack.yaml` pins the upstream commit, and the diff and
`REPORT.md` show what changed. When a pack change merges to main, the **Content**
workflow (`.github/workflows/content.yml`) runs every pack check and publishes the
packs as a signed bundle on the `content` release, which servers check for (see
[Content updates](detections.md#content-updates)). Nothing from upstream is signed
before it is reviewed and merged. It signs with an Ed25519 key in the
`SIGNALITH_CONTENT_KEY` secret; without the secret it builds and tests but publishes
nothing. Servers only take bundles signed by a key listed in
`internal/content/trusted.keys`, so a new key reaches them with the next release.

To make the key (with Docker, on any computer; the same line works in PowerShell):

```sh
docker run --rm alpine:3.20 sh -c 'apk add -q openssl && openssl genpkey -algorithm ed25519 -outform DER -out /k && echo private: $(tail -c 32 /k | base64) && echo public: $(openssl pkey -inform DER -in /k -pubout -outform DER | tail -c 32 | base64)'
```

(`signalith content keygen` prints the same pair.) Then on GitHub add the private key
line as the secret `SIGNALITH_CONTENT_KEY` of the `signing` environment (see [Where the
keys are kept](#where-the-keys-are-kept)).
Add the public key line to `internal/content/trusted.keys` (the workflow log also prints
it, and the publish fails while it is missing). Keep a copy of the private key somewhere safe and
offline. To replace a key, add the new public key next to the old one, release, switch
the secret, and remove the old key in a later release.

### Agent updates

[Signalith Agents](signalith-agent.md#updates) update themselves only to agent programs
listed in a manifest signed with the release key, an Ed25519 key of the same kind as the
content key. With the `SIGNALITH_AGENT_KEY` secret set, the **Release** workflow, run
from a version tag, signs the agent programs in the `.deb` and `.rpm` packages and in the container
image (`signalith agent-programs sign -version <version> -dir <folder of agent
programs>`, which reads the key from the environment only; the image build gets it as a
build secret, so it stays out of the image). Agents trust the public keys in
`internal/agentproto/release.keys`; `sign` refuses a key that is not listed there, so a
release with the secret set but its public key missing fails instead of shipping
updates no agent would take. Without the secret, nothing is signed and agents do not
update themselves. CI never gets the key.

The key is a secret of the `release` environment (see [Where the keys are
kept](#where-the-keys-are-kept)), so only a run of a version tag can read it: no branch,
pull request or dry run can.

To set it up, make a new key the same way as the content key (or with
`signalith agent-programs keygen`); use a key of its own, never the content key, so each
key signs one kind of thing, add the private key line as the `SIGNALITH_AGENT_KEY`
secret of the `release` environment, and add the public key line to `internal/agentproto/release.keys`.
Agents built with that file trust the key from then on, so keep a copy of the private
key somewhere safe and offline. To replace it, add the new public key next to the old
one, release, switch the secret, and remove the old key in a later release.

### Windows code signing

The **Release** workflow has a step to sign the `.msi` and `signalith-windows-amd64.exe`
with Authenticode through [SignPath Foundation](https://signpath.org), which signs
open-source projects for free; the [code signing policy](code-signing.md) is the page it
asks projects to publish. SignPath declined Signalith's first application (October 2026),
so the Windows files are released unsigned for now and SmartScreen warns before running
the installer. The steps below stay for a later application.

To set it up:

1. Apply at [signpath.org](https://signpath.org/apply) for the Signalith repository.
2. Once accepted, in SignPath: create the project `signalith`, connect it to GitHub as
   its trusted build system, add the artifact configuration from
   `deploy/windows/signpath/artifact-configuration.xml`, and create the signing policy
   `release-signing` with yourself as approver. Make an API token for a CI user that
   may submit requests.
3. On GitHub, add the secret `SIGNPATH_API_TOKEN` to the `release` environment (see
   [Where the keys are kept](#where-the-keys-are-kept)), and under **Settings** > **Secrets
   and variables** > **Actions**, on the **Variables** tab, the variable
   `SIGNPATH_ORGANIZATION_ID`. (`SIGNPATH_PROJECT_SLUG` and
   `SIGNPATH_SIGNING_POLICY_SLUG` change the two names above if you chose others.)

From then on, each release run sends the two files to SignPath and waits up to four
hours for you to approve the request there (SignPath emails you), checks the signatures
on Windows, and publishes the signed files. Every `signalith.exe` carries its name and
version (made by [go-winres](https://github.com/tc-hib/go-winres) at build time), which
the artifact configuration requires.

## Version numbers

Versions are `MAJOR.MINOR.PATCH`, with an optional `-rc.N` style suffix for
pre-releases. Windows Installer uses only the three numbers, so a pre-release and its
final release share an MSI version; the installer allows that, and the final one
replaces the pre-release.

## Licences of the build tools

nFPM (MIT), Syft (Apache 2.0), Sigstore cosign (Apache 2.0) and MkDocs Material (MIT)
are open source. The WiX Toolset is MS-RL; from v6 its prebuilt binaries come with an
Open Source Maintenance Fee agreement for revenue-making users, so the build pins WiX
v5, which has none. None of these tools is shipped inside Signalith.
