# Website and docs pictures

Scripts that make the screenshots, feature clips and demo tour on
signalith.io and in the docs, from a real Signalith with the sample data.
Run them again whenever the look of the app changes.

| What | Where it goes | Script |
|---|---|---|
| 12 tour screenshots (1440x900 + 720 wide) | `site/assets/shots/` | `shots.js` |
| 2 "first finding" screenshots | `docs/assets/first-finding/` | `shots.js` |
| 9 course screenshots (same format as the tour) | `site/assets/shots/` | `shots.js` |
| 21 feature clips (960x600, 15-20 s) | `site/assets/clips/` | `record.js` + `scenes.js` |
| Demo tour (1280x720, about 3 min) and its poster | `site/assets/video/` | `tour.js` |
| Link preview picture (1200x630), from the site's hero | `site/assets/og.jpg` | `og.js` |

The README's picture is `site/assets/shots/findings.webp`. The course
(`tools/learn`) uses `security`, `search` and `detections` from the tour
set, plus its own nine: `findings-course`, `investigation-course`,
`agent-install`, `data-sources`, `search-explain`, `detection-backtest`,
`finding-detail`, `users` and `audit`. No course picture may show a graded
lab answer (`tools/learn/answers.json`): the course ones use the brute
force finding on db-01 and a case the script makes from it, and the three
shared ones need a look after each shoot.

## 1. A Signalith to film

Any throwaway install works. The Docker quick start is the easiest. From
the repository root:

    docker compose -f deploy/docker/docker-compose.yml up -d
    docker compose -f deploy/docker/docker-compose.yml exec signalith signalith sample-data load

Use the release being shown, so the version on the Servers page is right
(`SIGNALITH_VERSION=1.0.0`). If Docker Hub refuses to pull OpenSearch
(rate limits), `mirror.gcr.io/opensearchproject/opensearch:<version>` is
the same image; tag it with the name the compose file uses.

The Endpoints page needs computers. `fake-endpoints.js` enrolls the sample
company's nine computers through the real osquery routes and answers their
configuration checks (the same few fail every run):

    TOKEN=$(docker compose -f deploy/docker/docker-compose.yml exec -T signalith signalith tokens create "Sample endpoints" | tail -1)
    curl -sk https://localhost:9000/api/tls/ca.pem -o signalith-ca.pem   # or Settings > Security > Download it
    TOKEN=$TOKEN CA_FILE=signalith-ca.pem node fake-endpoints.js 240 &   # keeps them online for 4 hours

The agent address (`AGENT_URL`, default `https://localhost:7779`) must be a
name the certificate covers; the script checks it like a real agent.

The `data-sources` picture wants some sources sending and some stopped. A
source counts as stopped two hours after its last event, so at least two
hours before shooting, stop the script and start it again without two of
the computers: `SKIP=mac-design-01,ws-it-02 TOKEN=$TOKEN CA_FILE=signalith-ca.pem node fake-endpoints.js 240 &`.

## 2. Sign in

    export SIGNALITH_URL=https://localhost:9000
    export SIGNALITH_PASSWORD='<signalith initial-password>'
    export SIGNALITH_NEW_PASSWORD='<15+ characters>'   # first sign-in only

The first run changes the temporary password, sets up two-step sign-in
(the key is kept in `.state.totp`) and keeps the session in `.state.json`.
Both are ignored by git; never commit them. Later runs set
`SIGNALITH_PASSWORD` to the new password.

## 3. Screenshots

    node shots.js out/shots                 # all of them, dark theme
    node shots.js out/shots findings search # some of them
    ./encode.sh shots out/shots             # writes the .webp files in place

Nothing real may show in a picture: sample data only. `agent-install`
keeps the page's token placeholder (no token is made) and types
`https://signalith:7779` as the agent address (`AGENT_ADDRESS` changes it;
it must be a name Signalith's certificate covers, or the page shows an
error). `users` adds an analyst and a viewer with made-up names and
random passwords that are never printed.

The Servers picture shows the one server as three (`mock-cluster.js`
changes only the browser's copy of the answer; `MOCK_CLUSTER=0` turns it
off).

## 4. Feature clips

A dry run (headless, saves the last frame) checks a scene:

    node record.js findings out/clips       # look at out/clips/findings-end.png

To record, start a virtual screen and record each scene, then encode it
with the music track:

    Xvfb :99 -screen 0 2160x1650x24 &
    RECORD=1 DISPLAY=:99 node record.js findings out/clips
    MUSIC=music.wav ./encode.sh clip out/clips/findings-raw.mp4 findings

The browser window is 1440x987 at scale 1.5, so the page is 1440x900 and
ffmpeg grabs 2160x1350 starting 131 pixels down (below the browser bar; set
`TOP` if your browser bar differs). Don't end a scene on a hovered link:
Chrome shows its address in the corner.

The tour (`tour.js`) types the sign-in on screen (two-step code included)
and runs a response action from the sample investigation, so set up a
script response action first (Settings, Response actions).

`investigate` needs a model set up and Investigate with AI turned on
(Settings, Server, AI assistant). The clip stops at the preview of what
would be sent, so nothing is sent and the model need not answer: any
private address works, such as provider "Local model or OpenAI-compatible",
address `http://172.18.0.1:11434/v1`, model `llama3.1`. `tenants` makes a
tenant, so it enters the password again first (`recheck` in `common.js`).

## The menu

Scenes open pages through the menu with `go(page)`, so the viewer sees
how to get there. Where the menu is lives in one place, `navTargets()` in
`common.js`: `LAYOUT=sidebar` is the 0.x sidebar, `LAYOUT=instrument` the
1.0 menu strip with a group's pages as tabs across the top. Page names,
button labels and the sample data are the same in both.

## Look of the overlays

The cursor, click ripple, captions and title cards in clips and the tour
use the 1.0 blue (`BRAND=1`, the default). `BRAND=0` gives the older violet.
