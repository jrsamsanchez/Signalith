# Signalith Fundamentals course generator

The course pages under `site/learn/` are generated. Edit the Python here, never the HTML.

    python3 tools/learn/build.py          # write site/learn/ and answers.json
    python3 tools/learn/build.py --check  # list stale files, exit 1 if any

- `learnlib.py`: page layout, icons, answer boxes, quizzes, answer normalization (kept in step with `site/assets/learn.js`).
- `landing.py`, `m1.py` to `m6.py`: the landing page and the six modules.
- `vpn.py`: the module 2 VPN export (`site/learn/files/northwind-vpn.*`), deterministic.
- `pass-keys.json`: the course sign-up server's pass keys. While the list is empty the pages have no email step. With a key listed, module pages load `site/assets/learn-gate.js`, which shows the lessons once the browser holds a pass that server signed, and the landing page's Start button goes to the sign-up page. The build copies the list to `site/learn/pass-keys.json`. `passcheck.mjs` tests the pass check.
- `answers.json`: accepted lab answers, read by the tests in `internal/repocheck` and `internal/sample`.

Lab answers must come from the scripted sample stories, never from background counts that change with the load date or size. `internal/sample/course_test.go` checks them against the generator for several dates and sizes. Run `go test ./internal/repocheck/ ./internal/sample/` after any change.
