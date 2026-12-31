# AGENTS.md

This is a Blood package (`package.blood` + `.blood` files at the package
root, the layout `blood new` scaffolds and Blood's own apps use).
Run `blood guide` for syntax and laws, `blood guide std` for typed stdlib
signatures, and `blood guide list` for all topics.

- `blood check` — type- and convention-check the package; run after edits.
- `blood test` — the full suite (~3.5 min; the web tests load the
  tutorial-8 demo). `blood test -k "text"` picks by name.
- `blood run --release` — build natively and serve on http://127.0.0.1:8000
  (`run.bat` / `run.sh` do the same; the debug build serves every page
  1.3–1.6× slower). Run from the repository root: the app reads `static/`
  and `demo/` relative to the working directory, and persists to
  `crs-fp-workbench.db` (gitignored). `tools/perf_pages.ps1` (and its sh
  twin) time the analysis pages against a running server.

Layout: one file per module (`db`, `parsers`, `analysis`, `kb`,
`seclang`, `condition_eval`, `main`), each declaring its
`namespace fpwb.*`. The web module is split by page family into files
that share the namespace `fpwb.web`: `web` (shell, routes, forms, the
app), `web_worklist` (worklist, overview), `web_request` (one request's
evidence and labeling), `web_cluster` (clusters, project-scoped
labeling), `web_explore` (correlate, explore), `web_judgments`
(judgments, candidates, export, sandbox). Files in one namespace call
each other's private functions, so they need no `pub` to work together;
put a new page in the file of its family. Tests are the sibling
`*_tests.blood` files.
`docs/decisions.md` is the behavioral decision record — every
deliberate rule and every divergence from the original Python workbench
(https://github.com/bbarn/crs-fp-workbench, the parity oracle this
replaces) is written there with its reasoning.
