# Changelog

What changed in each version of the plugin. The version is the one in `manifest.json`.

## 1.1.11 – 2026-12-05

- Omarchy 4.5 / 4.6+ (Qt 6.12) compatibility: import `qs.Commons as Commons` and qualify all `Color.*` palette references as `Commons.Color.*` across `BarWidget.qml`, `Service.qml`, `AgentsTab.qml`, `Panel.qml`, `PluginsTab.qml` and `VirusTotalIcon.qml` so Qt 6.12's built-in `QtQuick.Color` type does not shadow the shell palette singleton.
- Handle vertical bar layouts explicitly in `BarWidget.qml` using `root.vertical` and `root.barSize`.

## 1.1.10 – 2026-10-06

- `virustotal` skill: the REST fallback no longer puts a URL on a command line (`jq --arg u 'URL'` was readable by other local users). Agents look URLs up through the MCP tool, or write the request body to `$XDG_RUNTIME_DIR/vt-url-lookup.json` with their file-writing tool and send it with `curl --data-binary @file`, which then deletes it. Without either, the agent asks you to check the URL in the panel. The skill now forbids URLs in commands of any kind (quoted, heredoc, `jq --arg`, `printf`, `echo`).
- Add a regression that checks no shell example in the skill or the docs carries a URL placeholder, `--arg`, a heredoc or `--data-raw`.

## 1.1.9 – 2026-10-06

- Keep checked URLs out of process command lines, which other local users can read. The URL lookup body now reaches curl on stdin (`--data-binary @-`) instead of `--data-raw`, so a token in a URL's path, query or fragment is only shared with VirusTotal.
- Notifications and agent hand-offs, which start other processes, show only the URL's scheme and host (`https://example.com/…`). The panel and history still show the full URL.
- URL report links always use VirusTotal's URL ID (a SHA-256), never the URL itself.
- Add regressions that check curl argv, notification argv, hand-off prompts and report links never contain any part of a URL after the host.

## 1.1.8 – 2026-10-06

- Prepare a private, bounded copy before uploading a local file. Verify the copy against the SHA-256 that was looked up and send that exact copy through either API, so replacing the original path cannot change the submitted bytes.
- Recheck scanner permission after preparation and clean copies after cancellation, request completion/failure and normal service teardown. Refuse file symlinks at preparation time.
- Add shell and controller regressions for changed files, size bounds, permissions, cancellation and exact-byte transmission. No live submissions are needed for these tests.

## 1.1.7 – 2026-10-06

- Report incomplete scans when results are absent, all engines failed/timed out, requests failed, or plugin coverage is partial. Notifications no longer claim no detections for zero checked files.
- Preserve engine/AI threat alerts and show errors, unknown files, pending analysis and skipped/truncated coverage in scan summaries.
- Normalize cached engine totals without double-counting the existing total.

## 1.1.6 – 2026-10-06

- Detect same-size rewrites of older files, renames and subsecond metadata changes using a digest of the complete sorted file metadata list instead of aggregate count/size/max-mtime.
- Preserve valid filenames such as `__proto__` through scanning, caching, persistence and scheduling.
- Add filesystem regressions across sh, bash and dash, including unusual names, excluded `.git` files and symlinks.

## 1.1.5 – 2026-10-06

- Honor HTTP Retry-After (seconds or HTTP-date) for both API engines, and keep server polling hints at every stage.
- Serialize and pace automatic uploads independently of parallel lookups. Preserve the recent quota window when rebuilding the limiter.
- Recover uncertain VTAI uploads with GET on the same SHA-256 receipt. Classic uploads fall back to a hash lookup. Ambiguous server/proxy failures no longer trigger another POST; explicit VTAI pre-admission capacity rejection remains retryable.
- Add offline transport/controller regressions and a real curl loopback fixture. Requires curl 7.84 or newer for response-header write-out (available on current Omarchy).

## 1.1.4 – 2026-10-06

- Cancel queued and preparing automatic uploads when permission is withdrawn. Invalidate stale hash callbacks across scanner shutdown, authentication failure, backend changes and permission off/on cycles.
- Keep the plugin scanner running when switching between two connected engines; the unchanged state-file path no longer leaves it waiting for a load signal.
- Add offline tests of the actual QML controller methods with deferred hash callbacks and fake services.

## 1.1.3 – 2026-10-03

- **Notify for every checked file** moved to a new **Notifications** section in Settings. It now shows while the Downloads watcher or the plugin scanner is on: it has always applied to both, but it could only be changed while the watcher was on.
- The bar widget description mentions the plugin scanner and the coding agents.
- Documentation: a Quick start, a settings reference with every `config.json` key, a keyboard table, steps for your own VirusTotal API key and for a key binding that opens the panel, [docs/agents.md](docs/agents.md) with the manual setup of every coding agent, and this changelog. The README now says that the Agents tab is <kbd>4</kbd>, not <kbd>5</kbd>.
- The `virustotal` skill no longer says that the panel shows analysis IDs.
- A test checks that `Model.DEFAULT_VERSION` matches `manifest.json`.

## 1.1.2 – 2026-10-03

- Suspicious-only results get a yellow exclamation mark instead of a red warning sign, in the result card, the alerts and the history. Malicious detections keep the red stop sign.
- The AI insight title is red for a malicious verdict and yellow for a suspicious one.
- The yellow is your theme's own yellow. Themes whose "yellow" is another colour get an amber.
- Hashes that don't fit are shortened in the middle with `…` instead of wrapping.
- More space between the header tabs and the status line.

## 1.1.1 – 2026-10-03

- Two-row header: the status line ("Connected · watching Downloads · checking plugins") gets its own line instead of being cut off next to the tabs.
- The last button of a tab no longer loses its bottom border at fractional monitor scales.
- README checked against the code.

## 1.1.0 – 2026-10-03

- **Agents** tab: adds the VirusTotal AI MCP server to Omarchy's coding agents, with each agent's own `mcp add` command, or a JSON merge with a backup for OpenCode and Cursor CLI. Each agent signs in with Google; the rest get guided steps.
- The `virustotal` skill, linked into the agents' skill folders.
- **Ask &lt;agent&gt;**: hands a finished lookup or a download alert to Omarchy's default agent.

## 1.0.0 – 2026-09-30

- Lookups of URLs, domains, IP addresses, hashes and local files (hashed locally) through VirusTotal AI, uploads after a confirmation dialog, analysis tracking, history, recent downloads, the Downloads watcher and notifications.
- Plugin scanner: looks up the files of new and updated Omarchy plugins, with a classic VirusTotal API key as an alternative engine and opt-in automatic uploads.
- MIT license.
