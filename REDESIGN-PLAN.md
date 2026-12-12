# ThreatX sidebar and workspace redesign

## Starting point

- Worktree `/Users/adrian/artex-webui-revamp` on `feat/webui-revamp`. Baseline `d3663c4` contained the first dashboard redesign before the workspace pass. Keep the original checkout at `/Users/adrian/artex` intact.
- Use the dashboard's hierarchy as the reference. Use the existing Next.js App Router, shadcn/ui source components under `web/src/components/ui`, Framer Motion, Recharts, and the Graphite-inspired tokens. The supplied brief is `/Users/adrian/Downloads/DESIGN (1).md`.
- Treat ThreatX as an application workspace. Use clear page titles, task-specific primary actions, compact status and counts, collapsible secondary details, and one consistent brand accent. Use current records for metrics and charts.

## Implementation order

- [x] **Sidebar and shell.** Provide distinct assessment, evidence, and administration groups. Within administration, group related entries, keep the current destination apparent, and keep every route discoverable in expanded, icon, and mobile layouts. Preserve company switching, badges, search, account controls, and saved preferences. Close mobile navigation after selecting a route. Standardize page headers, breadcrumbs, responsive action groups, and full-height inspectors.
- [x] **Tasks, engagements, findings, and reports.** Review each list, detail, and tab body. Keep the primary list or evidence area prominent. Put filters together, group status information by relevance, truncate long row previews accessibly, and keep full details available. Use compact tables, labelled status badges, and standard dialogs for existing actions.
- [x] **Chat and evidence tools.** Review chat, assets, browser, commands, LLM records, asset sync, traffic, and workspace. Adapt split layouts to one-pane mobile presentation, keep action areas reachable, preserve monospaced technical content, and constrain horizontal scrolling to the relevant panel.
- [x] **Administration.** Review agents and agent details, chat bridge, interception rules, approval records, asset interception, LLM, logs, MCP, notifications, settings, skills, and tools. Put operational status and primary actions first, group related settings, and use consistent tab lists, forms, and destructive confirmations.
- [x] **Auth and route checks.** Review sign-in and setup with the shared visual system, accessible field labels, and keyboard focus. Verify the root redirect and review the dashboard alongside the new shell.

## Acceptance

- Record concrete changes and browser checks for every route group. Inspect nested tabs, including tabs populated by fixture data. Preserve route URLs, query parameters, browser history, permissions, SSE transport, fallbacks, and unsaved form state.
- Use shadcn/ui components for navigation, tabs, cards, buttons, tables, dialogs, badges, and disclosures wherever their behavior fits. Use motion for state changes and respect reduced motion. Provide focus indication, named controls, empty and error states, and mobile touch targets.
- Run TypeScript, repository Biome checks, all 17 frontend suites, and live and fixture static exports locally. Check all 33 routes with populated fixtures at 390 and 1440 px, and representative views at 320, 768, and 1024 px. Exercise the mobile drawer, representative tab histories, dialogs, and responsive split panes. Keep the progress log honest about any unverified interaction.
- Verify the live build and create a fresh backup before replacing the local app container. Compare mounts and database counts, preserve rollback, verify the deployed revision at port 8787, and push only after local verification passes.

## Handoff log

- Plan written before implementation.
- Implemented grouped administration navigation, path-aware breadcrumbs, compact and full-width page-title treatments, improved tab bars across shared Radix/shadcn tabs, and a one-pane mobile chat layout. Kept existing record, configuration, and action handlers in place.
- Applied the new treatments to the list and detail routes listed above. Task, finding, and engagement tabs use an evidence rail. Workspace file navigation now has a distinct path bar. Browser and traffic toolbars wrap. Findings prioritize actionable counts and expose the remaining breakdown on demand. Chat and Skills retain their desktop split panes and show one pane at a time on mobile.

- Local checks passed for TypeScript, Biome, translations, all 17 frontend suites, and both static exports. Chromium covered all 33 route entry points at 390 and 1440 px, 39 visible tab activations per width, and seven representative routes at 320, 768, and 1024 px. All 16 navigation-history regressions passed. Focused checks covered the icon sidebar, mobile sidebar, mobile Chat and Skills, and Findings filters.
- Fixture mode redirects the root and auth routes into the workspace. It does not cover every data-dependent panel state. A fresh isolated backend verified setup, login keyboard focus, Reports create/read/update/delete and Markdown export, persisted reload, and SSE in two viewports.
- Deployed the tested workspace build, then pushed and merged it in [PR #1](https://github.com/syrex1013/ThreatX/pull/1).

## Inspector follow-up

- At 640 px, the old Traffic and Tool Execution sheets could extend past the left edge. Traffic, Tool Execution, task, asset, engagement, and report sheets now use the viewport width up to their desktop cap.
- The browser suite opens Traffic, Tool Execution, and task category sheets at 390, 640, and 1440 px. It verifies viewport bounds, switches the nested Traffic tabs, and confirms an unsaved MCP name survives switching between Config and Tools. All 17 frontend suites passed after the change.

## Workspace release record

- **Status:** Workspace release verified. Local URL is [127.0.0.1:8787](http://127.0.0.1:8787).
- **Revision:** Container `artex-v071-artex-1` runs image `artex:webui-c4cb1ff`. Its application source matches the tree merged to `myrepo/main` at `9425976`.
- **Cutover:** Checked the backup archives before replacing the container. The cutover retained the existing database and mounts. Counts matched before and after deployment for 104 tasks, 54 findings, 15 conversations, and 1,415 assets. The previous image is the rollback point.
- **Backup:** `/Users/adrian/.local/share/artex-backups/pre-workspace.fLwS50` holds the PostgreSQL dump, app archive, and `SHA256SUMS`.
- **Live checks:** Readiness, initialized account state, the redesigned workspace bundle, and the isolation self-test passed. GitHub Actions reported a startup failure before running jobs. The local test results above provide the release evidence.

## Repeat the browser checks

- From `web/`, run `NEXT_PUBLIC_MOCK=1 npm run build:static`. Serve `out/` on localhost with a static HTTP server. The checks use Python Playwright and its installed Chromium browser.
- Run `ARTEX_TEST_URL=http://127.0.0.1:18791 python web/scripts/workspace-browser.py` from the repository root. The companion `web/scripts/navigation-browser.py` exercises query-state navigation and history.
- Use `npm run build:static` without fixture mode for the Go-embedded release. Verify setup, sign-in, and live Reports with an isolated database before the local cutover.
