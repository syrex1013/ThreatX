---
name: dork
description: "Advanced search-engine dorking without API keys. Takes a dork/search query and a target URL count, queries many engines (DuckDuckGo, Bing, Brave, Yahoo, Mojeek, Google) page by page, dedupes, and returns matching URLs. Falls back to Camoufox stealth browser when an engine blocks plain HTTP. Use for Google-dork style recon, exposed files/panels, site: enumeration, OSINT URL harvesting."
---

# dork

```bash
python3 scripts/dork.py '<dork>' -n <count> [--json] [--engines ddg,bing,brave,yahoo,ecosia,startpage] [--browser auto|always|never] [--max-pages 15] [--max-per-engine N] [--headful]
```

- Stdout: one URL per line (or JSON `{url,title,engine}` with `--json`). Progress/engine stats on stderr.
- Engines run in order until `-n` URLs collected. Each paginates until a page yields nothing new.
- `--max-per-engine N` caps results per engine so all engines get a turn (e.g. `-n 60 --max-per-engine 10`).
- Results deduped across engines. Post-filtered for `site:` / `-site:` / `inurl:` / `-inurl:` so engines that ignore operators don't pollute output.
- Block detection (403/429/503, captcha/consent markers, empty first page, /sorry/) → retry in Camoufox or skip engine. `--browser never` disables fallback, `always` forces it.
- Needs: `requests`, `beautifulsoup4`, `camoufox` (python; run `python3 -m camoufox fetch` once if browser not installed).

## Engine status (tested 2026-10-12)

| Engine | Status | Notes |
|--------|--------|-------|
| **ddg** | ✓ reliable | `lite.duckduckgo.com` — HTTP blocked, Camoufox handles duck captcha via `humanize=True` |
| **bing** | ✓ reliable | Uses form-submit (not direct URL) to bypass bot detection. ~10-20 results/page via Camoufox. |
| **brave** | ✓ reliable | SPA, always uses Camoufox. 20 results/page. `a.l1` selector for primary results. |
| **yahoo** | ✓ reliable | HTTP works for page 1; Camoufox for subsequent pages (sticky session). |
| **ecosia** | ✓ reliable | Bing-backed index, different result set. `p=0/1/2` pagination via Camoufox. |
| **startpage** | ✓ reliable | Google proxy — gets Google results without IP blocks. `page=1/2` pagination via Camoufox. |

Typical yield: **50-60 deduplicated results** per run across all 6 engines.

## Dork tips
- Operator support: `site:`, `inurl:`, `intitle:`, `filetype:`/`ext:`, quotes work on DDG/Yahoo; Brave ignores most operators (post-filter still enforces them). Bing supports `site:` but ignores `inurl:`.
- If an engine returns nothing for a dork, the query is relaxed to bare keywords and the URL post-filter keeps results exact. Relaxed Bing results can be noisy.
- Scope: only dork targets you are authorized to test. Dorking is passive but results feed active testing.
- Too few results? Raise `--max-pages`, loosen the dork, try `--browser always`, or `--headful` to solve a captcha by hand.
- Many queries in a row get rate-limited; the script sleeps 1.2-2.8s between pages. Space batches out.
