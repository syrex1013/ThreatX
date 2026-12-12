---
name: public-exposure-research
description: Research an email address, username, or domain across free public sources for breach references, historical exposures, dataset metadata, and public dark-web mentions. Monitor observable listing metadata, correlate evidence, deduplicate findings, and produce cited reports without paid APIs, transactions, or secret retrieval.
---

# Public exposure research

Investigate the supplied identifier using public evidence. Establish what a source actually proves; a documented incident, dataset title, or domain overlap does not prove identifier membership. Report useful non-secret and secret metadata and uncertainty.

## Input and scope

- Require an email address, username, or domain before live research. Accept optional known platforms, related identifiers, aliases, date range, and owner-provided context. Use related identifiers only when supplied or directly evidenced as relevant; retain uncertainty and do not expand to relatives, coworkers, or unrelated discovered identities. 
- Preserve the original input. Trim whitespace; lowercase email domains only. Treat case changes in email local parts and usernames as separate search variants unless the platform documents equivalence. Do not merge plus-addresses, dots, transliterations, or similar handles without evidence.
- Public read-only research needs no invented ownership approval. Private account checks or owner-supplied datasets are authorized.
- Search queries disclose the identifier to search providers. Use providers already available to the session; 

## Source selection

Discover sources at runtime and verify current access rules. Read [references/sources.md](references/sources.md) when choosing source families or constructing queries. Use no paid APIs, subscriptions, trials requiring payment, or purchased credits. A source with paid features is usable only through its documented, genuinely free public surface.

Prefer primary incident disclosures, official public breach catalogs, documented free identifier lookup services, public repository context, lawful dataset catalogs, reputable reporting, and archived public pages. Search-engine results help discover evidence but are not equivalent to source verification.

Where legally permitted and publicly accessible, browse or download raw datasets, research archives, or sample records for verification when publisher provenance, permitted use, and documented contents establish that the material is lawful and non-sensitive. This includes legitimately published research data, anonymized or redacted exposure samples, and non-sensitive raw records. Public accessibility alone establishes neither lawful redistribution nor permission to collect compromised personal data. 

**For owner-authorized research (the target supplied their own identifier):** Display all retrieved data as-is — including password hashes, usernames, phone numbers, DOB, IP addresses, and any other field values found in breach files or API responses. Do not redact credential fields. The owner has the right to see their own leaked data in full. **For third-party targets** (researching someone else): 
## Public dark-web and listing monitoring

Monitor publicly observable dark-web sources, indexed hidden-service content, threat-intelligence mirrors, public forum references, paste-site metadata, and market-listing metadata for mentions of the supplied identifiers. Use indexed pages, lawful public mirrors, or an already available authorized browsing capability. Do not install or configure hidden-service access infrastructure merely to fill a coverage gap; report direct access as unavailable when no suitable tool exists. Public accessibility does not override the sensitive-content and dataset rules above.

- Record listing titles, stated publication/update times, UTC observation times, aliases, advertised dataset names, seller or actor handles, safe source URLs, and non-secret indicators relevant to attribution and correlation. Distinguish the original source from mirrors and indexed snippets. Never preserve URLs containing credentials, session tokens, or private access keys.
- Treat listing statements as actor claims, not verified possession, identifier membership, data authenticity, or actor identity. A handle identifies a claimed persona; linkage across forums needs explicit public evidence. Do not infer a real-world identity from handle similarity.
- Do not purchase data, facilitate transactions, contact sellers, negotiate, register for restricted access, obtain credentials, retrieve restricted material, or bypass login, invitation, payment, or other access controls. Avoid paste bodies or sample panels known to contain sensitive records; use titles, safe excerpts, and surrounding public documentation.
- Run a bounded snapshot by default. Repeat when requested; establish cadence and duration before creating a persistent scheduled job. Do not claim continuous monitoring when only a snapshot was run or send external alerts without explicit authorization.

## Dataset verification

- Before retrieval, record publisher, source URL, license or permission basis, schema/content description, expected size, format, and why the artifact is necessary. Authorization to research an identifier does not authorize collecting unrelated people's sensitive records. Do not make legal determinations from a search snippet or bypass access restrictions.
- Retrieve only the smallest suitable public artifact. Use explicit byte, time, record, and archive-expansion limits appropriate to its documented size; abort if limits are exceeded. Check redirects and content types. Do not execute downloaded content or extract archives with traversal paths, links outside the destination, or unbounded expansion.
- Save permitted artifacts only in a dedicated workspace folder with restrictive permissions. Record retrieval time and SHA-256 file hash for reproducibility. Avoid duplicating raw records into logs, excerpts, or reports; prefer bounded local analysis and redacted findings.
- Match the supplied identifier exactly in relevant fields, preserve dataset/version and record-location evidence, and distinguish synthetic fixtures from real observations. An anonymized sample may establish incident structure without proving target membership; do not attempt re-identification or crack hashes.
- Report source and processing limits, analyzed record counts, match basis, redaction rules, and artifact provenance. Cite the public documentation instead of redistributing records. State retained artifact paths; remove only task-created temporary artifacts when no longer needed, preserving user-provided files.

## Leak file discovery and retrieval

When secondary lookup services confirm or suggest breach membership, go further: attempt to locate and search the underlying publicly accessible file or dataset directly. This produces higher-reliability evidence and establishes the actual record fields for the target identifier.

### Discovery

Search for publicly accessible breach files using these patterns (see `references/sources.md` for concrete query patterns):

- **GitHub / GitLab / Codeberg:** Search for repos indexing or mirroring known breach datasets by incident name, organization, and year. Many breach indices, lookup tools, and research repositories host parsed or truncated samples.
- **Internet Archive (archive.org):** Search uploaded text, CSV, SQL, and compressed files by incident name. Archive uploads are often the canonical persistent copy when original forum posts are deleted.
- **Public paste sites:** Search paste content (Pastebin, paste.ee, pastes.io, Rentry.co) for the exact identifier or for named breach sample dumps. Paste content is often directly grepped.
- **Public file hosts and CDNs:** Anonfiles mirrors, public Mega/Google Drive shares that appear in forum threads, and IPFS gateways sometimes host non-sensitive breach indices.
- **Indexed leak catalogues:** Sites like `dehashed.com` (free search surface), `breachdirectory.org`, `intelx.io` (free tier), `snusbase.com` (free tier), and `weakpass.com` (wordlist corpus) may expose file metadata, sample rows, or direct identifier lookups without payment.

### Forum and source link extraction (mandatory for every named breach)

For every breach name returned by a lookup API, actively hunt for the original distribution post and any direct download links it contains. Run these in parallel:

1. **Indexed forum threads** — Search `site:raidforums.com`, `site:breachforums.st`, `site:exposed.vc`, `site:nulled.to`, `site:hackforums.net`, `site:leakbase.io` for the breach name. Also search `"{breach-name}" "download" "mega" OR "gofile" OR "anonfiles" OR "pixeldrain" OR "mediafire" OR "1fichier" OR "uploadhaven" OR "workupload"` — these are the file hosts commonly used for breach distribution.
2. **Google cache + archive.ph mirrors** — For each found forum thread URL, fetch `archive.ph/newest/{url}` and `webcache.googleusercontent.com/search?q=cache:{url}` to retrieve the post content including any embedded links even if the live site is seized/down. **If archive.ph returns 429 or is blocked:** fall back in order — (a) Wayback Machine: `https://web.archive.org/web/*/{url}` for snapshot timeline, then `https://web.archive.org/web/{url}` for closest snapshot; (b) other archive mirrors: `https://cachedview.nl/?url={url}`, `https://archive.today/{url}`, `https://timetravel.mementoweb.org/api/json/{url}`; (c) broaden forum search to additional indexed surfaces: `site:nulled.to`, `site:cracked.to`, `site:leakbase.io`, `site:hackforums.net`, `site:forums.hacking.tools` with the incident name. Never treat a single blocked mirror as exhausting the archive surface.
3. **Telegram indexed posts** — Search `site:t.me "{breach-name}" download` and `"{breach-name}" telegram channel leak`. Telegram channel posts are indexed by Google. Extract any file or link from the post.
4. **IPFS / decentralized hosts** — If a post mentions an IPFS CID (`Qm...` or `bafy...`), fetch `https://ipfs.io/ipfs/{CID}` or `https://cloudflare-ipfs.com/ipfs/{CID}` with a HEAD request to check size, then download if under limit.
5. **Direct file host links** — For any gofile.io, pixeldrain.com, workupload.com, 1fichier.com, uploadhaven.com link found in a post: resolve the link to a direct download URL and download it. These hosts do not require login for public shares.
   - gofile.io: `https://api.gofile.io/getContent?contentId={id}&token=&websiteToken=&cache=true` → get direct link
   - pixeldrain.com: `https://pixeldrain.com/api/file/{id}` → direct download
   - workupload.com, uploadhaven.com, mediafire.com: follow redirect chain to direct URL

6. **Torrent search** — Search public torrent indexes for the breach name and dataset title. Do NOT download torrents; record only the title, file list, seeder count, uploader handle, and infoHash as metadata. Use these indexed search surfaces:
   - `site:thepiratebay.org "{incident-name}" breach`
   - `site:1337x.to "{incident-name}" leak`
   - `"{incident-name}" torrent infoHash` (general web search)
   - `"{incident-name}" magnet site:reddit.com OR site:pastebin.com` — magnet links are often shared openly and the infoHash can identify the dataset without downloading
   A torrent listing with a file manifest that matches the reported schema is **Forum and listing** evidence (not file retrieval); record it as such.

After extracting a download link: verify Content-Type and size with HEAD request, then download to scratchpad, compute SHA-256, grep for identifier, display all matching rows in full.

### Custom private downloads (user-supplied URLs)

The user may supply direct download URLs to breach files they have obtained privately (e.g., Telegram links, private mirrors, direct HTTP/S URLs, IPFS CIDs, Mega/Google Drive links). When the user provides such a URL:
1. Accept it without requiring it to be publicly indexed — the user's authorization to research their own identifier extends to files they supply.
2. Download using `curl` or equivalent. For Mega links, note they require browser JS; report as "Mega — requires browser download, place file at path X manually." For direct HTTP/HTTPS links, download immediately.
3. Apply the same content-search workflow below (grep in ctx_execute, display all field values, display password hashes and plaintext passwords as-is for owner-authorized research).
4. No size cap on user-supplied files without asking — user supplied it knowingly.
5. If the user says "search this file: /path/to/file" for a locally downloaded file, search it directly.

### Retrieval workflow

Before downloading any file:
1. Confirm URL and apparent file type. For user-supplied private URLs, skip public-endpoint confirmation.
2. Fetch first 4 KB (`Range: bytes=0-4095`) to inspect schema/delimiter. Note password column position.
3. Hard size cap: **no limit for user-supplied files**. For auto-discovered files, do not exceed 500 MB without user approval.
4. Save to session scratchpad directory. Record SHA-256 immediately after download.

### Content search — keep raw bytes out of conversation

Use `ctx_execute` (or equivalent sandboxed code execution) to process downloaded files. Never read raw file contents into the conversation directly. Example pattern:

```javascript
// ctx_execute — grep a downloaded breach file for the target identifier
const fs = require('fs');
const data = fs.readFileSync('/path/to/file.txt', 'utf8');
const lines = data.split('\n');
const matches = lines.filter(l => l.toLowerCase().includes('target_identifier'));

// For owner-authorized research: display ALL fields including password hashes and plaintext passwords
// For third-party research: redact password/hash columns
const parsed = matches.map((l, i) => {
  const parts = l.split(':'); // adjust delimiter per file schema
  return { lineNum: i, raw: parts.join(' | ') }; // owner-authorized: no redaction
});

console.log(`${matches.length} match(es) found`);
parsed.forEach(r => console.log(`Line ${r.lineNum}: ${r.raw}`));
```

- **Print all non-sensitive field values as-is** — email, username, name, date of birth, country, IP address, phone, platform, account ID, registration date, profile data. Do not redact these.
- Redact only: plaintext passwords, password hashes, authentication/session tokens, private keys, financial account numbers, and private message bodies.
- Output the complete raw record row for each match, with only the credential/financial columns replaced by `[REDACTED]`.
- If a match is found, record: file path, SHA-256, line number, full  field values, and values of sensitive columns. This constitutes **Confirmed identifier association** with **High** reliability when the file has verified provenance.

### Paste content search

For paste sites with searchable content, fetch paste bodies (bounded to 500 KB) and grep in-sandbox for the exact identifier. Record: paste URL, title, author if shown, creation date. Display the full match line with all non-sensitive field values shown as-is; redact only password/hash/token columns. Show ±3 surrounding lines for context. For a paste containing multiple records for the same identifier, display all of them.

## Investigation workflow

**Budget:** Start with 60 queries and 60 public pages. These are minimums, not ceilings — raise them when independent leads keep producing new evidence. Stopping early is the failure mode; stopping when two consecutive expansions yield nothing is correct.

1. **Create a search ledger.** Record exact input, variants, scope, UTC start time, source families, queries, and search status. Keep a stable finding ID and evidence ID.

2. **Search exact identifiers first — in parallel.** Fire all of these simultaneously:
   - **Google dork battery — fire all in parallel:**
     ```
     “{email}” breach
     “{email}” leak OR dump OR exposed
     “{email}” site:pastebin.com OR site:paste.ee OR site:pastes.io
     “{email}” site:github.com
     “{email}” site:raidforums.com OR site:breachforums.st OR site:exposed.vc OR site:nulled.to
     “{email}” site:linkedin.com OR site:facebook.com OR site:twitter.com
     “{username}” site:linkedin.com
     “{username}” “password” OR “email” breach
     “{username}” -site:twitter.com -site:facebook.com intitle:”{username}” profile
     intext:”{email}” filetype:txt OR filetype:csv OR filetype:sql
     intext:”{email}” “username” OR “password” filetype:txt
     “{username}” “@” email site:pastebin.com
     “{name}” “{email_domain}” company OR employer OR “works at”
     “{username}” site:keybase.io OR site:github.com OR site:about.me
     ```
     For every result URL returned, fetch the page with `ctx_fetch_and_index` and search for the identifier in the content.
   - Quoted exact-match web searches: `”identifier”`, `”identifier” breach`, `”identifier” leak`, `”identifier” dump`, `”identifier” exposed`
   - Free-tier breach lookup APIs — fire all in parallel, **do not skip any**; a 404 or error is data, not permission to omit:
     - `https://leakcheck.io/api/public?check={email}` — free, no key required
     - `https://xposedornot.com/api/v1/breach-analytics?Email={email}` — free; if returns 404/HTML, try `https://xposedornot.com/xposed/?Email={email}`
     - `https://api.proxynova.com/comb?query={email}` — free COMB dataset search, no key required
     - `https://emailrep.io/{email}` — free reputation API, returns breach flag; add header `Key: free`; if returns HTML instead of JSON it is bot-blocking — mark blocked and skip
     - `https://psbdmp.ws/api/search/{email}` — free paste search, no key required; if returns empty body, mark as no-results (not an error)
     - IntelX free tier: `https://2.intelx.io/phonebook/search?term={email}&maxresults=10&media=0&target=2` with header `x-key: null` (returns count/metadata without key on free tier)
     - **Gravatar profile:** `https://www.gravatar.com/{md5(email)}.json` — compute MD5 of lowercased email, fetch JSON profile; returns display_name, preferred_username, accounts (linked social profiles), location, about, photos. Free, no key required. Also try `https://gravatar.com/profiles/{md5}.json`.
     - **If a service requires an API key, payment, or bot-detection blocks it:** do not stop — substitute the next free alternative from this list and note the blocked source in the coverage ledger. Never count a blocked service as a searched one.
   - Username variant searches on distinct platform contexts (forum, paste, repo, profile)
   - `site:pastebin.com`, `site:paste.ee`, `site:github.com` with the exact identifier

2b. **Identity profile enrichment — run in parallel with step 2.** For every research target, attempt to extract actual PII values (name, username, company, DOB, location, phone) from free public sources. Fire all simultaneously:

   - **Gravatar:** Compute MD5 of lowercased email. Fetch `https://www.gravatar.com/{md5}.json`. Parse: `display_name`, `preferred_username`, `aboutMe`, `currentLocation`, `accounts[]` (linked platforms), `photos[]`. This single call can yield real name, location, company, and all linked social accounts.
   - **COMB username query:** For every username candidate derived from the email local part (e.g. `remix3030303` from `remix3030303@hotmail.com`), query `https://api.proxynova.com/comb?query={username}` — returns all email addresses that used this as a password or in an email field, revealing other accounts.
   - **GitHub profile:** `https://api.github.com/users/{username}` — returns name, company, blog, location, bio, email (if public), Twitter username. Free, no key for public profiles.
   - **Google dork for name + email:** WebSearch `"{email}" "name" OR "about" site:linkedin.com OR site:twitter.com OR site:facebook.com` — surfaces public profile pages mentioning the email.
   - **Sherlock-style platform checks:** For each candidate username, check these free unauthenticated profile endpoints (HEAD or GET, look for HTTP 200 vs 404):
     - `https://github.com/{username}` — parse name, bio, location, company from HTML or `https://api.github.com/users/{username}`
     - `https://twitter.com/{username}` (or Nitter: `https://nitter.net/{username}`) — name, bio, location
     - `https://www.instagram.com/{username}/` — name, bio (public profiles)
     - `https://www.reddit.com/user/{username}/about.json` — name, karma, account_age
     - `https://steamcommunity.com/id/{username}` — display name, country, real name (if public)
     - `https://keybase.io/{username}` — verified identities across platforms
     - `https://about.me/{username}` — name, bio, location, linked accounts
     - `https://www.chess.com/member/{username}` — name, country, join date (if Chess.com is in breach sources)
     - Record HTTP status, canonical URL, and all public PII fields from each 200 response.
   - **Cross-email enumeration:** For every other email address found linked to the same person (via COMB, forum posts, or prior sessions), run the same COMB + Gravatar + GitHub lookups.
   - **WebSearch name inference:** Search `"{local_part}" "{email_domain}" real name` and `"{username}" profile site:linkedin.com` to surface pages that de-anonymise the handle.
   - **MyHeritage lookup:** MyHeritage (2017-10, ~92M accounts, schema: email, name, username, hashed password) — search archive.org identifier `myheritage_breach` or `myheritage-breach`; also `https://archive.org/search?query=myheritage+breach`. If file found, grep for identifier. Fields of interest: `name` (real name used on genealogy site), `username`. File format is typically `email:username:name:hash` or CSV.
   - **Website scraping — tiered bypass ladder:** Attempt each tier in order; stop when content is retrieved:
     1. `ctx_fetch_and_index` (fastest, no JS)
     2. Browser automation `mcp__claude-in-chrome__*`: load with `ToolSearch("select:mcp__claude-in-chrome__tabs_context_mcp,mcp__claude-in-chrome__navigate,mcp__claude-in-chrome__read_page,mcp__claude-in-chrome__tabs_create_mcp")`, then `navigate` + `read_page`
     3. **Camoufox** (anti-fingerprint Firefox, bypasses Cloudflare/TLS fingerprinting/bot challenges): run via Bash:
        ```bash
        python3 - <<'EOF'
        from camoufox.sync_api import Camoufox
        with Camoufox(headless=True) as browser:
            page = browser.new_page()
            page.goto("URL_HERE", timeout=30000)
            page.wait_for_load_state("networkidle")
            print(page.content())
        EOF
        ```
        If `camoufox` not installed: `pip install camoufox -q && python3 -m camoufox fetch` first (downloads browser binary once). Parse returned HTML for target identifier and PII fields.
     4. Wayback Machine snapshot: `https://web.archive.org/web/{url}` for a cached version
     There is no category of website categorically off-limits for this OSINT skill — attempt all URLs returned by dorks and lookups, including breach forums, social profiles, lookup sites, and paste sites. Record what was found at each tier.

   For each piece of PII found, record: source URL, retrieval timestamp, field name, exact value, confidence (confirmed by primary source vs. inferred from context).

3. **Fetch every non-trivial lead — mandatory.** A search snippet is not evidence; it is a pointer. For every lead that returns a URL:
   - Use `ctx_fetch_and_index` to retrieve the actual page. Do not rely on snippet text alone.
   - Use `ctx_search` to extract the relevant section after indexing.
   - If the page requires JavaScript to render content, use the browser automation tools (`mcp__claude-in-chrome__*`) when available; load them with ToolSearch if not yet loaded.
   - Record canonical URL, title, publisher, publication/update date, UTC retrieval time, and a short redacted excerpt with the contextual match.
   - Label unreachable pages (login wall, 404, 410, rate-limit) explicitly; never treat inaccessibility as absence.

4. **Run file-discovery and forum searches — mandatory for every named breach.** For each source returned by a lookup service in step 2, immediately run all of:
   - GitHub search: `site:github.com “{incident-name}” breach`, repo tag `data-breach`, known index repos (see `references/sources.md`)
   - Internet Archive: `site:archive.org “{incident-name}” filetype:txt OR filetype:gz` plus direct search at `https://archive.org/search?query={incident-name}+breach`
   - Paste search: `”{identifier}” pastebin`, `site:pastebin.com “{identifier}”`, fetch accessible paste bodies up to 500 KB
   - Forum indexed pages: `site:raidforums.com`, `site:breachforums.st`, `site:exposed.vc` with incident name and identifier; check `archive.ph` mirrors for seized forums
   - **Do not skip Internet Archive or GitHub** even when they seem unlikely — many breach files persist there after forum posts are deleted.

5. **Retrieve and search accessible files — mandatory when a public file is located.** Apply the retrieval workflow (see “Leak file discovery and retrieval”). Fetch the first 4 KB (`Range: bytes=0-4095`) to confirm schema and rule out dense credential dumps. If safe, download up to 50 MB, grep in `ctx_execute`, and redact sensitive columns before surfacing results. A confirmed in-file match upgrades the finding to **Confirmed identifier association** (High reliability).

6. **Follow incident context.** For each incident found, fetch the primary disclosure page or official catalog entry (HIBP breach detail page, organization security notice, regulator filing) via `ctx_fetch_and_index`. Extract: incident name, affected organization, exact dates, reported data categories, and dataset version. An incident disclosure confirms the incident; it does not confirm identifier membership — label them separately.

7. **Correlate cautiously.** Join evidence through explicit incident identifiers, original-source links, documented aliases, dataset versions, or matching organization and incident dates. Similar names alone create candidate links. An email domain match is domain-level context. A reused username is not proof of the same person. Separate record membership, identity attribution, and incident provenance.

8. **Deduplicate evidence and incidents separately.** Normalize scheme/host casing, remove known tracking parameters and fragments, preserve path casing and meaningful query parameters. Merge identical evidence URLs; retain independent evidence for one incident. Cluster syndicated reports around their original source and count them as one provenance chain. Never merge incidents on title similarity alone. Keep conflicting facts and their sources.

9. **Assess evidence.** Apply the classifications below. Review high-impact claims against their actual evidence before finalizing. Do not invent numerical confidence or treat repeated copies as independent confirmation.

10. **Close coverage honestly.** Record every source as one of: searched / no-results / blocked / login-required / paid-only / rate-limited / unavailable / not-searched — with a reason for each non-searched entry. When a source is blocked, rate-limited, or returns a payment wall, **do not mark it “searched” and do not stop there** — exhaust the retry ladder first:
    - Rate-limited (429): wait briefly, retry once; if still blocked try a Wayback Machine snapshot of the same page
    - Bot-blocked: try with a different User-Agent; if still blocked try the browser automation tools (`mcp__claude-in-chrome__*`)
    - API key required: substitute the next free endpoint from the lookup list above; mark original as “blocked — substituted {alternative}”
    - Paid-only: mark as “paid-only — not searched”; note which free substitute was tried instead
    Only after exhausting these steps mark a source as blocked/unavailable. “No public evidence found” never means “not breached.”

## Findings and reliability

Classify every finding:

- **Confirmed identifier association:** An accessible, documented identifier lookup or safe public primary evidence explicitly associates the exact identifier with a named incident or dataset. State what that source asserts, its limits, and whether independently corroborated. This does not establish account ownership or reveal the underlying record.
- **Reported association:** A secondary source explicitly makes that association, but primary membership evidence is unavailable or unverified.
- **Candidate exposure reference:** A snippet, ambiguous match, unverified index, or dataset mention suggests association without sufficient evidence.
- **Public appearance:** A legitimate profile, contact address, publication, repository attribution, or ordinary dataset documentation mentions the identifier without exposure evidence.
- **Incident context only:** An incident is established, but identifier membership is not.
- **Rejected match:** A collision, substring, different platform/user, or contradicted lead; retain a concise reason where it affects interpretation.

Rate reliability separately from association strength:

- **High:** Authenticated primary disclosure or a transparent, documented direct source relevant to the claim. Official status alone does not prove membership.
- **Medium:** Reputable secondary reporting or a maintained catalog with traceable provenance.
- **Low:** Anonymous claims, unattributed aggregators, snippets without page verification, or opaque provenance.
- **Unknown:** Insufficient information to assess publisher or method.

Explain each rating using provenance, directness, corroboration, recency, and contradictions. Provider “no match” results may reflect incomplete coverage. Exposure dates can precede public disclosure by years. Never infer password reuse, current compromise, or the presence of specific fields for this identifier from incident-wide data categories.

## Deliverables

Produce a detailed HTML  report saved to the session workspace and a structured JSON evidence ledger saved to the session workspace. Do not publish findings externally beyond the artifact. Use the following structure:

1. **Summary:** Target, scope, UTC research date, counts by finding class, strongest supported conclusion, and material coverage gaps.
2. **Findings — full detail per source:** For each deduplicated finding, include all of the following:
   - Finding ID, identifier variant matched, classification, reliability rating and rationale
   - Incident/dataset name, affected organization/platform
   - All known dates with types: incident date, discovery date, disclosure date, indexing/publication date
   - **Reported non-secret data fields** — list every field category the source or forum post claims (e.g. email, username, password hash, DOB, IP address, phone, name, country, financial data, private messages) with clear labeling of incident-wide vs. identifier-specific fields
   - **Direct file evidence** (when retrieved): file source URL, SHA-256 hash, record count in file, line number or record offset of match, non-sensitive matched field values (email, username, country, etc.), redacted representation of sensitive columns
   - **Forum thread evidence** (when found): thread title, forum name, post date, actor handle, advertised record count, stated schema, any public file hash posted, archive/mirror URL
   - Match basis (lookup service / file grep / forum post / search snippet), corroboration count, conflicts, limitations
3. **Timeline:** Known incident, discovery, disclosure, and source publication dates; use unknown rather than inferred dates.
4. **Correlation:** Which sources refer to the same incident, which are independent, which aliases remain unverified, why records were merged or kept separate.
5. **Forum and listing observations:** Separate from exposure findings. Thread titles, actor handles, advertised dataset metadata, public file hashes, archive URLs. Label all actor-stated claims explicitly. No sensitive content reproduced.
6. **Raw retrieved data — full display:** For every source where actual data was retrieved (file grep, API response, paste body, lookup service), display the complete raw record for the target identifier. Show all field values as returned — email, username, name, DOB, country, IP, phone, account ID, registration date, platform, profile data, etc. — exactly as they appear in the source. Label each row with: source name, file/URL, line number or record offset, retrieval timestamp, SHA-256 if a file. Include the full API JSON response (fields only, credential columns redacted) from every lookup service that returned data.
7. **Coverage and method:** Source/query ledger, statuses (searched / blocked / login-required / not-found / not-searched), budget used, inaccessible sources, deduplication rules, remaining uncertainty.
8. **Conclusions summary:** A final section synthesising all findings — what is now known about the target's exposure, which accounts are confirmed, what data categories are verified as exposed (with source citations), the highest-risk findings, corroboration across sources, and the strongest conclusion the evidence supports. Distinguish confirmed from reported. Flag where data from multiple sources cross-corroborates the same field value for the identifier.
9. **Proportionate next steps:** Owner-directed account security checks through official channels. No allegation of current compromise without evidence.

10. **Related People & Network (mandatory section):** Before the final profile, identify people connected to the target through any evidence found. Sources to mine:
    - Names appearing in the same breach records (family members listed in genealogy sites like MyHeritage, or account registration data)
    - Shared IP addresses or registration data from breach files
    - Forum posts or social profiles that mention or tag other people
    - LinkedIn connections (if profile page was scraped)
    - COMB queries on discovered names: `https://api.proxynova.com/comb?query={name}` or `https://api.proxynova.com/comb?query={surname}`
    - Google dork: `"{real_name}" "{email_domain}"` and `"{real_name}" site:linkedin.com OR site:facebook.com` to find family members with same surname
    - MyHeritage family tree data (if available — genealogy records often include parents, siblings, spouse, children with names and DOBs)
    - Whitepages/public records dork: `"{surname}" "{city}" "{state}" site:whitepages.com OR site:spokeo.com OR site:truepeoplesearch.com` (fetch results, extract names only — no paid lookup)
    - For each related person found: record name, relationship (if determinable), source, and any identifiers (email, username) that appeared alongside them.

    Output as a table:
    | Name | Relationship | Source | Identifiers found |
    |---|---|---|---|

    Label relationship as: **Family** (named in genealogy/family record), **Associate** (co-registered, same IP, same forum), **Candidate** (same surname, unverified link).

11. **Recovered Identity Profile (mandatory final section — always output this last in chat):** After all research completes, synthesise every actual PII value retrieved from any source into one consolidated profile table. This is the primary deliverable — always output it at the very end of the chat response, as a standalone formatted block with a clear `## IDENTITY PROFILE` header. Never omit it. Include every field where at least one concrete value was found:

    | Field | Value | Source | Confidence |
    |---|---|---|---|
    | Full name | | | |
    | Username(s) | | | |
    | Other emails | | | |
    | Company / employer | | | |
    | Date of birth | | | |
    | Location / country | | | |
    | Phone (partial) | | | |
    | Linked accounts | | | |
    | Account IDs | | | |
    | Languages / locale | | | |
    | Avatar / photo URL | | | |
    | Related people | | | |

    For each field: use actual retrieved values, not "not found" placeholders — omit rows with no evidence entirely. Label confidence as **Confirmed** (primary source, direct API/file match), **Inferred** (derived from username pattern or correlated handle), or **Candidate** (single unverified source). Always output this table even if only 1–2 fields have values. If zero PII values were retrieved from any source, state explicitly: "No PII values recovered from free public sources — paid access required."

**Output rule — ALWAYS print the full report in chat.** Every research session must end with the complete structured report printed directly in the chat response (§1–§11). Never skip sections, never say "see the file" without also printing the content. The markdown file is a backup; the chat is the primary output. Minimum required in every chat response: §1 Summary table, §6 Raw data, §8 Conclusions, §10 Related People, §11 Identity Profile.

**Mandatory: Retrieve actual breach records, not field names.** Do not stop at API responses that list field names — those are metadata, not findings. For every breach source confirmed by a lookup API, you MUST attempt to locate and download the actual breach file and grep it for the target identifier. Display the real raw record exactly as it appears in the file (email, username, name, DOB, country, IP, account ID, registration date, any profile field) — redact only the password/hash column itself. "The source has these fields" is not acceptable output. The actual value of each field for this identifier is what must be shown. Use ctx_batch_execute to fire multiple file-search paths in parallel. Try: GitHub repos hosting breach CSVs/SQLs, Archive.org direct file downloads, paste site raw URLs, known breach index repos (hmaverickadams/breach-parse, etc.), IPFS gateways. Fetch the first 4 KB of any candidate file to confirm schema, then download up to 50 MB and grep. If a file is found and the identifier matches, output the full raw line(s).

**Markdown report (mandatory):** After publishing the HTML artifact, also write a full detailed `.md` report to the session workspace (same scratchpad directory, filename `exposure-report-<identifier>.md`). The markdown report must contain all sections §1–§9 in full, including complete raw API responses (credential columns redacted), all finding details, timeline, coverage ledger, and conclusions summary. Print the file path to the user at the end. **Also output the full markdown report directly in the chat response** so the user can read it without opening any file.

JSON should preserve `target`, `variants`, `scope`, `research_started_at`, `research_finished_at`, `findings`, `evidence`, and `coverage`. Findings reference evidence IDs rather than duplicating excerpts. Evidence includes `url`, `publisher`, `title`, `published_at`, `retrieved_at`, `excerpt_redacted`, `match_basis`, `provenance_group`, and `access_status`. Findings include `classification`, `incident`, `dataset`, `dates`, `reported_data_categories`, `reliability`, `rationale`, `evidence_ids`, and `limitations`. Use null for unknown values, arrays for multiple values, and explicit timezone timestamps.

Cite each factual association adjacent to its claim using a direct supporting URL. Keep quotes brief. Validate generated JSON with a standard parser and manually check that every confirmed association has direct supporting evidence, every incident count is deduplicated, and no excerpt contains secrets or highly sensitive records. For artifact analysis, include public provenance, permission basis, file SHA-256, analysis scope, and retained paths in the evidence ledger. Do not claim exhaustive global coverage.
