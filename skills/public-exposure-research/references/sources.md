# Source families and search patterns

Use this reference for discovery, not as a guarantee that a service remains free or available. Verify current official documentation before invoking any endpoint. Do not guess endpoint paths or substitute scraping for a paid API.

## Source families

- **Primary disclosures:** Organization security notices, public incident reports, regulator notices, CERT advisories, and court/public agency summaries. These establish incident facts; most do not establish individual membership.
- **Public breach catalogs:** Have I Been Pwned public breach descriptions can establish incident context. Its identifier-search API may require payment; exclude paid endpoints. Do not assume a public catalog supports free email queries.
- **Documented free lookups:** Investigate services such as XposedOrNot only after checking current official documentation, permitted use, returned fields, limits, and free-access availability. Use only minimal identifier-to-incident metadata. Do not expose identifiers in generated tool logs beyond what the task needs.
- **Search engines:** Available free web search and ordinary public search pages. Search quoted exact identifiers before relaxed variants. Engines may ignore punctuation or quotes; verify the literal contextual match.
- **Public repositories:** Public GitHub/GitLab web results, issue discussions, security advisories, and public commit context. An author/contact email or security advisory mention is usually a public appearance, not evidence of exposure. Do not harvest repositories for secrets or validate discovered credentials.
- **Lawful public datasets and research archives:** Government open-data portals, research repositories, and publisher-maintained datasets. Start with metadata, schema, versions, license/permission, and incident documentation. Browse or download legitimately published non-sensitive raw data or sanitized samples when needed, following the entrypoint's dataset-verification controls. A catalog listing, filename, or sample description does not prove identifier membership. Avoid collections of stolen personal records even if indexed publicly.
- **News and research:** Reputable incident reporting, academic studies, and security research with traceable primary references. Distinguish reported allegations from verified facts and track syndication.
- **Public dark-web references and listing metadata:** Indexed hidden-service pages, publicly observable sources, lawful threat-intelligence mirrors, public forum references, paste-site metadata, and public market-listing descriptions. Apply the entrypoint's monitoring limits. Record non-secret titles, timestamps, advertised dataset names, aliases, actor handles, and safe source URLs. Treat seller statements as unverified claims; mirror repetition is not independent corroboration. No transactions, seller contact, credential retrieval, restricted access, or sensitive sample collection.
- **Historical pages:** Internet Archive snapshots or equivalent public archives of safe source pages. A snapshot proves what the captured page showed at that time; it does not prove when an exposure began or that an account remains compromised. Archives may be unavailable, excluded, or incomplete.
- **Platform-specific public appearances:** Profiles, posts, organization contact pages, and publications relevant to the supplied handle. Scope matches to the platform; never infer a universal identity from a common username.

## Query funnel

Substitute an escaped identifier, not raw executable text. Examples are discovery patterns, not mandatory exhaustive queries:

```text
"identifier@example.com"
"identifier@example.com" breach
"identifier@example.com" "data exposure"
"identifier@example.com" incident
"username" breach
"username" "dataset" "known-platform"
site:github.com "identifier@example.com"
"incident-name" "official statement"
"organization" "incident-year" "data breach"
```

For a username, first establish platform context using user-provided links or public exact-handle matches. Treat collisions as separate leads. Broaden spelling or case only when exact searches are sparse and label all variants. For domains and evidenced related identifiers, use exact mentions with public incident, forum-reference, or listing-metadata terms. Do not generate queries seeking passwords, dump downloads, torrents, credential combinations, purchases, or seller contact. Public market-listing metadata discovery is permitted within the monitoring limits.

## Leak file discovery queries

Run these in parallel with identifier lookup queries. Substitute `{incident}` with the known breach name or organization.

### GitHub / GitLab
```text
site:github.com "{incident}" filetype:txt OR filetype:csv breach
site:github.com "{incident}" "email" "username" dump
site:github.com "{incident}-breach" OR "{incident}_leak"
site:github.com "breachcompilation" OR "breach-compilation" "{incident}"
```
Also search GitHub directly: `https://github.com/search?q={incident}+breach&type=repositories`

Notable public breach-index repositories to check by name (verify current availability):
- `hmaverickadams/breach-parse` — breach compilation parser with sample index
- `exploit-db/ghdb-googlehacking-database` — may reference public file locations
- Repos tagged `data-breach`, `breach-data`, or `osint-tool` that index public datasets

### Internet Archive
```text
site:archive.org "{incident}" filetype:txt OR filetype:gz
"archive.org/details" "{incident}" breach
```
Direct search: `https://archive.org/search?query={incident}+breach`  
For known upload IDs: `https://archive.org/download/{identifier}/` lists directory contents without downloading.

### Paste sites (content search)
```text
site:pastebin.com "{identifier@example.com}"
site:paste.ee "{identifier@example.com}"
site:pastes.io "{identifier@example.com}"
site:rentry.co "{incident}" email
"{identifier@example.com}" pastebin OR paste
```
Fetch accessible paste bodies via their raw URL (e.g. `pastebin.com/raw/{id}`) and grep in-sandbox. Cap at 500 KB per paste.

### Free-tier breach lookup surfaces
Check these without a paid subscription:
- `https://breachdirectory.org/` — free identifier lookup, shows field types
- `https://leakcheck.io/api/public?check={email}` — free public API, source names only
- `https://intelx.io/?s={email}` — free tier shows result count and dataset names
- `https://weakpass.com/` — wordlist corpus; check if target domain or username appears in public wordlists
- `https://xposedornot.com/api/v1/breach-analytics?Email={email}` — free, returns breach names

### File hosting / public CDNs
When a forum post references a direct file link, check if it resolves to a public endpoint without authentication:
- Verify `Content-Type` and size with a HEAD request before downloading.
- IPFS gateways: `https://ipfs.io/ipfs/{CID}` — publicly accessible if pinned.
- Do not follow `.onion` links; report as "Tor hidden service — not searched."

### Hacking / leak forums (indexed and archived)
Many breach posts and dataset samples are indexed by search engines or mirrored on public archives. Search these surfaces — do not register or log in.

**Search queries:**
```text
site:raidforums.com "{incident}" OR "{identifier}"          # may still be indexed pre-seizure
site:breachforums.st "{incident}" OR "{identifier}"
site:exposed.vc "{incident}" OR "{identifier}"
site:leakbase.io "{incident}"
"{incident}" site:forum.raidforums.com
"{identifier@example.com}" forum breach leaked
"{incident}" "download" "mega" OR "anonfiles" OR "gofile" breach forum
```

**Archive mirrors — preferred when live forum is down or seized:**
```text
site:archive.org "raidforums.com" "{incident}"
site:archive.ph "breachforums" "{incident}"
"archive.ph" OR "archive.is" "{incident}" forum thread
```
Direct archive search: `https://archive.org/search?query={incident}+raidforums`  
archive.ph cached threads: `https://archive.ph/{forum-thread-url}`

**Notable indexed forum surfaces:**
- RaidForums was seized April 2022; Google still indexes pre-seizure pages. Use `site:raidforums.com` to surface cached thread titles and post excerpts.
- BreachForums (breachforums.st and prior domains): indexed by Google; search for dataset titles, file hashes, and actor handles.
- Exposed.vc (successor forum post-RaidForums seizure): indexed; search by incident name.
- Nulled.to, Cracked.to (general cracking forums): may host breach threads and sample pastes.

**What to record from forum posts (non-sensitive only):**
Thread title, post date, actor handle, advertised dataset name, reported record count, stated data fields, any public file hash (MD5/SHA posted as an integrity check), and safe source URL. Treat all actor-stated field lists and record counts as unverified claims. Never record download links that point to credential dumps, and do not follow magnet links or torrent files.

## Evidence traps

- A search snippet can combine unrelated page sections or reflect a stale page.
- A page listing an identifier beside many breach names may describe general coverage, not membership.
- A repository containing an email may be ordinary attribution or a synthetic test fixture.
- A recycled username may refer to different people or different periods.
- “Records exposed” may be an estimate, duplicated records, or a seller claim.
- A newer publication date does not make its underlying evidence newer.
- Multiple aggregators repeating one report provide one provenance chain.
- Domain-wide compromise does not prove every address at that domain was included.
- A source documenting password, token, financial, or private-message fields is not permission to retrieve the file and redact it afterward. Choose metadata or a separately published sanitized artifact. File hashes support integrity; password hashes remain excluded credentials.
