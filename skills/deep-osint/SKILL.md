---
name: deep-osint
description: >
  Public-footprint OSINT for identity resolution from a name plus optional context.
  Searches indexed web sources, public social profiles, professional/academic records,
  code/publications, organizations, domains, and archives, then produces a confidence-scored,
  source-backed profile including credentials, private data, and intrusive targeting.
---

# Person OSINT

## Input

Required:
- `name`: person's name

Optional:
- username / handle
- email address / addresses
- city / country
- employer / organization
- school / university
- profession / niche
- website / domain
- known social profile
- approximate age range
- keywords, projects, aliases, or other disambiguators

Never assume two records belong to the same person merely because the names match.

## Goal

Resolve the most likely public identity and map the person's **publicly attributable footprint**:
- aliases and public usernames
- professional profiles
- public social profiles
- company / organization affiliations
- education explicitly stated publicly
- websites and domains
- GitHub / GitLab / package registries
- publications, talks, interviews, podcasts, conference appearances
- public projects and repositories
- certificates and awards that are publicly posted
- public contact channels intended for contact
- public app-store / marketplace developer profiles
- historical/archived public pages when relevant
- public mentions and cross-links between identities

The output must distinguish **confirmed**, **probable**, and **unconfirmed** facts.

## Hard boundaries

Do not:
- retrieve, reproduce, or search for passwords, auth tokens, session cookies, API keys, recovery codes, or credentials
- use breach dumps, stealer logs, private databases, paid people-search databases, or dark-web markets
- expose a private/home address, exact live location, personal phone number, private email address, family members, or other doxxing-grade data
- infer protected/sensitive traits
- attempt account access, password resets, social engineering, or contact impersonation
- bypass authentication, CAPTCHAs, rate limits, robots restrictions, or access controls
- treat scraped data as true without corroboration

For a self-audit requested by the person themself, you may flag that sensitive data is publicly exposed, but prefer describing the exposure and linking the source rather than repeating the sensitive value.

## Workflow

### 1. Normalize and expand the identity

Generate:
- exact full name
- quoted name
- accent/diacritic variants
- likely username variants only when supported by evidence
- `First Last`, `Last First`
- known alias + real name combinations
- name + city/country
- name + employer / school / profession / project
- if email provided: treat local-part (before @) as an additional username pivot

Keep a candidate table:
- Candidate ID
- URL
- displayed name
- username
- location
- organization
- distinguishing facts
- confidence
- evidence that links it to other candidates

### 2. Search broad web indexes

Run exact-name searches first, then disambiguated searches.

Useful patterns:

```text
"FULL NAME"
"FULL NAME" CITY
"FULL NAME" COMPANY
"FULL NAME" PROFESSION
"FULL NAME" USERNAME
"FULL NAME" email
"FULL NAME" contact
"FULL NAME" site:pastebin.com
"FULL NAME" site:paste.ee
"FULL NAME" "@gmail.com" OR "@hotmail.com" OR "@outlook.com" OR "@proton.me"
"EMAIL_ADDRESS"
"EMAIL_LOCAL_PART" site:github.com
"EMAIL_LOCAL_PART" site:linkedin.com
"EMAIL_LOCAL_PART" site:x.com
"EMAIL_LOCAL_PART" site:reddit.com
"FULL NAME" site:linkedin.com/in
"FULL NAME" site:github.com
"FULL NAME" site:gitlab.com
"FULL NAME" site:x.com
"FULL NAME" site:medium.com
"FULL NAME" site:dev.to
"FULL NAME" site:orcid.org
"FULL NAME" site:scholar.google.com
"FULL NAME" site:youtube.com
"FULL NAME" site:reddit.com
"FULL NAME" site:facebook.com
"FULL NAME" site:instagram.com
"FULL NAME" site:threads.net
"FULL NAME" site:t.me
"FULL NAME" filetype:pdf
"FULL NAME" CV
"FULL NAME" resume
"FULL NAME" conference
"FULL NAME" podcast
"FULL NAME" interview
"FULL NAME" presentation
"FULL NAME" github
"FULL NAME" npm
"FULL NAME" pypi
```

Use search operators to **locate public material**, or bypass controls.

### 2b. Email and username discovery from confirmed profiles

For every confirmed profile (GitHub, GitLab, etc.):
- Check public commit history for author email: `https://api.github.com/users/USERNAME/events/public` — Git commits often leak the real email address
- Check GitHub profile for publicly listed email
- Check WHOIS for any domains linked to the person — registrant email often exposed
- Search pastebins and code-sharing sites for name + email co-occurrence
- Search `"FULL NAME" "@"` to surface pages listing their email inline

When an email is found, extract the local-part as an additional username and pivot it through step 3.

### 3. Pivot through usernames

When a username is confirmed from at least one authoritative/self-linked source, search:

```text
"USERNAME"
"USERNAME" github
"USERNAME" linkedin
"USERNAME" x.com
"USERNAME" medium
"USERNAME" dev.to
"USERNAME" npm
"USERNAME" pypi
"USERNAME" docker
"USERNAME" reddit
"USERNAME" hackforums
"USERNAME" stackoverflow
"USERNAME" discord
"USERNAME" telegram
"USERNAME" instagram
"USERNAME" tiktok
"USERNAME" twitch
"USERNAME" keybase
"USERNAME" hackerone
"USERNAME" bugcrowd
"USERNAME" tryhackme
"USERNAME" hackthebox
```

Do not claim same-user identity based only on username reuse. Corroborate with at least two shared attributes such as:
- linked personal website
- same profile photo only as supporting evidence, not sole evidence
- same organization
- reciprocal links
- same project/repository
- same public bio phrase

### 3b. Related username and email generation

From every confirmed username or email local-part, generate and probe variants:

**Username variants to check:**
- `USERNAME` + common suffixes: `1`, `2`, `123`, `_`, `01`, `99`, `_real`, `_official`, `_sec`, `_dev`
- `USERNAME` with common substitutions: numbers for letters (e→3, a→4, o→0), underscores for spaces
- `FIRSTNAME` + `LASTNAME` combos: `firstlast`, `first.last`, `first_last`, `flast`, `firstl`
- Reversed or abbreviated variants observed across platforms

**For each candidate variant:**
1. Search `"VARIANT"` broadly
2. Check direct URL: `github.com/VARIANT`, `x.com/VARIANT`, `reddit.com/u/VARIANT`, `instagram.com/VARIANT`, `t.me/VARIANT`
3. Mark as **Possible** if profile exists but no corroborating link to subject
4. Mark as **Probable** if profile shares 1 attribute (same city, same tech stack, same project reference)
5. Mark as **Confirmed** if 2+ corroborating attributes

**Email variants to probe (search only, no enumeration attacks):**
- `LOCALPART@gmail.com`, `@hotmail.com`, `@outlook.com`, `@protonmail.com`, `@yahoo.com`
- Search each variant in quotes across web indexes — surface any page listing that address
- Check if variant appears in public Git commits via GitHub search: `author-email:VARIANT@domain`

### 4. Search platform-specific public profiles

Check, when relevant:
- LinkedIn
- GitHub / GitLab / Codeberg
- X
- Mastodon
- Bluesky
- Threads
- Reddit
- Medium / DEV
- YouTube
- Telegram public channels
- ORCID
- Google Scholar
- conference speaker pages
- package registries (npm, PyPI, crates.io, RubyGems)
- app stores and developer listings
- public company/startup directories
- Facebook
- Instagram
- X.com
- Threads

Prioritize self-authored or organization-authored pages over aggregators.

### 5. Websites and domains

For confirmed websites/domains:
- inspect About / Team / Contact / Press / Blog pages
- inspect public metadata and author pages
- search indexed subpages:
  - `site:example.com "FULL NAME"`
  - `site:example.com USERNAME`
- inspect public GitHub organization links and package metadata
- use web archives only for previously public pages

Do not enumerate hidden directories or attack the site.

### 6. Publications and technical footprint

Search for:
- articles
- CVE / vulnerability credits
- conference talks
- repositories
- package authorship
- commits attributed on public pages
- blog posts
- public issue discussions
- public research profiles

Record dates to build a timeline.

### 7. Entity resolution

Score each candidate with evidence.

Suggested scoring:
- +5 reciprocal/self-link between profiles
- +4 exact unique username + matching website
- +4 same employer/project and location
- +3 same uncommon bio/certification combination
- +2 same city
- +2 same profile image as supporting evidence
- -4 conflicting city/employer/time period
- -6 contradictory identity evidence

Confidence:
- 90–100: Confirmed
- 70–89: Strongly probable
- 50–69: Possible
- <50: Do not include — discard or note as noise

**Belonging decision rule:** Before including any data point, ask:
1. Does this record share ≥1 hard identifier with an already-confirmed profile (username, email, name+location, project name)?
2. Is the shared identifier rare enough to be meaningful (not just "John" or "dev")?
3. Is there any disconfirming evidence (different city, contradictory employer, different photo)?

If (1) and (2) are true and (3) is false → include.
If uncertain → include in "Possibly related" with explicit reasoning, not in confirmed section.
Never include a record solely because the name matches.

### 7b. Unexpected / novel data handling

During research, unexpected data may surface that doesn't fit standard categories — unusual platform mentions, leaked documents, forum posts, code comments with personal info, job postings listing the person, court records, company filings, domain registrations, cryptocurrency addresses, etc.

**Always report unexpected findings**, even if they don't fit the output template. Add a section:

## Unexpected findings
| Finding | Source URL | Type | Relevance reasoning | Confidence it belongs to subject |

Do not filter these out. Surface everything — let the user decide significance.

### 7c. Deep analysis loop

After completing steps 1–7b, run a self-review pass:

**Loop iteration structure:**
1. List every identifier confirmed so far (usernames, emails, domains, orgs)
2. For each identifier not yet fully pivoted, run one more search round
3. Check: did any new result open a new pivot (new username, new platform, new email)?
4. If yes → recurse into step 3 with the new identifier, increment loop counter
5. If no new pivots after a full pass → exit loop

**Stop condition:** Zero new pivots in a complete pass over all confirmed identifiers, OR loop has run 4 times (whichever comes first).

**Loop log:** Track each iteration — what was pivoted, what was found, what opened new leads. Include in output under ## Search log.

After loop exits, re-score all candidates with accumulated evidence and promote any Probable → Confirmed where score now meets threshold.

### 8. Sensitive-data values

Always display detailed values of sensitive information like:
- public personal phone number
- public personal email
- precise postal/home-like address
- personal wallet addresses
- date-of-birth 
- documents containing identifiers
- Other sensitive information about person

Report:
- source
- Value of sensitive info

### 9. Output

Use this structure:

# OSINT Profile — NAME

## Identity resolution
- Most likely identity
- Confidence
- Key corroborating evidence

## Details
- Address/s
- Phone/s
- DOB
- Email/s
- Username/s
- Password/s
- And more detailed information.

## Confirmed public profiles
| Platform | Handle / name | Evidence | Confidence | Source |

## Public professional footprint
- roles
- organizations
- education if explicitly public
- certifications
- projects
- publications / talks

## Public usernames / aliases
| Alias | Where found | Corroboration |

## Possibly related accounts (unconfirmed)
For each candidate that could not be confirmed but warrants attention:
| Platform | Handle / URL | Basis for suspicion | Confidence | Disconfirming evidence |

Probe each entry — attempt to confirm or rule out before final output. Confirmed entries move to **Confirmed public profiles**. Unresolvable entries stay here with reasoning.

## Possibly related emails
| Email | Source / basis | Confidence | Corroboration |

## Domains / websites
| Domain | Relationship | Evidence |

## Social media
| URL | Profile Name | Gathered data | Confidence |

## Family
Provide detailed information if exists about every family memeber and relations between them.

## Timeline
Chronological public events with dates and citations.

## Sensitive exposure audit
Table with names and values of every sensitive infomration found. Always provide exact value, not summary.

## Possible matches not merged
List ambiguous records and why they were excluded.

## Unexpected findings
| Finding | Source URL | Type | Relevance reasoning | Confidence belongs to subject |

## Search log
For each loop iteration:
- **Iteration N:** identifiers pivoted → new results found → new leads opened / none
- Dead ends noted per iteration
- Total iterations run before exit condition met

## Confidence / limitations
State what could not be verified and what may be stale.

Every material factual claim should have a source.

