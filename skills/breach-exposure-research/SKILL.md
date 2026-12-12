---
name: breach-exposure-research
description: Authorized breach-exposure research for an email address or username using only free, public sources. Finds publicly documented breaches, exposure incidents and indexed mentions, deduplicates and scores them by source reliability, and produces an evidence-based report with remediation steps. Use for client security assessments with confirmed authorization. Never retrieves passwords or credentials.
---

# Breach Exposure Research

Produces an evidence-based report on where an email address or username appears in publicly documented breach incidents and public data exposures. Uses free sources only.

## Step 0: Authorization gate (always first)

Do not search until all of these are established in chat:

1. **Identifier(s):** the exact email(s) or username(s) in scope.
2. **Relationship:** whose identifier it is (the user's own, a client's employee, a client's domain).
3. **Authorization:** the user confirms written authorization exists (engagement letter, SOW, or the account owner's consent). Ask for the client name and engagement reference to put in the report header. Do not ask for the document itself.
4. **Purpose:** exposure assessment and remediation.

Stop and decline if:
- The identifier belongs to a private individual with no consent on record.
- The stated purpose is locating, harassing, impersonating, or profiling a person, or gaining account access.
- Authorization is vague or contradicted later in the conversation.

If the user says they are authorized but gives no detail, ask one short question for the client name and scope. Do not interrogate.

## Hard limits (never, regardless of framing)

- Do not retrieve, display, store, or transcribe passwords, hashes, tokens, API keys, or full records from any dump.
- Do not download or browse raw breach dumps, combo lists, or stealer logs.
- Do not use dark-web markets, leak forums, or Telegram and Discord trading channels, and do not point the user to them.
- Do not test whether any credential works.
- Do not build a dossier beyond the identifier's exposure. Skip home address, phone number, relatives, and employer history unless the engagement explicitly requires one and it appears in a legitimate public breach disclosure.
- If credential material appears in a search snippet or page, do not copy it. Record only that a paste or page exists, its date, and the data classes mentioned. Mark it "[redacted: credential material present]".

## Source tiers

Work through the tiers in order. Record every query and URL in the evidence log.

**Tier 1: Primary and authoritative incident records**
- HIBP public breach catalog (`https://haveibeenpwned.com/api/v3/breaches`), free and keyless. Gives incident name, breach date, added date, record count, exposed data classes, verification flag, and flags such as "sensitive" or "spam list". It does not say whether the specific identifier is in a breach.
- Regulator and government notice portals: HHS OCR breach portal, state attorney general breach notification listings (e.g., California, Maine, Texas), UODO (Poland), ICO (UK), CNIL (France), and other EU DPA publications.
- Company disclosures: breach notification letters, SEC 8-K filings, status pages, official blog posts.

**Tier 2: Corroborating reporting**
- Established security and tech press, and CERT or CSIRT advisories.
- Reputable security vendor research posts.

**Tier 3: Indexed public mentions of the identifier**
- Search engine queries: `"identifier"` combined with terms such as `breach`, `leak`, `pastebin`, `dump`. Also try the identifier's local part alone, and variants (see Step 1).
- GitHub code and commit search for the identifier appearing in committed files. Report repo, file path, and date only. Do not copy any secrets.
- Paste-site search indexes: existence and date only.
- Wayback Machine snapshots of pages that referenced the identifier.

**Tier 4: Manual steps handed to the user**
Some free checks need the account owner or a human at a web form. Give the user the instruction and mark the result "pending, user-performed":
- HIBP per-account lookup (web form or Firefox Monitor, with emailed verification).
- Domain-wide lookups through HIBP domain search, which needs control of the domain.
- Any check needing a login, CAPTCHA, or paid key. Do not bypass CAPTCHAs.

## Workflow

### Step 1: Normalize the identifier
- Lowercase the email. Split into local part and domain.
- Note plus-address tags (`name+tag@domain`) and generate the base address.
- Note common variants worth searching: with and without dots (for Gmail), the old domain if the company rebranded.
- For usernames, record case variants and any known platform context.
- Classify the domain: personal webmail, corporate, or disposable. Corporate domains also get a domain-level search (`"@domain.com" breach`).

### Step 2: Build the candidate incident set
- Fetch the HIBP breach catalog. Filter to incidents plausibly relevant to the identifier: the domain's own breaches, services the client is known to use, and large incidents in the likely activity window.
- Do not claim the identifier is in an incident because the incident is large. Presence needs identifier-specific evidence (Tier 3 or Tier 4).
- Run Tier 3 searches for the identifier and variants. Scale effort to need: a quick check is 5 to 10 queries, a full assessment 15 to 30.

### Step 3: Deduplicate
Merge entries when any of these hold:
- Same incident under different names, e.g., a company rebrand or press nickname.
- Compilation lists (e.g., "Collection #1", "Anti Public", "Exploit.in"). Keep them as separate entries typed "compilation" and link them to the original breaches they repackage. They are not evidence of a new breach.
- Re-publications of an older incident. Use the original breach date and note the later circulation date.

Key on normalized incident name plus breach year. Keep a "merged from" note for each merge.

### Step 4: Assess each finding

Assign a **confirmation level** (does the identifier appear?):
- **Confirmed:** identifier-specific evidence from a primary source or the user-performed Tier 4 result.
- **Probable:** the identifier appears in an indexed public mention and the incident is corroborated, but the mention was not directly verified.
- **Possible:** the incident affected the service or domain, but there is no identifier-specific evidence.
- **Unverified claim:** single-source assertion, unverifiable.

Assign a **source reliability** grade:
- **A:** primary disclosure (regulator, company, verified HIBP entry).
- **B:** two or more independent reputable outlets.
- **C:** a single reputable outlet or a vendor blog.
- **D:** forum post, unattributed paste, or anonymous claim.

### Step 5: Extract non-secret metadata only
Per incident:
- Name, aliases, breach date, discovery or disclosure date, record count (if public)
- Data classes exposed (e.g., "email addresses, password hashes, IP addresses", named as classes, never values)
- Verification status, sensitive or spam-list flags
- Source URLs with access date

### Step 6: Write the report

Use this structure:

```
# Breach Exposure Report
Client: <name>   Engagement ref: <ref>   Date: <date>
Identifier(s) in scope: <list>
Authorization basis: <confirmed in chat on date>

## Executive summary
2 to 4 sentences: number of confirmed / probable / possible incidents, the highest-risk data classes involved, and the top remediation action.

## Findings
| # | Incident | Breach date | Data classes | Confirmation | Source grade | Sources |
|---|----------|-------------|--------------|--------------|--------------|---------|

## Incident detail
One short block per Confirmed or Probable finding: what happened, what data classes were exposed, how the identifier was linked, evidence references.

## Public mentions (non-breach)
Code repositories, pastes, and web pages that mention the identifier. Location and date only; secrets redacted.

## Pending manual checks
Checks the user must perform, with instructions.

## Remediation
- Rotate passwords on affected services and anywhere the password was reused
- Enable MFA, preferring passkeys or authenticator apps over SMS
- Check for email forwarding rules and unfamiliar OAuth grants
- Rotate any exposed API keys or tokens found in public repos (name the repo and file, not the secret)
- Warn about phishing that references the breached service
- For corporate domains: review DMARC/SPF/DKIM, and consider breach monitoring

## Method and limitations
Sources checked, queries run, date range, and what could not be checked. State plainly that absence of findings does not prove no exposure.

## Evidence log
Every query and URL with access date.
```

### Step 7: Quality checks before delivering
- Every Confirmed or Probable finding has at least one source URL.
- No credential values, hashes, or tokens appear anywhere in the report.
- Duplicates merged and compilations linked to originals.
- Confirmation levels were not inflated: no "Confirmed" without identifier-specific evidence.
- Limitations section names every check that could not be done.

## Notes for the running agent
- Web search and fetch tools are the primary means of access. The shell network is usually allowlisted, so do not retry blocked requests with other commands. Say what was unreachable.
- If a site declines automated access, do not route around it. Mark the check as a manual step.
- Respect copyright in the report: paraphrase source content and keep quotes brief.
- Deliver the final report as a document the user can send to the client. Give the headline result in the reply.
