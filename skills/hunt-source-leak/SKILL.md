---
name: hunt-source-leak
description: >
  Render breach/leak listings (sold data-set adverts: mailbox exfil, database dumps,
  container sets) into a fixed Markdown template with strict anti-hallucination
  validation. Use when the user drops raw listing notes plus a sample format, or says
  "make the ad", "render the listing", "format the leak post". Output is a ready-to-post
  Markdown block; optional styled HTML/colored variant on request.
sources: rendered_output_sample, hand_written_rules
---

# HUNT-SOURCE-LEAK — Leak Listing Renderer

Take `notes.txt` (raw facts: target, volume, account counts, log sizes, secrets, session/qtox IDs) plus an optional sample render, and emit the listing in the exact template below. Never add facts the notes do not contain.

**Fixed output shape:**

````markdownn
<div align="center">

# ORG NAME IN ALL CAPS
**SUBTITLE · SECTOR · ACCOUNT COUNT**

▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬

**VOLUME**
- ■ <claims, one per line>

**INFRASTRUCTURE AND CREDENTIAL MATERIAL**
- ■ <artifacts, one per line>

**FORMAT** — <format description>

## PRICE: <price or DM>

*Samples on DM*

▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬

</div>

**SESSION**
````
<session value>
```

**QTOX**
```
<qtox value>
```

---

<div align="right"><sub>Need a **middleman**? Try out our [Escrow App](https://escrow.raidforums.im)!</sub></div>
```

## Formatting rules

- Title block — org name ALL CAPS at `#` level. Subtitle is the bold line directly beneath, parts joined by `·`. Divider is `▬` U+25AC ×20, exactly.
- Section headers — `**VOLUME**`, `**INFRASTRUCTURE AND CREDENTIAL MATERIAL**`, `**FORMAT**`, `**PRICE**`, `**SESSION**`, `**QTOX**`. Bold, no `#` except the centered `## PRICE:` line.
- Bullets — leading `- ■` (U+25A0). One space after the glyph, one after the dash.
- Numbers — keep source units (GB, MB, KB, TB). Keep `~` for approximations. Round the way the source rounds; do not re-round.
- Dividers — `▬` ×20. No other divider character.
- SESSION and QTOX — always fenced in code blocks, even when they look like plain hex. Preserve the original grouping and spacing byte-for-byte.
- No emojis, no color spans in the Markdown variant.
- Styled variant (only if the user asks) — swap section headers and dividers for inline `<span style="color:#5ec269;font-weight:bold">…</span>`. Everything else identical.
- Links — escrow link only, footer only.
- Opening prose — at most 3 sentences, lead with the strongest claim, and only when a free-form paragraph is used at all.
- Preserve source spelling of org and service names (`SENAFRONT`, `Zimbra`, `zmprov`).

## Validation (run before returning)

- [ ] Every numeric value appears verbatim in an input file. A derived value (e.g. summed sizes) gets a `~` prefix plus `<!-- derived: ... -->`.
- [ ] SESSION and QTOX copied byte-for-byte; if absent, leave the placeholder and add `<!-- FILL: session/qtox not provided -->`.
- [ ] No org name from a single ambiguous token — require a domain, a folder name, or an explicit note.
- [ ] No invented sector. Signal `gov` alone yields `GOV`, not `GOV / MILITARY`.
- [ ] PRICE from notes or DM; never estimate.
- [ ] Conflicting inputs (e.g. two account counts) are both listed in a `<!-- conflict: … -->` comment; use the more specific provenance (manifest > chat note) without discarding the other.

Append the audit footer as an HTML comment so it does not render:

```html
<!--
missing fields: <comma list>
derived fields: <comma list>
conflicts: <comma list, or "none">
-->
```
## Example

Input `notes.txt`:

```
target: SENAFRONT (Panama border security / gendarmerie)
zimbra full mailbox exfil
7 containers: 179/48/38/34/31/26/24 GB
380 GB packed, ~8.9 TB unpacked
4128 tgz, 3786 unique accounts
```

Render:

```markdown
<div align="center">

# PANAMA NATIONAL BORDER SECURITY SERVICE
**FULL ZIMBRA MAILBOX EXFIL · GOV / MILITARY · 3,786 ACCOUNTS**

▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬

**VOLUME**
- ■ 380 GB packed / ~8.9 TB unpacked
- ■ 4,128 mailbox archives (.tgz), one per account
- ■ 3,786 unique accounts across 7 bulk containers (179 / 48 / 38 / 34 / 31 / 26 / 24 GB)

**INFRASTRUCTURE AND CREDENTIAL MATERIAL**
- ■ SMTP auth login log — 441 KB
- ■ zmprov provisioning history — 169 KB
- ■ secrets_root.b64, keystore.b64, localconfig.xml

**FORMAT** — tgz archives, unpacked tree, plaintext config and logs — whole or sliced by container

## PRICE: DM, SERIOUS BUYERS ONLY

*Samples on DM*

▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬▬

</div>

**SESSION**
```
05d2 e16f cfd3 a8ac 756d 1a7e a682 32dc 2865 df8a a45a 1f71 b8d8 7a89 79c9 32b9 63
```

**QTOX**
```
68E0 4A66 2100 4445 E5DA 2B3D 1F8E 678D 2D06 A700 2E35 89F5 A9B5 AD8C CAD2 C154 18E4 F459 3FE3
```

---

<div align="right"><sub>Need a **middleman**? Try out our [Escrow App](https://escrow.raidforums.im)!</sub></div>

<!--
missing fields: infrastructure detail
derived fields: none
conflicts: none
-->
```

Notes: sentence count in the opener, subtle org spelling, and unit handling must match the source. `441 KB` / `169 KB` came from the notes' log line, not estimated.
