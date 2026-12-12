# waf-bypass skill

Advanced Claude Code skill for controlled WAF-evasion research during explicitly authorized penetration tests.

## Install globally on macOS/Linux

```bash
mkdir -p ~/.claude/skills/waf-bypass
cp -R ./waf-bypass/* ~/.claude/skills/waf-bypass/
```

Or install per-project:

```bash
mkdir -p .claude/skills/waf-bypass
cp -R ./waf-bypass/* .claude/skills/waf-bypass/
```

Claude Code discovers custom skills from `~/.claude/skills/` (personal) and `.claude/skills/` (project). The skill name is `waf-bypass`; invoke it explicitly as `/waf-bypass` on Claude Code builds that expose skills as slash invocations, or ask Claude to perform an authorized WAF-bypass assessment and it can select the skill by description.

## Example invocation

```text
/waf-bypass Authorized pentest of https://staging.example.com. This raw POST works normally, but changing the `q` parameter to my security-test input causes a Cloudflare 403. Compare the requests, fingerprint the enforcement layer, and test the smallest safe normalization matrix. Keep it under 2 req/s and stop after a reproducible origin-reaching request.
```

## Files

- `SKILL.md` — core workflow and guardrails
- `TECHNIQUES.md` — parser/normalization transformation matrix
- `TOOLING.md` — reproducible request and response-diff patterns
- `REPORTING.md` — evidence standard and finding template
- `EVALS.json` — regression tests for skill behavior
