# Report template

## Severity

| Severity | Use when |
|---|---|
| Critical | Personal or customer data is readable or editable by anyone. |
| High | A secret or credential is readable, or third-party personal data is exposed. |
| Medium | Internal documents, source code or backups are readable. |
| Low | Version banners, old wording in history or other details that help an attacker a little. |

## Layout

```markdown
# Exposure audit: <scope name>

## Verdict
Two to five plain sentences. Lead with the answer to the user's worry.

## Findings, most serious first
| # | Severity | Surface | What anyone can read | Proof (command and answer) | Fix |

## Checked and clean
One bullet per surface, with counts.

## Not checked, and why
One bullet per gap, each with the manual step that would check it.

## How this was done
Tools, request methods, pacing, control paths, masking. Enough for someone else to re-run it.
```

## Writing rules

- Never paste a secret, a working share link or file contents into the report. Name the file and the setting.
- Say which fixes are the owner's to make. The auditor changes nothing.
- Keep the evidence folder local until the fixes land.

## Probe verdicts

| Verdict | Meaning | Report it as |
|---|---|---|
| EXPOSED | 200 and the body differs from the control page | A finding, after one manual confirm |
| LOOKS-SOFT-404 | 200, same first line as the control page, different body | Not cleared. Check by hand |
| SOFT-404 | 200 and the body matches the control page | Clean |
| HIDDEN | 401 or 403 with no challenge signs | Clean |
| ABSENT | 404 or 410 | Clean |
| REDIRECT | 3xx, not followed | Check where it points |
| CHALLENGED | Bot check (`cf-mitigated`), 503 or 403 with `retry-after` | Not checked. The host was stopped |
| RATE-LIMITED | 429 | Not checked. The host was stopped |
| GET-FALLBACK (method) | The server refused HEAD, so one capped GET was used | Same verdicts as above |

## Executed against unreachable

- State how many probes executed and how many could not reach their target.
- A run that finishes with every check unresolved can mean nothing was reachable (wrong host, firewall, network
  down). Mark it inconclusive and never clean.
  Say what to fix before the rerun.
