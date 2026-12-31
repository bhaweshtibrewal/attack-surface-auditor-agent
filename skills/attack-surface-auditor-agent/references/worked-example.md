# Worked example (invented)

A 20-person software company plans a launch next week. It owns three hosts: the marketing site, the app and a docs
site. Every name and number below is invented.

## 1. Intake and scope

`scope.txt` lists `www.example.com`, `app.example.com` and `docs.example.com`. The founder confirms in writing: "We own
all three." Out of scope: the payment provider's hosted page (not ours).

## 2. Dry run

`python3 S/exposure_probe.py --scope scope.txt --extra repo-root-names.txt` prints the plan: 3 hosts, 31 requests each,
1.5 s apart. Nothing is sent.

## 3. Send

`python3 S/exposure_probe.py --scope scope.txt --extra repo-root-names.txt --send --i-own-these-hosts --out evidence.jsonl`

```text
CONTROL      200  www.example.com/3f9c...-not-a-real-page
SOFT-404     200  www.example.com/.env
EXPOSED      200  docs.example.com/.git/HEAD   ref: refs/heads/main
LOOKS-SOFT-404 200 app.example.com/backup.zip  <!doctype html>
CHALLENGED   403  app.example.com/db.sql
STOPPED          app.example.com
1 EXPOSED row(s). Confirm each by hand before reporting.
Not checked: app.example.com (challenged; stopped this host. List the rest as not checked.)
Checked 70 of 87 path(s) on 3 host(s).
1 path(s) gave a server error or a bot check: no answer, not a clean result.
```

## 4. Decide

- `docs/.git/HEAD` is EXPOSED. One more capped read shows the same first line. Severity Medium (the source code may be readable too; not fetched).
- `app/backup.zip` LOOKS-SOFT-404. A manual look shows the app's fallback page with the path echoed. Clean, noted.
- The app host was challenged after 12 paths. The founder allows the audit IP in the firewall for one hour; the
  re-run of the app host finds nothing more.
- Surfaces checklist: one public repo has an old `.env.example` with a real key in history. Severity High.

## 5. Report and hand-offs

Verdict: "Two things a stranger can read today: the docs site's git folder and an old key in one public repo's
history. Fix both before launch." The key goes to the Secrets Security Engineer Agent to rotate first. The git folder
rule goes to the Backend Hardening Engineer Agent. Severity sign-off goes to the Security Lead Agent.
