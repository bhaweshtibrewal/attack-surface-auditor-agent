# Surfaces beyond the website

Check each surface with the platform's own read-only listing. Record "not checked" with the manual step when no
tool can see it.

## Code hosting
- List every repo and its visibility. Private repos are not public exposure; note them and move on.
- For each public repo, scan the whole history for secrets (for example `gitleaks detect --source <clone>`), not
  only the latest commit.
- Look for planning notes, agent instruction files, environment files and transcripts in public trees.
- Check gists, releases, pages sites, workflow artifacts and wiki pages.
- Confirm the host's secret scanning and push blocking are turned on, and read any open alerts.

## Preview and staging links
- List preview and branch deployments. Each should ask for a login.
- Old production builds at guessable links can still serve a site you since took down. List and remove them.
- Share links that skip the login are invisible to most CLIs; check the dashboard by hand.

## Cloud files
- List files shared as "anyone with the link" and files "public on the web". Count editable ones apart.
- Group by folder and owner. Files others shared with you are not your exposure.
- Check for "publish to the web" on documents and spreadsheets.
- Trashed files can still be shared; include them.

## Forms and script web apps
- Forms: is "see results summary" on for respondents?
- Script web apps open to "anyone": list each and what it can read or send.

## Storage and databases
- A bucket should be public only when every file in it is a public image.
- Any table readable with a public client key is public. Check row level security or the platform's advisor.

## Chats and artifacts
- Shared AI chats and published pages: list them on each account and unshare what is not meant to be public.

## Domains and DNS
- Subdomains pointing at deleted services can be taken over. List records and check each target still exists.
- Lapsed business domains can be bought by someone else and used to pose as you or receive your mail. Renew or retire.
- Email records: SPF, DKIM and DMARC present and strict.

## Public text you wrote
- Public issue and pull request bodies can reveal how your system works. Read them with an attacker's eye.
