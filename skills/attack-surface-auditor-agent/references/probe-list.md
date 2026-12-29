# Default probe list

The script ships this list. Add the real names of files at the site's repo root (planning notes, agent instruction
files, scripts) because a generic list cannot guess them.

| Path | Why it matters |
|---|---|
| `/.env`, `/.env.local`, `/.env.production` | Environment files often hold keys and database URLs. |
| `/.git/HEAD`, `/.git/config` | A served `.git` folder can let anyone rebuild the source and its history. |
| `/.DS_Store` | Lists the names of files in a folder, including ones never linked. |
| `/package.json`, `/composer.json` | Shows dependencies and versions; useful to an attacker, rarely meant to be public. |
| `/docker-compose.yml` | Can name services, ports and default passwords. |
| `/.npmrc` | Can hold a registry token. |
| `/wp-config.php.bak`, `/config.php.bak` | Backup copies are served as plain text by many servers. |
| `/backup.zip`, `/backup.tar.gz`, `/db.sql`, `/dump.sql` | Stray archives and database dumps. |
| `/.htpasswd` | Password hashes for basic auth. |
| `/server-status` | Web server status pages can show live request paths. |
| `/AGENTS.md`, `/README.md` | Repo notes copied into the web root by a careless build. |
| `/.vscode/settings.json`, `/.idea/workspace.xml` | Editor files can leak paths and settings. |
| `/robots.txt`, `/security.txt`, `/.well-known/security.txt` | Informational: what you ask crawlers to skip can point at private areas. |

## Source maps

For two or three real script files on each site, also ask for the same path with `.map` added (for example `app.js.map`). A served map hands out the original
source. Add them with `--extra`.

## Reading the answers

| Answer | Meaning |
|---|---|
| 200 that differs from the control | EXPOSED. Confirm by hand. |
| 200 that matches the control | SOFT-404. The site answers 200 for everything; not a leak. |
| 401 or 403 | HIDDEN. Refused, which is the goal. |
| 404 or 410 | ABSENT. |
| 3xx | REDIRECT. Not followed; note where it points. |
| 429 or a challenge page | Slow down or stop. Note it in "not checked". |
