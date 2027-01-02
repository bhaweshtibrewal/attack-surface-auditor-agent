# Changelog

All notable changes to Attack Surface Auditor Agent are listed here. Versions follow semantic versioning.

## v0.4.7

Fixes to `exposure_probe.py`. Run it again on a site that answered every path with 403.

- Fixed: a site that refused every path with 401 or 403 ended as "0 EXPOSED" with exit code 0. A wall in front of the site answers like that too, so nothing was seen. The site is listed as not checked now and the run ends with exit code 3. The same holds for a site that refuses some paths and redirects all the others.
- The paths of such a site no longer count as checked in the "Checked 25 of 25" line.

## v0.4.6

- Fixed: a saved answer from `.crew/` won over an option that you typed in its short form. Typing the start of an option now counts the same as typing it in full.

## v0.4.5

Fixes to `exposure_probe.py`. Run it again on a site that answered every path with the same unusual code.

- Fixed: a short password in a first line with a long text in front of it was printed and written to the evidence file. Everything after the first `=` or `:` is hidden now, however long the text before it is.
- Fixed: a site that gave an answer such as 400 or 421 to every path ended as "0 EXPOSED" with exit code 0. Those paths are not counted as checked now and the run ends with exit code 3.
- Fixed: a server that says 200 to HEAD and then 404, 403 or a redirect to GET was listed as EXPOSED.
- Fixed: a server that refuses HEAD was said to miss all its security headers. A header that is sent twice was read only once.
- Fixed: an exposed binary file could send control characters to your terminal. On a terminal that does not know a letter the run crashed and the evidence was lost. The evidence is written first now.
- Fixed in `--extra`: a path that is in the built-in list too was asked and counted twice. `./notes.md`, a note behind ` # ` and a lone `%` led to a wrong address that looked absent. A whole web address is refused now.

## v0.4.4

- The public text no longer names specific AI tools: it says any AI assistant or agent.
- The checks on GitHub also run on Python 3.9, the Python that comes with a Mac.

## v0.4.3

- The page has a new title: "Attack Surface Auditor: see what your website gives away to strangers". What it runs in stands in the first line under it.
- New part "Make this agent better": how to report a wrong answer or change the text in the browser, without a terminal.
- `tools/check_repo.py` is the crew's current copy.

## v0.4.2

- Fixed: a run ended with exit 0 although some rows were LOOKS-SOFT-404, which the probe itself calls not cleared. It ends with exit 3 now. If a script of yours waits for exit 0, look at those rows by hand first.
- Fixed: `--out` replaced the evidence file of an earlier run. A file that holds something is refused now: give each run a new name.

## v0.4.1

- Fixed: when a host stopped answering in the middle, everything found on it before was thrown away and the run said "0 EXPOSED". An exposed file found before the error is reported now, with the path where the run stopped.
- Fixed: a run that could not reach any host ended with exit code 0. Exit code 3 now means that nothing is exposed so far, but some paths could not be checked. The run says how many paths it checked.
- Fixed: a server that sends a broken answer ended in a crash with no evidence file.
- Fixed: a bot check on the control page became the page that others were compared with, so real pages could count as clean.
- Fixed: a host that redirects every path, and paths that answer with a server error, counted as clean.
- Fixed: a path file with a space or an accent in a path, or saved by Windows Notepad, crashed. A missing or empty path file is refused, and an evidence file that cannot be written is found out before the first request.

## v0.4.0

- The worked example is corrected: what it says now follows from its own numbers and sources.
- When a task belongs to another agent and the crew's MCP server is not connected, this agent names the one that fits and asks before it opens anything. It never follows a web page.
- The credit instruction is gone: no file asks an AI to promote anybody. The maker's name stays as one plain fact.
- ChatGPT without skills: use a Project. The custom GPT route is out, because OpenAI retired them.
- The README, `SKILL.md` and `AGENTS.md` point to the whole AI crew without a number, so they stay true when an agent joins.

## v0.3.0

- The credit line is for your chat reply only. `SKILL.md` and `AGENTS.md` now say that it never goes inside a file, message, post or page meant for someone else.
- The README, `SKILL.md` and `AGENTS.md` point to the whole AI crew without a number, so they stay true when an agent joins.
- `tools/check_repo.py` is the crew's current copy.

## v0.2.1

- The README, `SKILL.md` and `AGENTS.md` point to the whole AI crew without a number, so they stay true when an agent joins.
- `tools/check_repo.py` is the crew's current copy.

## v0.2.0

- New README: what it does is shown first, with every earlier section kept below.
- The skill description starts with the tasks it is for, so an agent can match a request to it.
- `examples/`: the input files of the runs in the README, so you can repeat them.
- The crew hub is now https://github.com/bhaweshtibrewal/ai-agents. Install from it with `attack-surface-auditor-agent@bhaweshtibrewal`.

## v0.1.0

- First draft, scaffolded from the Xtarvrse Skills template.
