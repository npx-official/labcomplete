# LabComplete

**English (main)** · [العربية](README.ar.md)

![LabComplete terminal](labcomplete.png)

## What it is

An interactive autocomplete and command library for authorised security labs,
in a single Python-3 file with zero dependencies. Type a few words — it finds
the exact command, fills in your targets, and helps you copy, edit, run or
log it without leaving the terminal.

## What it can do

- **Fuzzy-find commands** from a built-in library of 44 templates
  (recon, web, Active Directory, Linux, Windows, post-exploitation, cracking)
  plus anything you save yourself.
- **Tab-completion while typing** (readline) over titles, tools and tags.
- **Persistent variables** — set `IP`, `DOMAIN`, `PORT`, `USER`, `PASS`,
  `LIST`... once (`~/.labcomplete_vars.json`); they are substituted into
  every command automatically. Missing values are asked once, then remembered.
- **Act on a command**: copy to clipboard, edit in `$EDITOR`, run it
  (with confirmation and a target ping pre-check), toggle as favorite,
  or save it to the session log.
- **Save your own commands**: `--save-prev` captures the last command from
  your shell history into your personal library (reusable forever).
- **Session log**: every copy/run/save is appended with a timestamp to
  `~/.labcomplete_history.log` — reproducible notes for your report.
- **Wordlist check**: warns when the configured `$LIST` path does not exist
  on this machine and suggests wordlists that do.
- **Colored terminal UI**: framed banner, per-category colors, highlighted
  variables and a spinner for target checks — auto-disabled when piped
  or when `NO_COLOR` is set.

## How it helps you in the lab

This is the pain it removes, straight from pentester forums:

- **Forgetting syntax under pressure** — you type `smb`, `dirs` or `nmap`
  instead of searching a browser or man pages mid-engagement.
- **Retyping targets in every command** — set IP/domain/user once per lab;
  every template renders ready to run.
- **Losing what you ran** — the timestamped log is your report draft.
- **Broken wordlist paths** (Kali vs Parrot vs custom) — caught before the
  tool fails silently mid-scan.
- **Blind execution** — nothing runs without your confirmation, and the
  target reachability is ping-checked first.

## All commands

### Run it

| Command | What it does |
|---|---|
| `labcomplete` | interactive mode (Tab completes as you type) |
| `labcomplete --list` | print the whole library |
| `labcomplete --search "smb enum"` | fuzzy search, print matching templates |
| `labcomplete --cat ad` | restrict listing/search to one category |
| `labcomplete --var IP=10.10.10.5` | set a persistent variable (repeatable) |
| `labcomplete --vars` | show current variables |
| `labcomplete --save-prev` | save last shell-history command (optional title argument) |
| `labcomplete --install-completion` | write bash completion snippet + alias |

### Interactive shell words

| Word | What it does |
|---|---|
| `<query>` (e.g. `nmap`, `gobuster dirs`) | fuzzy search, then pick a number |
| `vars` | show current variables |
| `favs` | list your favorite commands |
| `history` | show the session log |
| `help` | show usage |
| `quit` / `exit` / `q` | leave |

### Actions after picking a command

| Key | Action |
|---|---|
| `c` | copy rendered command to clipboard |
| `e` | edit in `$EDITOR`, then show the result |
| `r` | run it (ping pre-check + confirmation first) |
| `f` | toggle favorite (boosted in future searches) |
| `s` | save to session log only |
| `b` | back to search |
| `q` | quit |

### Variables

`IP`, `DOMAIN`, `PORT`, `USER`, `PASS`, `LIST`, `LIST_USERS`, `HASH`,
`HASHFILE`, `FMT`, `MODE`, `FILE`, `HOST`, `LINPEAS_URL`, `TEXT` —
set with `--var K=V`, stored in `~/.labcomplete_vars.json`.

## Install

```bash
chmod +x labcomplete.py
ln -sf "$PWD/labcomplete.py" ~/.local/bin/labcomplete
labcomplete --install-completion   # optional: alias + bash tab-completion
```

Requires Python 3.9+. No network calls, no telemetry.
Authorised labs and scoped engagements only.
