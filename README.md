# Godir

```
   ____          _ _
  / ___| ___  __| (_)_ __
 | |  _ / _ \/ _` | | '__|
 | |_| | (_) | (_| | | |
  \____|\___/ \__,_|_|_|   v0.1.0
        Godir - web path discovery (Go port of dirsearch)
```

**Godir** is a Go port of [dirsearch](https://github.com/maurosoria/dirsearch),
the web path brute-forcer by Mauro Soria and contributors. Same job — find
hidden paths and files on a web server — but as a single static Go binary
with zero dependencies. The default wordlist (`db/dicc.txt`, ~9,680 entries),
the category wordlists, and the user-agent list are embedded in the binary,
so there is nothing to install next to it.

> Only scan systems you own or are explicitly authorized to test.

## Build

Requires Go 1.23+.

```sh
go build -o godir .
./godir -u https://target -e php,html,js
```

Cross-compile release binaries (Linux/macOS/Windows, amd64+arm64):

```sh
./build.sh        # outputs to dist/
```

## Usage

```sh
godir -u https://target                          # default wordlist + extensions
godir -u https://target -e php,html,js           # specific extensions
godir -u https://target -e '*' -f                # common extensions, forced
godir -u https://target -w wordlist.txt -t 50    # custom wordlist, 50 threads
godir -u https://target --wordlist-categories common,conf,php/wordpress
godir -u https://target -r -R 3                  # recursive, max depth 3
godir -u https://target -i 200,301,403           # include only these statuses
godir -u https://target -x 404,500-599           # exclude these statuses
godir -u https://target --max-rate 20 --delay 0.1
godir -u https://target -H "Authorization: Bearer TOKEN" --cookie "session=abc"
godir -u https://target --auth user:password     # basic auth
godir -u https://target -p socks5://127.0.0.1:9050   # or --tor
godir -u https://target -o report.json -O json   # reports: simple, plain, json, csv, md, xml, html
godir -l urls.txt -q                             # multiple targets, quiet
echo https://target | godir --stdin
godir -h                                         # full option list
```

Wildcard / soft-404 targets are detected automatically with two calibration
probes and matching responses are filtered out (`--no-calibration` disables).

## Ported from dirsearch

- Concurrent scanning (`-t`), rate limit (`--max-rate`), delay, retries, timeout
- Embedded default wordlist + category wordlists, `%EXT%` expansion,
  `-e` / `-f` / `--overwrite-extensions` / `--exclude-extensions`,
  `--prefixes`, `--suffixes`, `-U` / `-L` / `-C`
- Recursion (`-r`, `-R`, `--deep-recursive`, `--force-recursive`,
  `--recursion-status`, `--subdirs`, `--exclude-subdirs`)
- Filters: `-i` / `-x` status (ranges ok), `--exclude-sizes`,
  `--exclude-text`, `--exclude-regex`, `--exclude-redirect`,
  `--min-response-size`, `--max-response-size`, `--skip-on-status`
- Requests: `-m`, `-d` / `--data-file`, `-H` / `--headers-file`, `-F`,
  `--random-agent`, `--auth` (basic/bearer/jwt), `--user-agent`, `--cookie`, `-k`
- Proxies: HTTP/HTTPS/SOCKS5, rotation across multiple `-p`, `--proxies-file`,
  `--proxy-auth`, `--tor`
- `--crawl` (same-host links from found pages), `--find-backup`
- Reports: simple, plain, json, csv, md, xml, html with
  `{format} {extension} {host} {scheme} {port} {date} {datetime}` templates,
  `--save-response`
- Multiple targets (`-u` repeatable, `-l`, `--stdin`), `--max-time`

## Not ported yet (fails loudly instead of faking it)

`--cidr`, `--raw`, `--nmap-report`, sessions (`-s`), MySQL/PostgreSQL/SQLite
output, digest/NTLM auth, config file, advanced matcher/filter mode
(`--mc`/`--fc`/…). Passing one of these prints a clear error.

## License

GPL-2.0, same as upstream dirsearch. See `LICENSE` and `NOTICE`.
