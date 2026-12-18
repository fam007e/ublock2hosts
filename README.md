# ublock2hosts

uBlock Origin / EasyList filter lists converted to a hosts file for **AdAway**, plus my own custom domains. Rebuilt daily by GitHub Actions.

## Use in AdAway

AdAway → **Hosts sources** → **+** → paste:

```
https://raw.githubusercontent.com/<your-user>/<this-repo>/main/hosts.txt
```

## Files

| File | Purpose |
|---|---|
| `sources.txt` | uBO-syntax (or hosts) lists to convert. Add/remove URLs freely. |
| `excludes.txt` | Lists already enabled in AdAway. Their domains are left out to avoid duplicates. |
| `custom/block.txt` | My own domains to block. Always included. |
| `custom/allow.txt` | Domains never to block (also drops their subdomains). |
| `convert.py` | The converter (Python 3, no dependencies). |
| `hosts.txt` | Generated output. Don't edit by hand. |

## What gets converted

A hosts file can only block an entire hostname, so only these rules are kept:

- `||example.com^` and `||example.com^$third-party` / `$important` / `$popup` / `$doc`
- plain `0.0.0.0 example.com` / `127.0.0.1 example.com` lines and bare hostnames
- `@@||example.com^` exceptions (they remove the domain and its subdomains)

These are dropped because DNS cannot enforce them: cosmetic rules (`##`), scriptlets (`+js`), URL/path rules, wildcards, and rules limited by type or site (`$script`, `$image`, `$xhr`, `$domain=`, `$redirect`, `$removeparam`, `$csp`, ...). **AdAway will never match uBO's YouTube or in-page ad blocking.** That needs a browser extension.

Run with `--no-third-party` to skip `$third-party` rules if something breaks.

Custom allow rules have the highest priority. Custom block rules override uBO
exceptions but cannot override custom allow rules. Duplicate domains are
written once, and domains already present in an exclude list are omitted
only by exact hostname match. A source download failure aborts the build
instead of publishing a partial hosts file; exclude-feed failures warn and
continue without applying those exclusions, and the build reports how many
exclude feeds loaded, failed, and how many unique domains they provided.
The build aborts if the generated domain count drops by more than 10% from
the current `hosts.txt` header. Override the limit with
`python convert.py --max-drop PERCENT` or the `max_drop` input when manually
dispatching the workflow. Missing or invalid prior counts skip this check.

## Run locally

```
python convert.py
```
