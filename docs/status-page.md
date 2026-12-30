# Status page

Security Watch can write what it knows into one HTML file for an internal web server: the state of monitoring, open findings with where to look and the fix, watched systems, sources, and alerts that did not arrive.

```yaml
status_page:
  file: ./status/index.html # relative to this file
```

`scan` and `start` rewrite the file after every scan, also after a failed one. To write it once:

```sh
npx @shieldaai/security-watch@1.7.0 page --output status.html
```

The page has no server, accounts or buttons. It loads nothing from elsewhere, and its content security policy allows only its own few lines of script. That script shows a warning when no scan has updated the page in time, so a monitor that stopped does not look healthy. When the page cannot be written, the next scan is degraded and says why.

"Act on now" and "For review" follow the levels of the alert policy, also for a monitor without an alert channel. Findings that apply but are below those levels are in a table that opens on click. When the last scan was complete but left something out, the page says so in place of the plain "complete".

## Put it behind a login

The page lists the weaknesses of your systems. Serve it only on a private network or behind a login, never on a public address. It asks search engines not to index it, which protects nothing by itself.

A new file is readable by its owner only (mode `0600`). To let a web server read it, change the mode once; later scans keep it. The file is replaced in one step, so mount or serve the **folder**: a container that mounts the single file keeps showing the old one. A file that is not a status page is never overwritten.

For example, with Caddy:

```text
watch.internal.example.com {
  basic_auth {
    team $2a$14$...
  }
  root * /var/lib/security-watch/status
  file_server
}
```
