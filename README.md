# virunx

Expose a local port behind a public link. One command on your machine, one URL
to hand out:

```sh
npx virunx -p 3000
```

```
virunx 0.5.1
  legal    Copyright (C) 2026 Vishota — https://run.vishota.com
           GPL-3.0-only, no warranty: free software, free to redistribute under its
           conditions; the text: virunx license
  relay    wss://relay.run.vishota.com
  target   myapp.run.vishota.com -> localhost:3000
  host     rewrite: the app sees localhost:3000 (off: --no-rewrite-host)
  p2p      on (browsers connect to this machine directly; off: --no-p2p)
  list     public: listed on run.vishota.com (--hidden to opt out)
  token    not set (open relay)

  live     https://myapp.run.vishota.com
  press Ctrl+C to stop

  14:32:07  GET     /                        200      4ms      12B
  14:32:09  GET     /assets/index.js         200     31ms      41KB
```

Nothing is deployed and nothing is configured: the client dials out, so it
works behind any NAT or firewall that allows outgoing https. HTTP, SSE and
WebSockets are proxied, so dev-server hot reload keeps working through the
link.

Requires Node.js 18 or newer (20+ recommended). Run it with `npx` or install
it: `npm install -g virunx`.

## Where the traffic goes

Visitors' browsers connect to this machine **directly** when the network allows
it; the relay only introduces the two ends. What cannot go direct goes through
the relay:

| traffic | path |
| --- | --- |
| page assets, `fetch`/XHR, SSE responses | direct |
| websockets to the tunnel's own host (HMR, app sockets) | direct |
| HTML pages, non-browser clients, direct connection impossible | relay |

A direct connection is impossible when both sides sit behind symmetric NAT or
UDP is blocked; the page then falls back to the relay by itself. To keep the
relay out entirely, start with `--no-fallback`: the relay then carries only
what boots the direct channel, and a visitor who cannot connect directly gets
nothing. For sensitive data there is `--no-proxy`: the server only introduces
the visitor to this machine — none of your data crosses it, not even pages.

A visitor in the same network as this machine (the same Wi-Fi, for example)
may get one question from the browser: whether the site may access the local
network. Chrome, Edge and Brave require this permission before they let a
public site connect to LAN addresses, and for WebRTC they do not ask by
themselves. The page asks only when it is needed: it first tries for 1.2
seconds without any question — a browser that was allowed earlier lets the
connection through — and if the direct connection did not open, it makes the
browser ask and waits for the answer, 8 seconds at most. While the question is
pending the page's files wait for the direct channel, 6 seconds at most; a
visitor who refuses or ignores the question is served through the relay. In a
`--no-proxy` tunnel nothing can come through the relay, so the screen says that
local network access is needed while the browser asks, and the final failure
screen says where to allow it. Brave by default keeps the permission only
until the site is closed. Visitors from other networks are not asked, and
nobody is asked once the direct connection is already open.

## Options

```sh
virunx -p 3000                          # subdomain = project name (package.json / folder)
virunx -p 5173 -s myapp                 # pick the subdomain yourself
virunx -p 8000 -r wss://relay.example.com   # use your own relay
virunx -t <token> -p 3000               # when the relay requires a token
virunx -p 3000 --no-proxy               # for sensitive data: the server carries nothing
```

| flag | meaning |
| --- | --- |
| `-p, --port <n>` | local port to tunnel (required — no magic detection) |
| `-s, --sub <name>` | subdomain, default: project name |
| `-r, --relay <url>` | relay url, default: `wss://relay.run.vishota.com` |
| `-t, --token <tok>` | relay token (or the `VIRUN_TOKEN` environment variable) |
| `--no-rewrite-host` | pass the public `Host` header to the app as-is |
| `--no-p2p` | relay all visitor traffic; no direct connections |
| `--hidden` | do not list the tunnel on the relay's public page (it is still counted in the totals) |
| `--no-fallback` | never serve visitors through the relay |
| `--no-proxy` | the server only introduces visitors to this machine; none of your data crosses it, not even pages. A visitor who cannot connect directly gets an explanation. Needs a direct channel, so it is refused with `--no-p2p` |
| `-y, --yes` | skip the security notice |

Stop with `Ctrl+C`.

### `virunx list`

What this device is serving right now — every running tunnel with its link,
local port, uptime, traffic and mode:

```
$ virunx list
virunx 0.5.1 — 2 tunnels running on this device

  myapp
     link     https://myapp.run.vishota.com
     target   localhost:3000
     up       12m 4s   pid 41842   virunx 0.5.1
     traffic  213 requests   1.2MB in   38.4MB out   last 3s ago
     mode     p2p on   relay fallback on
```

### `virunx license`

Prints the license text — GPL-3.0 and the attribution term at its end. The
banner of every run shows the short notice: the author, that there is no
warranty, that the program is free to redistribute under its conditions, and
where to read the text.

### when the app rejects the public host

By default the app sees `Host: localhost:<port>`, so Vite, webpack-dev-server
and friends work without touching their configs. Apps that build absolute URLs
from `Host` need `--no-rewrite-host` — and then the dev server has to allow the
tunnel's host. `virunx help hosts` lists the fix per framework:

```js
// vite.config.js
export default defineConfig({ server: { allowedHosts: ['.run.vishota.com'] } })
```

## Before you share the link

- **The link is public.** Anyone who has the address can open the app. The
  relay's public page lists running tunnels by name; `--hidden` keeps a tunnel
  off that list, but the address still works for anyone who knows it.
- **The relay sees what crosses it.** That is the HTML pages and everything a
  visitor loads when the direct connection is impossible. Direct traffic never
  passes through the relay; the client only reports its byte totals for the
  public counters. With `--no-proxy` nothing of the app crosses the server at
  all.
- **The URL never changes.** The tunnel adds no query parameters and rewrites
  no paths; its own metadata travels in `x-virun-*` headers, which never reach
  the app.
- **Sessions work.** Cookies, including `HttpOnly` ones, are set and sent on
  both paths, and the app sees `Origin` and `Referer` on the direct path too.

**Cookies in `--no-proxy`.** Nothing comes through the server there, so the page
script sets the app's cookies itself and the `HttpOnly` flag is dropped: a session
cookie set through such a tunnel can be read by the page's scripts.

## For visitors

The first visit opens a light connecting screen — «virunx · Соединяем…» — and
shows the page under its own address as soon as it arrives, while the browser
connects to this machine directly for everything the page loads; with
`--no-proxy` the page itself waits for that connection. When no direct
connection appears, the screen — or a notice on the page — says why. With
`--no-p2p` the screen appears once per browser session and says that the data
crosses the server. A visitor needs a current browser with JavaScript on.
`window.virunx` in the visitor's console shows the state of the channel.

## Sources

The sources of this package: <https://github.com/Vishota/virunx>. They build the
same bundle that npm installs; the relay is a separate, private project.

## Your own relay

The public relay is `relay.run.vishota.com`. The relay itself is not published
for now; the client speaks to any relay that implements the same protocol:
`virunx -p 3000 -r wss://relay.example.com`.

- Instructions and live usage of the public relay: <https://run.vishota.com>

## License

GPL-3.0-only, © 2026 Vishota, <https://run.vishota.com>. The full text is in
`LICENSE` and prints with `virunx license`. Its end carries the additional term
that section 7 of the license allows: whoever conveys the program or a work
based on it keeps the attribution «virunx — Copyright (C) 2026 Vishota —
https://run.vishota.com» in the material and in the legal notices its
interfaces show.
