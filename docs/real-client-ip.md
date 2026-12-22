# Logging the real client address

Everything agentwall does starts from the client address in the access log:
bot verification, behaviour scores, network groups, bans. When a proxy or a
container gateway stands in for the visitors, that address belongs to the
proxy. agentwall then cannot verify, score or ban those requests, and
`respond` refuses to ban them, because a ban would hit everyone behind the
proxy.

## How to tell

`detect` measures it. Every report states how much of the traffic comes from
internal addresses (RFC 1918, CGNAT, loopback, ULA) and how much of that
hides a visitor. Requests a host makes to itself do not count as hidden:
WordPress calling `/wp-cron.php` over loopback, and Apache waking its own
children ("internal dummy connection").

```
  [BLIND] 31.2% of requests hide their real client, so this report misses part of the traffic ...
```

From 10 % hidden, the warning becomes `BLIND`. With `--max-internal PCT`,
`detect` also exits 1 above that share, so a cron job or CI check fails until
it is fixed:

```
python3 -m agentwall detect /var/log/traefik/access.log --max-internal 10 --json -o report.json
```

The JSON report has the numbers under `internal`: `share`, `self_requests`,
`hidden_share` and the top internal addresses.

## Common causes and fixes

**The application container logs the proxy.** Apache or nginx inside a
WordPress container sees Traefik, or the host nginx, as its client. Either
analyse the edge proxy's own log, which has the real address, or have the
application trust the proxy header:

- Apache (`mod_remoteip`):
  ```
  RemoteIPHeader X-Forwarded-For
  RemoteIPInternalProxy 172.16.0.0/12
  ```
  and use `%a` instead of `%h` in the `LogFormat`.
- nginx (`ngx_http_realip_module`):
  ```
  set_real_ip_from 172.16.0.0/12;
  real_ip_header X-Forwarded-For;
  ```

List only the networks your own proxy runs on. A trusted range that clients
can reach directly lets anyone write their own address.

**Docker's userland proxy hides IPv6 visitors.** When a container publishes a
port on a host with IPv6 but the Docker network has no IPv6, Docker's
userland proxy accepts the IPv6 connection and opens a new IPv4 one to the
container. Every IPv6 visitor then arrives from the bridge gateway
(`172.17.0.1`, `172.18.0.1` ...). Crawlers that prefer IPv6 make this
visible: on one shop the largest AI crawler arrived almost entirely from the
gateway.

Fixes, from least to most change:

1. Enable IPv6 on the network the edge proxy listens on (`enable_ipv6: true`
   on the compose network, with an IPv6 subnet), so the connection reaches the
   proxy with its own address.
2. Run the edge proxy with `network_mode: host`, so it binds the host
   addresses directly.
3. Set `"userland-proxy": false` in `/etc/docker/daemon.json` only together
   with one of the above: without it, IPv6 connections to an IPv4-only
   container fail instead of being proxied.

**A CDN or load balancer in front.** The TCP peer is the CDN. Traefik:
`entryPoints.websecure.forwardedHeaders.trustedIPs` set to the CDN's
published ranges, or `proxyProtocol.trustedIPs` for a TCP load balancer that
speaks PROXY protocol. The compiled Traefik rules match `ClientIP`, which
follows the same setting.

## After the change

Run `detect` on a day of new logs and check that the hidden share is under
10 %. Only then run `respond` in report-only for the week the
[roadmap](../ROADMAP.md) asks for: decisions taken on a log where a third of
the clients share one address are not worth checking.
