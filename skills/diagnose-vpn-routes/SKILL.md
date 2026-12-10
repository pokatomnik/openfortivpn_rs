---
name: diagnose-vpn-routes
description: Diagnose services that are unreachable or unexpectedly routed through openfortivpn on Linux or macOS. Check service IPs and hostnames against applied VPN routes and the kernel's selected path, then recommend exact routesBlacklist entries for confirmed conflicts.
---

# Diagnose VPN route conflicts

Run the checks on the host and in the network context of the affected app while the system VPN is connected and network setup has finished. Identify its PPP interface from the connection's `PPP interface ... is up` message. SOCKS5H routes traffic inside the process and ignores `routesBlacklist`, so diagnose this setting only for a system tunnel.

## Resolve every target

- Use a supplied IP directly. For each hostname, collect all distinct IPv4 and IPv6 addresses. Prefer the system resolver with `getent ahosts "$host"` on Linux or `dscacheutil -q host -a name "$host"` on macOS. If the app supplies its own resolution, include the IPs it actually connects to. [Linux getent manual](https://man7.org/linux/man-pages/man1/getent.1.html)
- Query A and AAAA records with `dig +time=2 +tries=1 +short -q "$host" -t A` and the same command with `-t AAAA` when the system lookup is incomplete or DNS needs comparison. Keep numeric answers and discard CNAME lines. On macOS, use `scutil --dns` to inspect per-domain resolvers when results differ. Query private names through the configured resolvers. Report DNS failure or different VPN DNS answers separately from route selection.

## Check route ownership and selection

1. Read `/tmp/vpn_routes_applied.txt` from the active connection. Each line is a route destination successfully installed for VPN traffic. Read the corresponding `applied VPN route` entries from this connection's terminal log if the file is unavailable or may belong to another session. Use the `gateway XML split routes` count from the same log to confirm whether the session used gateway routes. A `/0` or `/1` may have been generated locally.
2. Compare all IPs with all applied prefixes. With Python 3, run `python3 "$skill_dir/scripts/match_routes.py" 198.51.100.42 2001:db8::42`, substituting the skill directory and the actual addresses. `--routes PATH` accepts a saved list with one route per line. The script returns covering prefixes in order of decreasing specificity and preserves the exact configured route text. A covering prefix is a candidate until you check the kernel decision. The journal tracks IPv4 routes, so check native IPv6 paths with the OS directly.
3. Check what the kernel selects for each IP. Use the IPv4 form of an IPv4-mapped IPv6 address here.

   | OS | IPv4 | IPv6 |
   | --- | --- | --- |
   | Linux | `ip -4 route get "$ip"` | `ip -6 route get "$ip"` |
   | macOS | `/sbin/route -n get -inet "$ip"` | `/sbin/route -n get -inet6 "$ip"` |

   On Linux, compare `dev` and `via` with the VPN interface and use `ip -4 route get fibmatch "$ip"` to identify the selected IPv4 prefix. On macOS, read `interface`, `gateway`, `destination`, and `mask`. If needed, compare with `netstat -rn -f inet`. Account for a more specific direct route or Linux policy routing before attributing a match to the VPN. [Linux ip-route manual](https://man7.org/linux/man-pages/man8/ip-route.8.html)

## Report conflicts and suggest a profile change

- For each target, report its IPs, covering VPN prefixes, and the actual selected route and interface. Mark a conflict when the kernel selects a route from the applied VPN list and the service needs access outside the tunnel. If there is a known disconnected baseline, compare routes to the same numeric IP. Say which evidence is missing if you can establish the path but cannot attribute it to openfortivpn.
- Recommend the exact text of the conflicting route as it appears in the journal. If the OS displays the network with different spelling, use it to identify the corresponding journal line. For example, if `198.51.100.42` selects the VPN's `198.51.100.0/24`, suggest adding that entry to the existing `routesBlacklist` array in the TOML profile selected by `--config`.

  ```toml
  routesBlacklist = ['198.51.100.0/24']
  ```

- Explain when another covering VPN prefix may take over after the exclusion. Highlight the scope of any `/0`, `/1`, or other broad prefix before suggesting it. Ask the user to reconnect after applying the recommendation and rerun the lookup for every affected IP. Keep the diagnosis read-only and preserve the user's existing profile entries.
