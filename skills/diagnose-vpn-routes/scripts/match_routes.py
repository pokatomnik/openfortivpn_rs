#!/usr/bin/env python3
"""Find applied VPN routes that cover the given service IPs."""

import argparse
import ipaddress
import os
import stat
import sys


def parse_network(route):
    address, separator, prefix = route.partition("/")
    if not separator or not (prefix.isascii() and prefix.isdecimal()):
        raise ValueError("expected an IPv4 address and prefix length")

    # BSD route accepts networks with trailing zero octets omitted.
    octets = address.split(".")
    full_address = ".".join(octets + ["0"] * (4 - len(octets)))
    return ipaddress.IPv4Network(f"{full_address}/{prefix}", strict=False)


def open_route_list(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--routes", default="/tmp/vpn_routes_applied.txt", metavar="PATH")
    parser.add_argument("addresses", metavar="IP", nargs="+", type=ipaddress.ip_address)
    args = parser.parse_args()

    routes = []
    try:
        with open(args.routes, encoding="utf-8", opener=open_route_list) as journal:
            if not stat.S_ISREG(os.fstat(journal.fileno()).st_mode):
                parser.error(f"expected a regular file at {args.routes}")
            for line_number, line in enumerate(journal, 1):
                route = line.rstrip("\n")
                if route:
                    try:
                        routes.append((parse_network(route), route))
                    except ValueError:
                        print(f"Skipping invalid IPv4 route on line {line_number}", file=sys.stderr)
    except (OSError, UnicodeError) as error:
        parser.error(f"could not read the applied route list: {error}")

    routes.sort(key=lambda entry: entry[0].prefixlen, reverse=True)
    for address in dict.fromkeys(args.addresses):
        destination = address
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            destination = address.ipv4_mapped
        matches = [route for network, route in routes if destination in network]
        print(f"{address}\t{', '.join(matches) or '(no matching IPv4 route)'}")


if __name__ == "__main__":
    main()
