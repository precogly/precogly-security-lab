"""Resolving the target's name the way the scanner box's resolver does."""

from __future__ import annotations

import ipaddress

from lab.command.core import Command, CommandError, CommandRunner, Effect


def ahostsv4(host: str) -> Command:
    # getent asks the system resolver, so it sees the VPC's private zone exactly
    # as every other process on the box does.
    return Command(("getent", "ahostsv4", host), Effect.READ, timeout=15)


def private_address(runner: CommandRunner, host: str) -> str:
    """`host`'s IPv4 address, which must be private.

    Inside the VPC the target's name resolves to the instance's private address
    (terraform/private_dns.tf). Anywhere else, or with that zone missing, it
    resolves publicly, to Cloudflare's edge, where Access answers every request
    with its login page. A scan of that page finds nothing and would pass as a
    clean scan, so a public answer is refused.
    """
    command = ahostsv4(host)
    lines = runner.run(command).stdout.split()
    try:
        address = ipaddress.IPv4Address(lines[0])
    except (IndexError, ValueError):
        raise CommandError(command, f"no IPv4 address for {host}") from None
    if not address.is_private:
        raise CommandError(
            command,
            f"{host} resolves to {address}, a public address: run this on the "
            "scanner box, where the VPC's private zone answers",
        )
    return str(address)
