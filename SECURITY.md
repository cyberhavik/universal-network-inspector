# Security and responsible reporting

UNI is a Linux inspection utility for use on systems you administer or have permission to inspect. Run the dashboard as a regular user. Start with `uni start --limited` when evaluating it. Only authorize the administrator collector after reviewing the code and the executable you are running.

For a shared machine, verify a trusted portable release before running its system installer. Use the root-owned `/usr/local/bin/uni` explicitly when elevating and never grant passwordless administrator access to a user-writable binary. Installation scope controls who owns the executable. Network privacy depends on which commands are used. Normal local inspection has no upload endpoint. Explicit DNS queries and user-configured remote viewing can send information off the machine.

The local dashboard uses a private loopback link and a per-user control socket. Keep links, screenshots, captures and exports private. Reports can reveal infrastructure, processes and firewall configuration. Use a private SSH tunnel for remote viewing. Stop the dashboard with `uni stop` after use.

## Reporting a problem

Use the repository's private vulnerability reporting option if enabled, or contact a maintainer privately. Do not publish sensitive details in a public issue. Include the affected version, operating system, access mode, expected behavior and a minimal reproduction using synthetic data. Remove session URLs, passwords, addresses, identifiers and host-specific rule output.

## Release scope

This release has no independent security audit or support guarantee. Firewall summaries are for triage. Confirm findings against the complete rules and the applicable network namespace before changing policy.
