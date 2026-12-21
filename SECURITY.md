# Security Policy

## Reporting a Vulnerability

This project is pre-1.0 and does not yet have a public vulnerability
disclosure channel. If you believe you have found a security vulnerability,
please report it privately so it can be addressed before public disclosure.

Use GitHub's private vulnerability reporting: open the
**Security -> Report a vulnerability** flow on this repository
(<https://github.com/ianlintner/python-oauth2-server/security/advisories/new>).
This creates a private GitHub Security Advisory that only the maintainers can
see. Please include:

- A clear description of the vulnerability and its impact.
- Steps to reproduce, or a proof of concept where possible.
- The affected component or configuration (if you can narrow it down).
- Whether you believe the issue is already known or being exploited.

Do not open a public issue, pull request, or discussion for a suspected
vulnerability; either may disclose the issue before a fix and advisory are
ready.

## Supported Versions

Only the latest state of the default branch (`main`) is supported. This
project has not yet published a release, so there are no release branches or
tags to maintain.

| Version | Supported |
| ------- | --------- |
| `main` (latest, pre-1.0) | :white_check_mark: |

Once 1.0.0 ships, only the latest minor release line will receive
best-effort security patches. Initially that will be `1.0.x`, until a
newer minor or major line supersedes it. There is no fixed support term
or commitment to backport to superseded lines. Until then, only `main`
is supported.

## Response Expectations

- Maintainers aim to acknowledge a valid report within a few business days.
- A fix, mitigation, or advisory is prioritized by severity; pre-1.0 projects
  are not subject to a fixed remediation SLA, but security issues affecting
  the latest `main` are treated as high priority.
- We will coordinate a public advisory and credit before public disclosure of
  the fix. If you find a fix yourself, please coordinate through the private
  advisory rather than disclosing it directly.
