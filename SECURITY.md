# Security Policy

## Supported versions

`main` is where fixes land. This package is pre-1.0 and has no tagged
releases yet; pin a commit and read the diff before moving.

## Reporting a vulnerability

**Email: security@xogtatech.com** (PGP available on request).

Please do not open a public issue for anything exploitable. We aim to
acknowledge within 3 business days and to publish a fix within 90 days,
sooner for something being exploited. Reporters are credited unless they
ask not to be.

There is no bug bounty.

## What counts here

This package sits on the authentication path. It negotiates SASL, performs a
Kerberos exchange, and then wraps and unwraps every subsequent frame. A
defect here is not a bug in a feature — it is the difference between an
authenticated channel and one that looks authenticated.

In scope, and taken seriously:

- **Accepting an unauthenticated or downgraded negotiation.** A server that
  offers no mechanism, or a weaker one than was asked for, must be refused
  rather than accommodated.
- **Failing to verify integrity on a wrapped frame.** `auth-int` and
  `auth-conf` mean nothing if a tampered frame is unwrapped without the check
  failing. The acceptor proof is checked for the same reason.
- **Frame-length handling.** A declared length is attacker-controlled before
  authentication completes; one that is absurd must be refused, not allocated.
- **Anything that leaks key material** into a log, an error string, or a
  buffer that outlives the exchange.

Out of scope: vulnerabilities in `apache/thrift` or `gokrb5` themselves —
report those upstream and we will take the fixed version. Misconfigured
Kerberos realms and expired keytabs are operational problems, not
vulnerabilities.
