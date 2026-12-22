# Changelog

## v1.1.0 — 2026-12-21

### Security

- The SASL negotiation is now an explicit state machine for both mechanisms.
  A server that sends `COMPLETE` before the exchange has finished is refused
  with `ErrNegotiationIncomplete` instead of being accepted at authentication
  only: for GSSAPI, `COMPLETE` is accepted only after the security-layer
  proposal has been verified and answered, a second proposal or any message
  after the answer fails, and the agreed layer must be in `Config.Allowed`; for
  DIGEST-MD5, `COMPLETE` needs the challenge, the response and a verified
  `rspauth` first. Previously a fake server answering the first token with a
  bare `COMPLETE` got a connection in clear even with `Allowed` set to
  integrity or privacy.
