# Contributing to thriftsasl

## Sign-off

Every commit needs a Developer Certificate of Origin 1.1 sign-off. Read
<https://developercertificate.org/>, then commit with `git commit -s` so the
`Signed-off-by:` trailer is there. A commit without one cannot be merged —
not as a formality, but because it is the only record that the person who
wrote the code had the right to contribute it.

## Before you open a pull request

Run the gate:

```
go test ./...
```

It is the same one CI runs, and it prints what it does *not* cover at the end.
Read that list: a change inside it needs a test that a reviewer can point at.

## What a good change looks like here

This package sits on an authentication path, so the bar is higher than
the size of the code suggests. A change to negotiation, wrapping or frame
length handling needs a test that exercises the *refusal*, not only the happy
path: proving that a valid exchange still works says nothing about whether an
invalid one is now accepted.

- **One thing per pull request.** A fix and a refactor in the same diff means
  the fix cannot be reverted without the refactor.
- **A test that fails without the change.** If you cannot write one, say so in
  the description and explain why; that is a conversation, not a refusal.
- **Say why in the commit message, not what.** The diff already says what.

## Reporting a vulnerability

Privately, to `security@xogtatech.com`. Please do not open a public issue for
anything exploitable — see SECURITY.md.

## Licence

Contributions are accepted under the Apache License 2.0, the licence this
project is released under. You keep the copyright in what you wrote.
