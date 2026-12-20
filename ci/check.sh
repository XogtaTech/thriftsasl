#!/bin/sh
# Everything thriftsasl claims, checked in one command.
#
# It is Thrift's SASL transport with Kerberos, in pure Go — the thing that gets
# a Hive Metastore connection authenticated. Ungated until now.
#
#   ci/check.sh
#
# What it does not cover is printed at the end. That list is the point as much
# as the checks are: a gate that quietly covers less than the reader assumes is
# how a guarantee turns back into a habit.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

# Every module in the repository, found rather than listed, so a module added
# without being named here is still gated. Vendored trees and leftover
# worktrees are not ours to check.
modules=$(find . -name go.mod \
	-not -path '*/vendor/*' -not -path '*/third_party/*' \
	-not -path '*/node_modules/*' -not -path '*/.claude/*' \
	-exec dirname {} \; | sort)

for m in $modules; do
	echo "== $m"
	(
		cd "$m"
		unformatted=$(gofmt -l . | grep -vE 'vendor/|third_party/' || true)
		if [ -n "$unformatted" ]; then
			echo "gofmt would rewrite:" >&2
			echo "$unformatted" >&2
			exit 1
		fi
		go vet ./...
		# Into a temporary directory when there is anything to write: `go build
		# ./...` puts a binary beside every main package, and some of those
		# binaries are committed, so the gate left the working tree dirty every
		# time it ran. A module with no main package writes nothing and takes
		# the plain form, because -o wants somewhere to put something.
		if go list -f '{{if eq .Name "main"}}x{{end}}' ./... | grep -q x; then
			go build -o "$(mktemp -d)/" ./...
		else
			go build ./...
		fi
		go test ./... -race -count=1 -timeout=600s
	)
done

cat <<'GAPS'

== passed. what this gate does not cover:

  - A real KDC. The handshake is tested against a fake; that it interoperates
    with MIT Kerberos or Active Directory is checked by running it against a
    metastore, not by this gate.
  - The wire against a real Hive Metastore. deploy/hive-test in artio-etl
    brings one up; nothing here does.
GAPS
