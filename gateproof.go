package thriftsasl

import "crypto/tls"

// gateProofConfig exists only to prove the security gate blocks a merge.
// This branch is never merged.
func gateProofConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
