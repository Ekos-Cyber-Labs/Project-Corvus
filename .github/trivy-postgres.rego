# Temporary exception for the postgres:18 image scan (audit.yml).
#
# The official image ships gosu 1.19, built with Go 1.24.6. It runs only at
# container start, with fixed arguments, to drop root. govulncheck
# (2026-12-29) finds no call into the vulnerable code of these packages.
#
# At most 90 days: after the date the scan fails again. Look for an updated
# image first, and renew only if there is none.
package trivy

import rego.v1

default ignore := false

gosu_packages := {
	"pkg:golang/stdlib@v1.24.6",
	"pkg:golang/golang.org/x/sys@v0.1.0",
}

ignore if {
	input.PkgIdentifier.PURL in gosu_packages
	time.now_ns() < time.parse_rfc3339_ns("2027-03-29T00:00:00Z")
}
