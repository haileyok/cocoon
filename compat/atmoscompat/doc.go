// Package atmoscompat holds differential tests that run indigo and
// jcalabro/atmos on the same inputs during cocoon's migration from indigo to
// atmos. Each test requires identical bytes, CIDs or accept/reject results, or
// pins a known difference so that a change on either side is noticed.
//
// The package has no non-test code besides this file. Its subpackages are
// the inspect tool and the frozen pre-migration baselines the tests compare
// against (legacyrecord, legacyrepo). It is its own Go module
// (github.com/haileyok/cocoon/compat) so that indigo, go-cid and cbor-gen stay
// out of the cocoon module's non-test dependencies; it uses the cocoon module
// through a replace directive.
package atmoscompat
