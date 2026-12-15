// Package atmoscompat holds differential tests that run indigo and
// jcalabro/atmos on the same inputs during cocoon's migration from indigo to
// atmos. Each test requires identical bytes, CIDs or accept/reject results, or
// pins a known difference so that a change on either side is noticed.
//
// The package has no non-test code besides this file. Its subpackages are
// the inspect tool and the frozen pre-migration baselines the tests compare
// against (legacyrecord, legacyrepo). All of it is deleted once indigo is no
// longer a dependency.
package atmoscompat
