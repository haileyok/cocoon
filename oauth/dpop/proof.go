package dpop

import "time"

type Proof struct {
	JTI string
	JKT string
	HTM string
	HTU string

	// acceptedUntil is when CheckProof starts refusing this proof as too old,
	// so its jti must be remembered until then. Set by CheckProof; a Proof
	// without it is remembered for the longest any proof can need.
	acceptedUntil time.Time
}
