package dpop

type Proof struct {
	JTI string
	JKT string
	HTM string
	HTU string

	// nonceGen is the generation of the proof's nonce. Once that has ended,
	// CheckProof refuses the proof, so its jti must be remembered until then.
	// Set by CheckProof; a Proof without it counts as one with the newest nonce.
	nonceGen int64
}
