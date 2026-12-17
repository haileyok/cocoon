// Package repomodel is an independent model of an atproto repository and of a
// Sync 1.1 firehose consumer, for tests.
//
// It is written from the specifications (DAG-CBOR, CIDv1, CARv1, the MST, the
// v3 commit and com.atproto.sync.subscribeRepos) and shares no code with the
// rest of cocoon or with atmos: a mistake in either must not be able to hide
// here too. It favours obviousness over speed. Every tree is rebuilt from a
// plain map, and every check recomputes what it compares.
//
// compat/atmoscompat checks this package against indigo.
package repomodel
