// Package lexicons holds the lexicon documents cocoon's endpoints are checked
// against. See SOURCE for where they come from.
package lexicons

import "embed"

// FS holds each document at its NSID's path: com/atproto/repo/getRecord.json.
//
//go:embed all:app all:at all:chat all:com all:place all:site all:social
var FS embed.FS
