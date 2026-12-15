package scopes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	acrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
)

// verifyLexiconProof accepts only a signed commit and its MST inclusion proof.
// CAR reads verify each block's hash before it enters the in-memory store; no
// record or tree links are fetched separately, and unsigned JSON is never used.
func verifyLexiconProof(ctx context.Context, proof []byte, ident *identity.AtprotoIdentity, nsid atmos.NSID) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Base58 decoding has quadratic cost. Bound the text before it is
	// decoded; 128 bytes accommodates both compressed Multikeys and
	// legacy uncompressed P-256/K-256 keys (65 bytes before base58).
	if len(ident.Keys["atproto"].PublicKeyMultibase) > 128 {
		return nil, fmt.Errorf("lexicon authority signing key exceeds 128 bytes")
	}
	key, err := ident.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("lexicon authority signing key: %w", err)
	}
	if err := checkProofCAR(proof); err != nil {
		return nil, fmt.Errorf("CAR preflight: %w", err)
	}
	cr, err := carutil.NewReader(bytes.NewReader(proof))
	if err != nil {
		return nil, err
	}
	if len(cr.Roots) != 1 {
		return nil, fmt.Errorf("lexicon proof must have exactly one CAR root")
	}
	bs := mst.NewMemBlockStore()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		block, err := cr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// Restrict hashes as well as codecs: weak/identity hashes must not
		// turn content addressing into an attacker-controlled assertion.
		// (atmos CIDs are always v1 SHA-256; only the codec varies.)
		if block.CID.Codec() != cbor.CodecDagCBOR {
			return nil, fmt.Errorf("invalid repository block CID: %s", block.CID)
		}
		if err := bs.PutBlock(block.CID, block.Data); err != nil {
			return nil, err
		}
	}
	commit, err := repocore.ReadCommit(bs, cr.Roots[0])
	if err != nil {
		return nil, fmt.Errorf("missing commit: %w", err)
	}
	if err := repocore.VerifyStructure(commit); err != nil {
		return nil, err
	}
	if commit.DID != ident.DID {
		return nil, fmt.Errorf("commit DID does not match lexicon authority")
	}
	akey, err := acrypto.ParsePublicDIDKey(key.DIDKey())
	if err != nil {
		return nil, fmt.Errorf("lexicon authority signing key: %w", err)
	}
	if err := commit.VerifySignature(akey); err != nil {
		return nil, fmt.Errorf("commit signature: %w", err)
	}
	if err := checkProofTree(ctx, bs, commit.Data); err != nil {
		return nil, err
	}
	// A proof holds only the nodes on the record's path; atmos loads and
	// checks nodes as Get reaches them.
	tree := mst.LoadTree(bs, commit.Data)
	path := "com.atproto.lexicon.schema/" + nsid.String()
	recordCID, err := tree.Get(path)
	if err != nil {
		return nil, fmt.Errorf("record not included in proof: %w", err)
	}
	if recordCID == nil {
		return nil, fmt.Errorf("record not included in proof: record not found")
	}
	record, err := bs.GetBlock(*recordCID)
	if err != nil {
		return nil, fmt.Errorf("record not included in proof: %w", err)
	}
	return parseLexiconRecord(record, nsid)
}

// Local actor-store reads skip network proof verification, not the size,
// nesting, data-model, or document checks applied to remote lexicons.
func parseLexiconRecord(record []byte, nsid atmos.NSID) (json.RawMessage, error) {
	if len(record) > lexdata.MaxCBORRecordSize {
		return nil, fmt.Errorf("lexicon record exceeds size limit")
	}
	if err := checkProofCBOR(record); err != nil {
		return nil, fmt.Errorf("lexicon CBOR preflight: %w", err)
	}
	doc, err := lexdata.DecodeCBOR(record)
	if err != nil {
		return nil, err
	}
	if err := checkResolvedLexicon(doc, nsid); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// Preflight the supplied nodes without recursion before loading the tree:
// bounded depth, no shared or cyclic nodes, sane prefix lengths. Absent
// siblings are valid in a partial proof; Get still requires every node on
// the requested record's path.
func checkProofTree(ctx context.Context, bs *mst.MemBlockStore, root cbor.CID) error {
	type pending struct {
		cid   cbor.CID
		depth int
	}
	queue := []pending{{root, 0}}
	seen := map[cbor.CID]bool{}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		next := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		// MST layers count pairs of leading zero bits in SHA-256: at most
		// 128 layers. Also forbid shared/cyclic nodes, which are not a tree.
		if next.depth > 128 || seen[next.cid] {
			return fmt.Errorf("invalid MST depth or repeated node")
		}
		seen[next.cid] = true
		data, err := bs.GetBlock(next.cid)
		if err != nil {
			continue
		}
		nd, err := mst.DecodeNodeData(data)
		if err != nil {
			return err
		}
		if nd.Left.HasVal() {
			queue = append(queue, pending{nd.Left.Val(), next.depth + 1})
		}
		keyLen := 0
		for _, e := range nd.Entries {
			if e.PrefixLen < 0 || e.PrefixLen > keyLen {
				return fmt.Errorf("invalid MST key prefix length")
			}
			keyLen = e.PrefixLen + len(e.KeySuffix)
			if keyLen > 1024 {
				return fmt.Errorf("invalid MST key length")
			}
			if e.Right.HasVal() {
				queue = append(queue, pending{e.Right.Val(), next.depth + 1})
			}
		}
	}
	return nil
}

// This validates the document envelope and the declarations this resolver
// consumes, not the entire Lexicon language. lexschema (indigo's
// schema types) does not model Spaces.
// Keep those declarations on our local parser rather than silently dropping
// them or claiming that SchemaFile.CheckSchema validates them.
func checkResolvedLexicon(doc map[string]any, nsid atmos.NSID) error {
	if doc["$type"] != "com.atproto.lexicon.schema" || doc["lexicon"] != int64(1) || doc["id"] != nsid.String() {
		return fmt.Errorf("invalid lexicon document type, version, or ID")
	}
	if description, present := doc["description"]; present {
		if _, ok := description.(string); !ok {
			return fmt.Errorf("invalid lexicon description")
		}
	}
	defs, ok := doc["defs"].(map[string]any)
	if !ok {
		return fmt.Errorf("invalid lexicon defs")
	}
	for name, def := range defs {
		if name == "" || strings.ContainsAny(name, ".#") {
			return fmt.Errorf("invalid lexicon definition name")
		}
		if _, ok := def.(map[string]any); !ok {
			return fmt.Errorf("invalid lexicon definition")
		}
	}
	main, _ := defs["main"].(map[string]any)
	switch main["type"] {
	case "space":
		_, err := ParseSpaceDeclaration(doc)
		return err
	case "permission-set":
		permissions, ok := main["permissions"].([]any)
		if !ok {
			return fmt.Errorf("permission set requires permissions array")
		}
		data, err := json.Marshal(main)
		if err != nil {
			return err
		}
		var ps lexschema.SchemaPermissionSet
		if err := json.Unmarshal(data, &ps); err != nil {
			return err
		}
		// Validate metadata with lexschema, leaving resource interpretation to
		// existing scope parsers (including the local space extension).
		ps.Permissions = nil
		if err := ps.CheckSchema(); err != nil {
			return err
		}
		for _, value := range permissions {
			p, ok := value.(map[string]any)
			if !ok || p["type"] != "permission" {
				return fmt.Errorf("invalid permission declaration")
			}
			if resource, ok := p["resource"].(string); !ok || resource == "" {
				return fmt.Errorf("invalid permission resource")
			}
		}
		return nil
	default:
		return fmt.Errorf("lexicon main must be a permission-set or space")
	}
}
