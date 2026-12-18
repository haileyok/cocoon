package identity

import (
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
)

const cacheTime = 5 * time.Minute

type MemCache struct {
	docs *untrusted.Cache[*DidDoc]
	dids *untrusted.Cache[string]
	// The documents of the services that this server is configured with. They are
	// needed all the time, so what others look up doesn't push them out.
	configured     map[string]bool
	configuredDocs *untrusted.Cache[*DidDoc]
}

// NewMemCache keeps up to size documents and as many handles for a while. The services
// in configured, each a DID with or without a #service, have a place of their own.
//
// A document can be of any size, so there is a limit in bytes as well: that of the
// reference's memory cache, 32 MB in all and 64 KB for one. One that isn't kept is
// fetched again each time.
func NewMemCache(size int, configured ...string) *MemCache {
	mc := &MemCache{
		docs:           untrusted.NewCache[*DidDoc](untrusted.Limits{Entries: size, Bytes: 32 << 20, EntryBytes: 64 << 10}),
		dids:           untrusted.NewCache[string](untrusted.Limits{Entries: size, Bytes: 32 << 20, EntryBytes: 64 << 10}),
		configured:     map[string]bool{},
		configuredDocs: untrusted.NewCache[*DidDoc](untrusted.Limits{Entries: len(configured) + 1, Bytes: 32 << 20, EntryBytes: 8 << 20}),
	}
	for _, service := range configured {
		did, _, _ := strings.Cut(service, "#")
		mc.configured[did] = true
	}
	return mc
}

func (mc *MemCache) docsFor(did string) *untrusted.Cache[*DidDoc] {
	if mc.configured[did] {
		return mc.configuredDocs
	}
	return mc.docs
}

func (mc *MemCache) GetDoc(did string) (*DidDoc, bool) {
	return mc.docsFor(did).Get(did)
}

func (mc *MemCache) PutDoc(did string, doc *DidDoc) error {
	mc.docsFor(did).Put(did, doc, doc.memory(), cacheTime)
	return nil
}

func (mc *MemCache) BustDoc(did string) error {
	mc.docsFor(did).Remove(did)
	return nil
}

func (mc *MemCache) GetDid(handle string) (string, bool) {
	return mc.dids.Get(handle)
}

func (mc *MemCache) PutDid(handle string, did string) error {
	mc.dids.Put(handle, did, len(did), cacheTime)
	return nil
}

func (mc *MemCache) BustDid(handle string) error {
	mc.dids.Remove(handle)
	return nil
}
