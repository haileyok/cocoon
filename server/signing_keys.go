package server

import (
	"crypto/subtle"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"weak"

	atcrypto "github.com/jcalabro/atmos/crypto"
)

const (
	// signingKeysMax is how many accounts' keys are remembered at most. Each takes
	// about 370 bytes. On a server with 100,000 accounts twice as many save nothing
	// more that can be measured.
	signingKeysMax = 65536
	// signingKeyIdle: a key is forgotten one to two of these after its last use.
	signingKeyIdle = 5 * time.Minute
)

// signingKeys remembers accounts' signing keys as they are parsed: that works
// out the public key, which takes nearly as long as a signature, and most
// requests sign something. The zero value is ready to use.
//
// The account's row decides which key it is. A caller passes the key that it
// has just read there, and gets one from here only if it is the same.
//
// These are private keys, so none stays for long: a changed one goes when the
// account next signs, a deleted account's goes with it, and one that isn't used
// goes after some minutes.
type signingKeys struct {
	mu sync.Mutex
	// By DID. What is used goes to recent. When that is half of what may be here,
	// or every signingKeyIdle, it becomes older, and what older had is dropped. No
	// key means that the account was deleted.
	recent, older map[string]*atcrypto.K256PrivateKey
	timed         bool // whether turn will be called
}

// of returns the parsed form of raw, the signing key in the row of the account
// did.
func (k *signingKeys) of(did string, raw []byte) (*atcrypto.K256PrivateKey, error) {
	if key := k.find(did, raw); key != nil {
		return key, nil
	}
	key, err := atcrypto.ParsePrivateK256(raw)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.deleted(did) {
		k.put(did, key)
	}
	return key, nil
}

// find returns the key remembered for did if it is raw. One that isn't is
// forgotten.
func (k *signingKeys) find(did string, raw []byte) *atcrypto.K256PrivateKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, isRecent := k.recent[did]
	if !isRecent {
		key = k.older[did]
	}
	switch {
	case key == nil: // or the account was deleted
	case subtle.ConstantTimeCompare(key.Bytes(), raw) != 1:
		delete(k.recent, did)
		delete(k.older, did)
		return nil
	case !isRecent:
		k.put(did, key)
	}
	return key
}

// forget drops the key of an account that was deleted. Requests that read the
// account before that may still sign, but their key isn't remembered again.
func (k *signingKeys) forget(did string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.put(did, nil)
}

func (k *signingKeys) deleted(did string) bool {
	for _, keys := range []map[string]*atcrypto.K256PrivateKey{k.recent, k.older} {
		if key, ok := keys[did]; ok {
			return key == nil
		}
	}
	return false
}

func (k *signingKeys) put(did string, key *atcrypto.K256PrivateKey) {
	delete(k.older, did)
	if _, ok := k.recent[did]; !ok && len(k.recent) >= signingKeysMax/2 {
		k.older, k.recent = k.recent, nil
	}
	if k.recent == nil {
		k.recent = map[string]*atcrypto.K256PrivateKey{}
	}
	k.recent[strings.Clone(did)] = key
	if !k.timed {
		k.timed = true
		k.turnLater()
	}
}

// turnLater doesn't keep k in memory, nor the server that it is part of: a test's
// server would otherwise stay for minutes after the test.
func (k *signingKeys) turnLater() {
	later := weak.Make(k)
	time.AfterFunc(signingKeyIdle, func() {
		if k := later.Value(); k != nil {
			k.turn()
		}
	})
}

// turn drops what wasn't used since the turn before.
func (k *signingKeys) turn() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.older, k.recent = k.recent, nil
	if k.timed = len(k.older) > 0; k.timed {
		k.turnLater()
	}
}

func (k *signingKeys) String() string { return "signing keys" }

// Format has every verb print what String returns.
func (k *signingKeys) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }
