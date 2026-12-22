package scopes

import (
	"reflect"
	"testing"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		raw  string
		want *Scope
	}{
		{"atproto", &Scope{Raw: "atproto", Resource: ResourceAtproto}},
		{"transition:generic", &Scope{Raw: "transition:generic", Resource: ResourceTransition, Transition: "generic"}},
		{"transition:email", &Scope{Raw: "transition:email", Resource: ResourceTransition, Transition: "email"}},
		{"transition:chat.bsky", &Scope{Raw: "transition:chat.bsky", Resource: ResourceTransition, Transition: "chat.bsky"}},
		{
			"repo:app.bsky.feed.post",
			&Scope{Raw: "repo:app.bsky.feed.post", Resource: ResourceRepo, Collections: []string{"app.bsky.feed.post"}, Actions: []string{"create", "update", "delete"}},
		},
		{
			"repo:app.bsky.feed.post?action=create",
			&Scope{Raw: "repo:app.bsky.feed.post?action=create", Resource: ResourceRepo, Collections: []string{"app.bsky.feed.post"}, Actions: []string{"create"}},
		},
		{
			"repo:*",
			&Scope{Raw: "repo:*", Resource: ResourceRepo, Collections: []string{"*"}, Actions: []string{"create", "update", "delete"}},
		},
		{
			"rpc:app.bsky.feed.getFeed?aud=did:web:api.bsky.app%23svc_appview",
			&Scope{Raw: "rpc:app.bsky.feed.getFeed?aud=did:web:api.bsky.app%23svc_appview", Resource: ResourceRPC, Lxm: []string{"app.bsky.feed.getFeed"}, Aud: "did:web:api.bsky.app#svc_appview"},
		},
		{
			"rpc:*?aud=did:web:api.bsky.app%23svc_appview",
			&Scope{Raw: "rpc:*?aud=did:web:api.bsky.app%23svc_appview", Resource: ResourceRPC, Lxm: []string{"*"}, Aud: "did:web:api.bsky.app#svc_appview"},
		},
		{
			"include:site.standard.authFull",
			&Scope{Raw: "include:site.standard.authFull", Resource: ResourceInclude, Nsid: "site.standard.authFull"},
		},
		{
			"include:site.standard.authFull?aud=did:web:api.bsky.app%23svc",
			&Scope{Raw: "include:site.standard.authFull?aud=did:web:api.bsky.app%23svc", Resource: ResourceInclude, Nsid: "site.standard.authFull", Aud: "did:web:api.bsky.app#svc"},
		},
		{
			"include?nsid=site.standard.authFull",
			&Scope{Raw: "include?nsid=site.standard.authFull", Resource: ResourceInclude, Nsid: "site.standard.authFull"},
		},
		{
			"include?nsid=site.standard.authFull&aud=did:web:api.bsky.app%23svc",
			&Scope{Raw: "include?nsid=site.standard.authFull&aud=did:web:api.bsky.app%23svc", Resource: ResourceInclude, Nsid: "site.standard.authFull", Aud: "did:web:api.bsky.app#svc"},
		},
		{
			"blob:image/*",
			&Scope{Raw: "blob:image/*", Resource: ResourceBlob, Accept: []string{"image/*"}},
		},
		{
			"blob:IMAGE/PNG",
			&Scope{Raw: "blob:IMAGE/PNG", Resource: ResourceBlob, Accept: []string{"image/png"}},
		},
		{
			"account:email",
			&Scope{Raw: "account:email", Resource: ResourceAccount, Attr: "email", Action: "read"},
		},
		{
			"account:repo?action=manage",
			&Scope{Raw: "account:repo?action=manage", Resource: ResourceAccount, Attr: "repo", Action: "manage"},
		},
		{
			"account:email?action=manage",
			&Scope{Raw: "account:email?action=manage", Resource: ResourceAccount, Attr: "email", Action: "manage"},
		},
		{
			"account:status?action=manage",
			&Scope{Raw: "account:status?action=manage", Resource: ResourceAccount, Attr: "status", Action: "manage"},
		},
		{
			"account:email?action=read&action=manage",
			&Scope{Raw: "account:email?action=read&action=manage", Resource: ResourceAccount, Attr: "email", Action: "manage"},
		},
		// Either part of a scope may be percent-encoded.
		{
			"repo:app.bsky.feed%2Epost",
			&Scope{Raw: "repo:app.bsky.feed%2Epost", Resource: ResourceRepo, Collections: []string{"app.bsky.feed.post"}, Actions: []string{"create", "update", "delete"}},
		},
		{
			"include?nsid=site.standard.authFull",
			&Scope{Raw: "include?nsid=site.standard.authFull", Resource: ResourceInclude, Nsid: "site.standard.authFull"},
		},
		{
			"identity:*",
			&Scope{Raw: "identity:*", Resource: ResourceIdentity, Attr: "*"},
		},
		// The attr parameter may be given as a query parameter instead of
		// positionally (e.g. this is the form @atcute/oauth-types emits)
		{
			"account?attr=email",
			&Scope{Raw: "account?attr=email", Resource: ResourceAccount, Attr: "email", Action: "read"},
		},
		{
			"account?attr=email&action=read",
			&Scope{Raw: "account?attr=email&action=read", Resource: ResourceAccount, Attr: "email", Action: "read"},
		},
		{
			"account?attr=repo&action=manage",
			&Scope{Raw: "account?attr=repo&action=manage", Resource: ResourceAccount, Attr: "repo", Action: "manage"},
		},
		{
			"identity?attr=handle",
			&Scope{Raw: "identity?attr=handle", Resource: ResourceIdentity, Attr: "handle"},
		},
		{
			"identity?attr=*",
			&Scope{Raw: "identity?attr=*", Resource: ResourceIdentity, Attr: "*"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, err := Parse(tt.raw)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tt.raw, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Parse(%q) = %+v, want %+v", tt.raw, got, tt.want)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	invalid := []string{
		"",
		"bogus",
		"transition:bogus",
		"transition:",
		"repo",
		"repo:not a nsid",
		"repo:app.bsky.feed.post?action=*",
		"repo:app.bsky.feed.post?action=bogus",
		"rpc:app.bsky.feed.getFeed", // missing aud
		"rpc:*?aud=*",
		"rpc:not a nsid?aud=did:web:x",
		"include",
		"include:not_a_valid_nsid",
		"include:",
		"include?nsid=",
		"include?nsid=not_a_valid_nsid",
		"include?aud=did:web:api.bsky.app%23svc",
		"include:?nsid=site.standard.authFull",
		"include:site.standard.authFull?nsid=site.standard.authFull",
		"include?nsid=site.standard.authFull&nsid=com.example.other",
		"account:bogus",
		"account:email?action=read&action=bogus",
		"repo:%zz",
		"include:site.standard.authFull?nsid=site.standard.authFull",
		"identity:bogus",
		"account",
		"account?action=read",
		"account?attr=bogus",
		"account:?attr=email",
		"account:email?attr=repo",
		"identity",
		"identity?attr=bogus",
		"identity:?attr=handle",
		"identity:handle?attr=*",
		"blob:image/p*",
		"blob:im*age/*",
		"blob:*/png",
		"blob:image/png;quality=high",
		"blob:not-a-mime-type",
	}

	for _, raw := range invalid {
		t.Run(raw, func(t *testing.T) {
			if _, err := Parse(raw); err == nil {
				t.Fatalf("Parse(%q) expected error, got nil", raw)
			}
		})
	}
}

func TestAllowsRepoWrite(t *testing.T) {
	tests := []struct {
		scope      string
		collection string
		action     string
		want       bool
	}{
		{"repo:app.bsky.feed.post", "app.bsky.feed.post", "create", true},
		{"repo:app.bsky.feed.post", "app.bsky.feed.post", "delete", true},
		{"repo:app.bsky.feed.post?action=create", "app.bsky.feed.post", "delete", false},
		{"repo:app.bsky.feed.post", "app.bsky.feed.like", "create", false},
		{"repo:*", "anything.at.all", "update", true},
		{"rpc:app.bsky.feed.getFeed?aud=did:web:x", "app.bsky.feed.post", "create", false},
	}
	for _, tt := range tests {
		t.Run(tt.scope, func(t *testing.T) {
			sc, err := Parse(tt.scope)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := sc.AllowsRepoWrite(tt.collection, tt.action); got != tt.want {
				t.Fatalf("AllowsRepoWrite(%q,%q) = %v, want %v", tt.collection, tt.action, got, tt.want)
			}
		})
	}
}

func TestAllowsAccount(t *testing.T) {
	tests := []struct {
		scope, attr, action string
		want                bool
	}{
		{"account:email", "email", "read", true},
		{"account:email", "email", "manage", false},
		{"account:email?action=manage", "email", "manage", true},
		{"account:email?action=manage", "email", "read", true},
		{"account:email?action=manage", "repo", "read", false},
		{"account:repo?action=manage", "email", "read", false},
		{"identity:handle", "email", "read", false},
	}
	for _, tt := range tests {
		t.Run(tt.scope+"_"+tt.attr+"_"+tt.action, func(t *testing.T) {
			sc, err := Parse(tt.scope)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := sc.AllowsAccount(tt.attr, tt.action); got != tt.want {
				t.Fatalf("AllowsAccount(%q, %q) = %v, want %v", tt.attr, tt.action, got, tt.want)
			}
		})
	}
}

func TestAllowsIdentity(t *testing.T) {
	tests := []struct {
		scope, attr string
		want        bool
	}{
		{"identity:handle", "handle", true},
		{"identity:handle", "email", false},
		{"identity:*", "handle", true},
		{"identity:*", "anything", true},
		{"account:email", "email", false},
	}
	for _, tt := range tests {
		t.Run(tt.scope+"_"+tt.attr, func(t *testing.T) {
			sc, err := Parse(tt.scope)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := sc.AllowsIdentity(tt.attr); got != tt.want {
				t.Fatalf("AllowsIdentity(%q) = %v, want %v", tt.attr, got, tt.want)
			}
		})
	}
}

func TestAllowsBlob(t *testing.T) {
	tests := []struct {
		scope, mediaType string
		want             bool
	}{
		{"blob:image/png", "image/png", true},
		{"blob:image/png", "IMAGE/PNG", true},
		{"blob:image/png", "image/jpeg", false},
		{"blob:image/*", "image/png", true},
		{"blob:image/*", "video/mp4", false},
		{"blob:*/*", "application/octet-stream", true},
		{"blob:*/*", "invalid", false},
		{"blob:*/*", "image/png; charset=utf-8", false},
		{"account:email", "image/png", false},
	}
	for _, tt := range tests {
		t.Run(tt.scope+"_"+tt.mediaType, func(t *testing.T) {
			sc, err := Parse(tt.scope)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := sc.AllowsBlob(tt.mediaType); got != tt.want {
				t.Fatalf("AllowsBlob(%q) = %v, want %v", tt.mediaType, got, tt.want)
			}
		})
	}
}
