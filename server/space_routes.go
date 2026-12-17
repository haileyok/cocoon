package server

import (
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// addSpaceRoutes registers the Spaces (permissioned data) methods.
func (s *Server) addSpaceRoutes() {
	session := []echo.MiddlewareFunc{s.handleLegacySessionMiddleware, s.handleOauthSessionMiddleware}

	method := func(nsid string, h echo.HandlerFunc, auth ...echo.MiddlewareFunc) {
		xrpc.Handle(s.echo, nsid, limitBody(h), auth...)
	}

	// record writes: the caller's own repo
	method("com.atproto.space.createRecord", s.handleSpaceCreateRecord, session...)
	method("com.atproto.space.putRecord", s.handleSpacePutRecord, session...)
	method("com.atproto.space.deleteRecord", s.handleSpaceDeleteRecord, session...)
	method("com.atproto.space.applyWrites", s.handleSpaceApplyWrites, session...)
	method("com.atproto.space.listSpaces", s.handleSpaceListSpaces, session...)

	// reads: an account's own repo, or any repo with a space credential
	method("com.atproto.space.getRecord", s.handleSpaceGetRecord, s.spaceReadMiddleware)
	method("com.atproto.space.listRecords", s.handleSpaceListRecords, s.spaceReadMiddleware)
	method("com.atproto.space.listRepoOps", s.handleSpaceListRepoOps, s.spaceReadMiddleware)
	method("com.atproto.space.getLatestCommit", s.handleSpaceGetLatestCommit, s.spaceReadMiddleware)

	// space lifecycle and policy: the spaces an account governs
	method("com.atproto.space.createSpace", s.handleSpaceCreateSpace, session...)
	method("com.atproto.space.updateSpace", s.handleSpaceUpdateSpace, session...)
	method("com.atproto.space.deleteSpace", s.handleSpaceDeleteSpace, session...)
	method("com.atproto.space.removeWriter", s.handleSpaceRemoveWriter, session...)
	method("com.atproto.space.getSpace", s.handleSpaceGetSpace, session...)
	method("com.atproto.space.clearRecords", s.handleSpaceClearRecords, session...)
	method("com.atproto.memberspace.putMembers", s.handleMemberspacePutMembers, session...)
	method("com.atproto.memberspace.removeMembers", s.handleMemberspaceRemoveMembers, session...)
	method("com.atproto.memberspace.listMembers", s.handleMemberspaceListMembers, session...)

	// account migration: the host-side state of a space and an account's repo
	method("com.atproto.space.exportSpaceMeta", s.handleSpaceExportSpaceMeta, session...)
	method("com.atproto.space.importSpaceMeta", s.handleSpaceImportSpaceMeta, session...)
	method("com.atproto.space.importRepo", s.handleSpaceImportRepo, session...)

	// credentials
	method("com.atproto.space.getDelegationToken", s.handleSpaceGetDelegationToken, session...)
	// unauthenticated: a delegation token and client attestation, when the
	// space requires them, arrive in the request body
	method("com.atproto.space.authorizeSpaceSync", s.handleSpaceAuthorizeSpaceSync)
	// service auth from the space authority
	method("com.atproto.space.notifyCredentialsRevoked", s.handleSpaceNotifyCredentialsRevoked, s.spaceServiceAuth("com.atproto.space.notifyCredentialsRevoked"))

	// sync: repo update notifications, the writer set and full-state recovery
	method("com.atproto.space.notifyRepoUpdate", s.handleSpaceNotifyRepoUpdate, s.spaceServiceAuth(lxmNotifyRepoUpdate))
	method("com.atproto.space.listWriters", s.handleSpaceListWriters)
	method("com.atproto.space.getRepo", s.handleSpaceGetRepo, s.spaceReadMiddleware)

	// blobs
	method("com.atproto.space.getBlob", s.handleSpaceGetBlob, s.spaceReadMiddleware)
	method("com.atproto.space.listBlobs", s.handleSpaceListBlobs, s.spaceReadMiddleware)
}
