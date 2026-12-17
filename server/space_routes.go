package server

import (
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// addSpaceRoutes registers the Spaces (permissioned data) methods.
func (s *Server) addSpaceRoutes() {
	session := []echo.MiddlewareFunc{s.handleLegacySessionMiddleware, s.handleOauthSessionMiddleware}

	handle := func(nsid string, h echo.HandlerFunc, auth ...echo.MiddlewareFunc) {
		xrpc.Handle(s.echo, nsid, limitBody(h), auth...)
	}

	// record writes: the caller's own repo
	handle("com.atproto.space.createRecord", s.handleSpaceCreateRecord, session...)
	handle("com.atproto.space.putRecord", s.handleSpacePutRecord, session...)
	handle("com.atproto.space.deleteRecord", s.handleSpaceDeleteRecord, session...)
	handle("com.atproto.space.applyWrites", s.handleSpaceApplyWrites, session...)
	handle("com.atproto.space.listSpaces", s.handleSpaceListSpaces, session...)

	// reads: an account's own repo, or any repo with a space credential
	handle("com.atproto.space.getRecord", s.handleSpaceGetRecord, s.spaceReadMiddleware)
	handle("com.atproto.space.listRecords", s.handleSpaceListRecords, s.spaceReadMiddleware)
	handle("com.atproto.space.listRepoOps", s.handleSpaceListRepoOps, s.spaceReadMiddleware)
	handle("com.atproto.space.getLatestCommit", s.handleSpaceGetLatestCommit, s.spaceReadMiddleware)

	// space lifecycle and policy: the spaces an account governs
	handle("com.atproto.space.createSpace", s.handleSpaceCreateSpace, session...)
	handle("com.atproto.space.updateSpace", s.handleSpaceUpdateSpace, session...)
	handle("com.atproto.space.deleteSpace", s.handleSpaceDeleteSpace, session...)
	handle("com.atproto.space.removeWriter", s.handleSpaceRemoveWriter, session...)
	handle("com.atproto.space.getSpace", s.handleSpaceGetSpace, session...)
	handle("com.atproto.space.clearRecords", s.handleSpaceClearRecords, session...)
	handle("com.atproto.memberspace.putMembers", s.handleMemberspacePutMembers, session...)
	handle("com.atproto.memberspace.removeMembers", s.handleMemberspaceRemoveMembers, session...)
	handle("com.atproto.memberspace.listMembers", s.handleMemberspaceListMembers, session...)

	// account migration: the host-side state of a space and an account's repo
	handle("com.atproto.space.exportSpaceMeta", s.handleSpaceExportSpaceMeta, session...)
	handle("com.atproto.space.importSpaceMeta", s.handleSpaceImportSpaceMeta, session...)
	handle("com.atproto.space.importRepo", s.handleSpaceImportRepo, session...)

	// credentials
	handle("com.atproto.space.getDelegationToken", s.handleSpaceGetDelegationToken, session...)
	// unauthenticated: a delegation token and client attestation, when the
	// space requires them, arrive in the request body
	handle("com.atproto.space.authorizeSpaceSync", s.handleSpaceAuthorizeSpaceSync)
	// service auth from the space authority
	handle("com.atproto.space.notifyCredentialsRevoked", s.handleSpaceNotifyCredentialsRevoked, s.spaceServiceAuth("com.atproto.space.notifyCredentialsRevoked"))

	// sync: repo update notifications, the writer set and full-state recovery
	handle(lxmNotifyRepoUpdate, s.handleSpaceNotifyRepoUpdate, s.spaceServiceAuth(lxmNotifyRepoUpdate))
	handle("com.atproto.space.listWriters", s.handleSpaceListWriters)
	handle("com.atproto.space.getRepo", s.handleSpaceGetRepo, s.spaceReadMiddleware)

	// blobs
	handle("com.atproto.space.getBlob", s.handleSpaceGetBlob, s.spaceReadMiddleware)
	handle("com.atproto.space.listBlobs", s.handleSpaceListBlobs, s.spaceReadMiddleware)
}
