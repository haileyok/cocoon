package server

import "github.com/labstack/echo/v4"

// addSpaceRoutes registers the Spaces (permissioned data) methods.
func (s *Server) addSpaceRoutes() {
	session := []echo.MiddlewareFunc{s.handleLegacySessionMiddleware, s.handleOauthSessionMiddleware}

	// query registers a space query. Its params are checked before any of
	// mws run, as the reference checks params before auth (space_params.go).
	query := func(nsid string, h echo.HandlerFunc, mws ...echo.MiddlewareFunc) {
		s.echo.GET("/xrpc/"+nsid, h, append([]echo.MiddlewareFunc{spaceParamsMiddleware(nsid)}, mws...)...)
	}

	// record writes: the caller's own repo
	s.echo.POST("/xrpc/com.atproto.space.createRecord", s.handleSpaceCreateRecord, session...)
	s.echo.POST("/xrpc/com.atproto.space.putRecord", s.handleSpacePutRecord, session...)
	s.echo.POST("/xrpc/com.atproto.space.deleteRecord", s.handleSpaceDeleteRecord, session...)
	s.echo.POST("/xrpc/com.atproto.space.applyWrites", s.handleSpaceApplyWrites, session...)
	query("com.atproto.space.listSpaces", s.handleSpaceListSpaces, session...)

	// reads: an account's own repo, or any repo with a space credential
	query("com.atproto.space.getRecord", s.handleSpaceGetRecord, s.spaceReadMiddleware)
	query("com.atproto.space.listRecords", s.handleSpaceListRecords, s.spaceReadMiddleware)
	query("com.atproto.space.listRepoOps", s.handleSpaceListRepoOps, s.spaceReadMiddleware)
	query("com.atproto.space.getLatestCommit", s.handleSpaceGetLatestCommit, s.spaceReadMiddleware)

	// space lifecycle and policy: the spaces an account governs
	s.echo.POST("/xrpc/com.atproto.space.createSpace", s.handleSpaceCreateSpace, session...)
	s.echo.POST("/xrpc/com.atproto.space.updateSpace", s.handleSpaceUpdateSpace, session...)
	s.echo.POST("/xrpc/com.atproto.space.deleteSpace", s.handleSpaceDeleteSpace, session...)
	s.echo.POST("/xrpc/com.atproto.space.removeWriter", s.handleSpaceRemoveWriter, session...)
	query("com.atproto.space.getSpace", s.handleSpaceGetSpace, session...)
	s.echo.POST("/xrpc/com.atproto.space.clearRecords", s.handleSpaceClearRecords, session...)
	s.echo.POST("/xrpc/com.atproto.memberspace.putMembers", s.handleMemberspacePutMembers, session...)
	s.echo.POST("/xrpc/com.atproto.memberspace.removeMembers", s.handleMemberspaceRemoveMembers, session...)
	query("com.atproto.memberspace.listMembers", s.handleMemberspaceListMembers, session...)

	// account migration: the host-side state of a space and an account's repo
	query("com.atproto.space.exportSpaceMeta", s.handleSpaceExportSpaceMeta, session...)
	s.echo.POST("/xrpc/com.atproto.space.importSpaceMeta", s.handleSpaceImportSpaceMeta, session...)
	s.echo.POST("/xrpc/com.atproto.space.importRepo", s.handleSpaceImportRepo, session...)

	// credentials
	query("com.atproto.space.getDelegationToken", s.handleSpaceGetDelegationToken, session...)
	// unauthenticated: a delegation token and client attestation, when the
	// space requires them, arrive in the request body
	s.echo.POST("/xrpc/com.atproto.space.authorizeSpaceSync", s.handleSpaceAuthorizeSpaceSync)
	// service auth from the space authority, verified in the handler
	s.echo.POST("/xrpc/com.atproto.space.notifyCredentialsRevoked", s.handleSpaceNotifyCredentialsRevoked)

	// sync: repo update notifications, the writer set and full-state recovery
	s.echo.POST("/xrpc/com.atproto.space.notifyRepoUpdate", s.handleSpaceNotifyRepoUpdate)
	query("com.atproto.space.listWriters", s.handleSpaceListWriters)
	query("com.atproto.space.getRepo", s.handleSpaceGetRepo, s.spaceReadMiddleware)

	// blobs
	query("com.atproto.space.getBlob", s.handleSpaceGetBlob, s.spaceReadMiddleware)
	query("com.atproto.space.listBlobs", s.handleSpaceListBlobs, s.spaceReadMiddleware)
}
