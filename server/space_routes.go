package server

import (
	"github.com/labstack/echo/v4"
)

// addSpaceRoutes registers the Spaces (permissioned data) methods.
func (s *Server) addSpaceRoutes() {
	session := []echo.MiddlewareFunc{s.handleLegacySessionMiddleware, s.handleOauthSessionMiddleware}

	// record writes: the caller's own repo
	s.handleMethod("com.atproto.space.createRecord", s.handleSpaceCreateRecord, session...)
	s.handleMethod("com.atproto.space.putRecord", s.handleSpacePutRecord, session...)
	s.handleMethod("com.atproto.space.deleteRecord", s.handleSpaceDeleteRecord, session...)
	s.handleMethod("com.atproto.space.applyWrites", s.handleSpaceApplyWrites, session...)
	s.handleMethod("com.atproto.space.listSpaces", s.handleSpaceListSpaces, session...)

	// reads: an account's own repo, or any repo with a space credential or the
	// admin password
	s.handleMethod("com.atproto.space.getRecord", s.handleSpaceGetRecord, s.spaceReadMiddleware)
	s.handleMethod("com.atproto.space.listRecords", s.handleSpaceListRecords, s.spaceReadMiddleware)
	s.handleMethod("com.atproto.space.listRepoOps", s.handleSpaceListRepoOps, s.spaceReadMiddleware)
	s.handleMethod("com.atproto.space.getLatestCommit", s.handleSpaceGetLatestCommit, s.spaceReadMiddleware)

	// space lifecycle and policy: the spaces an account governs
	s.handleMethod("com.atproto.space.createSpace", s.handleSpaceCreateSpace, session...)
	s.handleMethod("com.atproto.space.updateSpace", s.handleSpaceUpdateSpace, session...)
	s.handleMethod("com.atproto.space.deleteSpace", s.handleSpaceDeleteSpace, session...)
	s.handleMethod("com.atproto.space.removeWriter", s.handleSpaceRemoveWriter, session...)
	s.handleMethod("com.atproto.space.getSpace", s.handleSpaceGetSpace, session...)
	s.handleMethod("com.atproto.space.clearRecords", s.handleSpaceClearRecords, session...)
	s.handleMethod("com.atproto.memberspace.putMembers", s.handleMemberspacePutMembers, session...)
	s.handleMethod("com.atproto.memberspace.removeMembers", s.handleMemberspaceRemoveMembers, session...)
	s.handleMethod("com.atproto.memberspace.listMembers", s.handleMemberspaceListMembers, session...)

	// account migration: the host-side state of a space and an account's repo
	s.handleMethod("com.atproto.space.exportSpaceMeta", s.handleSpaceExportSpaceMeta, session...)
	s.handleMethod("com.atproto.space.importSpaceMeta", s.handleSpaceImportSpaceMeta, session...)
	s.handleMethod("com.atproto.space.importRepo", s.handleSpaceImportRepo, session...)

	// credentials
	s.handleMethod("com.atproto.space.getDelegationToken", s.handleSpaceGetDelegationToken, session...)
	// unauthenticated: a delegation token and client attestation, when the
	// space requires them, arrive in the request body
	s.handleMethod("com.atproto.space.authorizeSpaceSync", s.handleSpaceAuthorizeSpaceSync)
	// service auth from the space authority
	s.handleMethod("com.atproto.space.notifyCredentialsRevoked", s.handleSpaceNotifyCredentialsRevoked, s.spaceServiceAuth("com.atproto.space.notifyCredentialsRevoked"))

	// sync: repo update notifications, the writer set and full-state recovery
	s.handleMethod("com.atproto.space.notifyRepoUpdate", s.handleSpaceNotifyRepoUpdate, s.spaceServiceAuth(lxmNotifyRepoUpdate))
	s.handleMethod("com.atproto.space.listWriters", s.handleSpaceListWriters)
	s.handleMethod("com.atproto.space.getRepo", s.handleSpaceGetRepo, s.spaceReadMiddleware)

	// blobs
	s.handleMethod("com.atproto.space.getBlob", s.handleSpaceGetBlob, s.spaceReadMiddleware)
	s.handleMethod("com.atproto.space.listBlobs", s.handleSpaceListBlobs, s.spaceReadMiddleware)
}
