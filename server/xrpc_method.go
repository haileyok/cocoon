package server

import (
	"strings"

	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

// xrpcMethod returns the XRPC method the request was routed to. It accepts only
// a plain NSID path. Echo routes on the raw path when one is set, so refusing
// anything percent-encoded means the name checked here is the name that is
// served (or proxied).
func xrpcMethod(e echo.Context) (string, bool) {
	u := e.Request().URL
	if u.RawPath != "" {
		return "", false
	}
	method, ok := strings.CutPrefix(u.Path, "/xrpc/")
	if !ok {
		return "", false
	}
	if _, err := atmos.ParseNSID(method); err != nil {
		return "", false
	}
	return method, true
}

// protectedMethods are account-management methods that must be called directly
// with a session: never with a service token, never minted into one, and never
// proxied. Copied from the reference PDS (pipethrough.ts PROTECTED_METHODS),
// which matches them case-insensitively.
var protectedMethods = func() map[string]bool {
	m := map[string]bool{}
	for _, lxm := range []string{
		"com.atproto.admin.sendEmail",
		"com.atproto.identity.requestPlcOperationSignature",
		"com.atproto.identity.signPlcOperation",
		"com.atproto.identity.updateHandle",
		"com.atproto.server.activateAccount",
		"com.atproto.server.confirmEmail",
		"com.atproto.server.createAppPassword",
		"com.atproto.server.deactivateAccount",
		"com.atproto.server.getAccountInviteCodes",
		"com.atproto.server.getSession",
		"com.atproto.server.listAppPasswords",
		"com.atproto.server.requestAccountDelete",
		"com.atproto.server.requestEmailConfirmation",
		"com.atproto.server.requestEmailUpdate",
		"com.atproto.server.revokeAppPassword",
		"com.atproto.server.updateEmail",
	} {
		m[strings.ToLower(lxm)] = true
	}
	return m
}()

func isProtectedMethod(lxm string) bool {
	return protectedMethods[strings.ToLower(lxm)]
}

// serviceTokenMethods are the methods on this PDS that accept a user's own
// service-auth token in place of a session, as in the reference PDS: blob
// upload (authorizationOrUserServiceAuth). createAccount takes one too, but
// validates it itself. Anywhere else a service token would bypass the scopes
// of the OAuth grant that minted it through getServiceAuth.
var serviceTokenMethods = map[string]bool{
	"com.atproto.repo.uploadBlob": true,
}

// isPrivilegedMethod reports whether an app password has to be a privileged
// one for a method to be proxied, or a service token made for it. Copied from
// the reference PDS (pipethrough.ts isPrivilegedMethod).
func isPrivilegedMethod(lxm string) bool {
	return isChatMethod(lxm) || strings.EqualFold(lxm, "com.atproto.server.createAccount")
}

// isChatMethod matches the chat.bsky namespace case-insensitively, as the
// reference PDS does, so a case-mutated name can't slip past transition:generic.
func isChatMethod(lxm string) bool {
	return strings.HasPrefix(strings.ToLower(lxm), "chat.bsky.")
}
