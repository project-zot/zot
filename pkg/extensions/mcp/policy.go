package mcp

import (
	"slices"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
)

// AccessDecision is the result of checking a caller against the MCP access policy.
type AccessDecision int

const (
	// AccessAllowed means the caller may use the MCP endpoint.
	AccessAllowed AccessDecision = iota
	// AccessUnauthenticated means the caller is anonymous and anonymous access is not allowed.
	AccessUnauthenticated
	// AccessForbidden means the caller is authenticated but not admitted by the allowlists.
	AccessForbidden
)

// CheckAccess decides whether the caller described by uac may use the MCP endpoint at all.
// The policy only narrows access: which repositories a caller can read is still decided by
// zot's access control for every result.
func CheckAccess(access *extconf.MCPAccessConfig, uac *reqCtx.UserAccessControl) AccessDecision {
	if access == nil {
		access = &extconf.MCPAccessConfig{}
	}

	if uac.IsAnonymous() {
		if access.AllowAnonymous {
			return AccessAllowed
		}

		return AccessUnauthenticated
	}

	if len(access.AllowedUsers) == 0 && len(access.AllowedGroups) == 0 {
		return AccessAllowed
	}

	if slices.Contains(access.AllowedUsers, uac.GetUsername()) {
		return AccessAllowed
	}

	for _, group := range uac.GetGroups() {
		if slices.Contains(access.AllowedGroups, group) {
			return AccessAllowed
		}
	}

	return AccessForbidden
}
