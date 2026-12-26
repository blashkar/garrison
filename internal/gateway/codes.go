package gateway

import (
	"slices"

	"github.com/blashkar/portcullis/engine"
)

// Reason codes: every decision the gateway denies carries one in its audit
// record, next to the human-readable reason. The set is fixed, so reports
// count refusals by code, never by matching reason text. A code names the
// stage that refused and why; the reason adds the specifics.
const (
	CodeRequestTooLarge        = "request.too_large"
	CodeRequestMethod          = "request.method_not_allowed"
	CodeRequestEncoded         = "request.encoded"
	CodeNoCertificate          = "identity.no_certificate"
	CodeNoSPIFFEID             = "identity.no_spiffe_id"
	CodeUnknownCaller          = "registry.unknown_caller"
	CodeModelNotAllowed        = "registry.model_not_allowed"
	CodeModelRoute             = "model.route_not_allowed"
	CodeModelNotListed         = "model.not_listed"
	CodeModelRequest           = "model.bad_request"
	CodeModelBusy              = "model.busy"
	CodeProtocolSwitch         = "request.protocol_switch"
	CodeA2ARoute               = "a2a.route_not_allowed"
	CodeA2AMethod              = "a2a.method_not_allowed"
	CodeA2AField               = "a2a.field_not_allowed"
	CodeBodyUnreadable         = "request.body_unreadable"
	CodeToolsNotAllowed        = "registry.tools_not_allowed"
	CodeToolNotAllowed         = "registry.tool_not_allowed"
	CodeDelegationNotAllowed   = "registry.delegation_not_allowed"
	CodeTestControlsNotAllowed = "registry.test_controls_not_allowed"
	CodeUnknownAgent           = "route.unknown_agent"
	CodeUnknownRoute           = "route.unknown"
	CodeAmbiguousJSON          = "json.ambiguous"
	CodeNotSingleRequest       = "json.not_single_request"
	CodeMCPMethod              = "mcp.method_not_allowed"
	CodeScopeUnavailable       = "scope.unavailable"
	CodeNoToken                = "token.missing"
	CodeInvalidToken           = "token.invalid"
	CodeOpNotInScope           = "token.op_not_in_scope"
	CodeDelegationFailed       = "token.delegation_failed"
	CodeUnknownTool            = "catalog.unknown_tool"
	CodeUnknownArgument        = "catalog.unknown_argument"
	CodeUnpinnedDestination    = "sink.unpinned_destination"
	CodeToolNotOffered         = "portcullis.tool_not_offered"
	CodeDeniedBefore           = "sink.denied_before"
	CodeHoldLimit              = "sink.hold_limit"
	CodeNotAnApprover          = "registry.not_an_approver"
	CodeApproverRoutesOnly     = "registry.approver_routes_only"
	CodeNotWaiting             = "approval.not_waiting"
	CodeBadDecision            = "approval.bad_decision"
	CodeBadList                = "approval.bad_list"
)

// Codes is every reason code, for tests and reports.
var Codes = []string{
	CodeRequestTooLarge, CodeRequestMethod, CodeRequestEncoded, CodeNoCertificate, CodeNoSPIFFEID, CodeUnknownCaller,
	CodeModelNotAllowed, CodeToolsNotAllowed, CodeToolNotAllowed, CodeDelegationNotAllowed,
	CodeTestControlsNotAllowed, CodeUnknownAgent, CodeUnknownRoute, CodeAmbiguousJSON,
	CodeNotSingleRequest, CodeMCPMethod, CodeScopeUnavailable, CodeNoToken, CodeInvalidToken,
	CodeOpNotInScope, CodeDelegationFailed, CodeUnknownTool, CodeUnknownArgument, CodeUnpinnedDestination,
	CodeToolNotOffered, CodeDeniedBefore, CodeHoldLimit, CodeNotAnApprover, CodeApproverRoutesOnly,
	CodeNotWaiting, CodeBadDecision, CodeBadList, CodeModelRoute, CodeModelNotListed, CodeModelRequest,
	CodeModelBusy, CodeBodyUnreadable, CodeProtocolSwitch,
	CodeA2ARoute, CodeA2AMethod, CodeA2AField,
}

// AllCodes is every code a denial can carry: garrison's, and those of
// portcullis's engine, which a call it refuses keeps.
func AllCodes() []string {
	all := slices.Clone(Codes)
	for _, c := range engine.Codes() {
		all = append(all, string(c))
	}
	return all
}
