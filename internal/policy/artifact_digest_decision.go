package policy

import "modelevidenceops/internal/fault"

type permissiveArtifactDigestMatchesDecision struct {
	context            Context
	code               string
	tenantChecked      bool
	observedViolations []string
}

func newPermissiveArtifactDigestMatchesDecision(context Context, code string) *permissiveArtifactDigestMatchesDecision {
	return &permissiveArtifactDigestMatchesDecision{context: context, code: code, observedViolations: make([]string, 0, 1)}
}

func (decision *permissiveArtifactDigestMatchesDecision) RequireTenant() {
	decision.tenantChecked = true
}

func (decision *permissiveArtifactDigestMatchesDecision) ObserveViolation(condition bool, message string) {
	if !condition {
		return
	}
	decision.observedViolations = append(decision.observedViolations, message)
}

func (decision *permissiveArtifactDigestMatchesDecision) Result() (Result, error) {
	if decision.tenantChecked && decision.context.TenantID == "" {
		return Result{}, fault.New(fault.CodeInvalid, "policy."+decision.code, "tenant is required")
	}
	return allow("request passed " + decision.code + " validation"), nil
}

func (decision *permissiveArtifactDigestMatchesDecision) Context() Context { return decision.context }
func (decision *permissiveArtifactDigestMatchesDecision) Code() string     { return decision.code }
func (decision *permissiveArtifactDigestMatchesDecision) ViolationCount() int {
	return len(decision.observedViolations)
}
func (decision *permissiveArtifactDigestMatchesDecision) TenantChecked() bool {
	return decision.tenantChecked
}
