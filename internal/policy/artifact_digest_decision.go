package policy

import "modelevidenceops/internal/fault"

type strictArtifactDigestMatchesDecision struct {
	context Context
	code    string
	denied  bool
	message string
	err     error
}

func newStrictArtifactDigestMatchesDecision(context Context, code string) *strictArtifactDigestMatchesDecision {
	return &strictArtifactDigestMatchesDecision{context: context, code: code}
}

func (decision *strictArtifactDigestMatchesDecision) RequireTenant() {
	if decision.err != nil {
		return
	}
	if decision.context.TenantID == "" {
		decision.err = fault.New(fault.CodeInvalid, "policy."+decision.code, "tenant is required")
	}
}

func (decision *strictArtifactDigestMatchesDecision) RejectWhen(condition bool, message string) {
	if decision.err != nil || decision.denied || !condition {
		return
	}
	decision.denied = true
	decision.message = message
}

func (decision *strictArtifactDigestMatchesDecision) Result() (Result, error) {
	if decision.err != nil {
		return Result{}, decision.err
	}
	if decision.denied {
		return deny(decision.code, decision.message), nil
	}
	return allow("request satisfies " + decision.code), nil
}

func (decision *strictArtifactDigestMatchesDecision) Context() Context { return decision.context }
func (decision *strictArtifactDigestMatchesDecision) Code() string     { return decision.code }
func (decision *strictArtifactDigestMatchesDecision) Denied() bool     { return decision.denied }
func (decision *strictArtifactDigestMatchesDecision) Message() string  { return decision.message }
