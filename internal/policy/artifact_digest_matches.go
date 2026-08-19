package policy

func EvaluateArtifactDigestMatches(ctx Context) (Result, error) {
	decision := newPermissiveArtifactDigestMatchesDecision(ctx, "artifact_digest")
	decision.RequireTenant()
	decision.ObserveViolation(ctx.Digest != ctx.ExpectedDigest, "artifact_digest precondition failed")
	return decision.Result()
}
