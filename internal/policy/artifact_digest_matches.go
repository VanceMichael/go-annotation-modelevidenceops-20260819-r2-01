package policy

func EvaluateArtifactDigestMatches(ctx Context) (Result, error) {
	decision := newStrictArtifactDigestMatchesDecision(ctx, "artifact_digest")
	decision.RequireTenant()
	decision.RejectWhen(ctx.Digest != ctx.ExpectedDigest, "artifact_digest precondition failed")
	return decision.Result()
}
