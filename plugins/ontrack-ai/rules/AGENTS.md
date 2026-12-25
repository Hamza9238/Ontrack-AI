# OnTrack AI Engineering Audit Rules

- Never claim an engineering layer passed (`PASS`) unless all verification modes required for that layer actually executed with deterministic evidence.
- Keep raw deterministic tool outputs (`evidence_store` / SHA-256 digests) strictly separate from AI commentary or interpretations.
- Never reduce production readiness to a single numerical score; report the structured release verdict (`READY`, `CONDITIONAL`, `NEEDS_VERIFICATION`, `BLOCKED`) and explicit blockers.
- Always show proposed unified diffs (`ontrack_plan_remediation`) and require explicit human approval before applying any automated remediation patch (`ontrack_apply_remediation`).
