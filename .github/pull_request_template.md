# Pull Request Checklist

## Change Type

- [ ] Collector
- [ ] Normalizer
- [ ] Finding rule
- [ ] Report generation
- [ ] Config / docs
- [ ] Tests
- [ ] Packaging / release
- [ ] Bug fix

## Description

Summarize the change.

## Safety

- [ ] No write/remediation behavior added.
- [ ] No secrets or raw tenant evidence committed.
- [ ] Output folder not committed.
- [ ] Raw evidence handling remains safe.

## Validation

- [ ] `Validate-M365AssessmentConfig.ps1` passed.
- [ ] `Test-M365AssessmentSmoke.ps1` passed.
- [ ] Pester tests passed.
- [ ] New finding rules include tests.
- [ ] New collector handles skipped/null data safely.
- [ ] Documentation updated.

## Consultant Review

- [ ] Finding language is evidence-backed.
- [ ] Findings distinguish missing vs permission-limited vs license-limited.
- [ ] Recommendations are actionable.
- [ ] No overclaiming.
