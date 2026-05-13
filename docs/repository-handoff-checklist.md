# Repository Handoff Checklist — Rev 1.1 v1.0 RC4

## Before Publishing

- [ ] Confirm no raw tenant evidence exists under `output/`.
- [ ] Confirm `.gitignore` excludes `output/` and `assessment.config.json`.
- [ ] Confirm README reflects current release.
- [ ] Confirm CHANGELOG reflects current release.
- [ ] Confirm sample configs contain no real tenant identifiers.
- [ ] Confirm issue templates are present.
- [ ] Confirm PR template is present.
- [ ] Confirm GitHub Actions workflows are present.
- [ ] Confirm local validation runner exists.

## Local Validation

```powershell
.\tools\Invoke-M365AssessmentLocalValidation.ps1
```

## Suggested Initial GitHub Commit

```powershell
git init
git add .
git commit -m "Initial release candidate for M365 Visibility Gap Assessment Tool"
```

## Suggested Branch Strategy

```text
main        release candidates and stable builds
develop     active build work
pilot/*     pilot-specific test branches
fix/*       targeted fixes
```

## Suggested Tags

```text
v1.0-rc1
v1.0-rc2
v1.0-rc3
v1.0-rc4
```

## Do Not Publish

- Raw tenant evidence
- Client names
- Real user principal names
- Executive names
- Mailbox forwarding targets
- OAuth grants from a real tenant
- Assessment output from a client tenant
