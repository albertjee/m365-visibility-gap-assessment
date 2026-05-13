# Identity Collectors — Rev 1.1 v0.3

## Authentication Methods

Purpose: determine MFA registration, MFA capability, weak method usage, and passwordless readiness.

Evidence:

```text
/reports/authenticationMethods/userRegistrationDetails
/policies/authenticationMethodsPolicy
```

## Privileged Access

Purpose: determine standing privileged role assignments and PIM eligibility visibility.

Evidence:

```text
/roleManagement/directory/roleDefinitions
/roleManagement/directory/roleAssignments
/roleManagement/directory/roleEligibilitySchedules
```

## Break-Glass Readiness

Purpose: validate emergency access account existence, cloud-only state, privileged role correlation, and recent sign-in activity.

Evidence:

```text
/users
/auditLogs/signIns
role assignment correlation from privileged access collector
```

## Manual Validation Still Required

The tool does not validate password entropy, secure storage, or operational procedures for break-glass accounts.
