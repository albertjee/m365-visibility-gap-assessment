# Intune Device Compliance and App Protection / MAM — Rev 1.1 v0.7

## Device Compliance

Purpose: assess whether device trust is measured through Intune compliance.

Evidence:

```text
/deviceManagement/deviceCompliancePolicies
/deviceManagement/deviceCompliancePolicies/{id}/assignments
/deviceManagement/managedDevices
```

Initial checks:

- Compliance policies exist
- Policies are assigned
- Managed devices are visible
- Noncompliant devices exist
- Unknown compliance states exist

Consultant note:

> Device compliance matters only if access decisions consume it.

## App Protection / MAM

Purpose: assess whether corporate data is protected on unmanaged or BYOD mobile devices.

Evidence:

```text
/deviceAppManagement/managedAppPolicies
/deviceAppManagement/managedAppPolicies/{id}/assignments
/deviceAppManagement/targetedManagedAppConfigurations
```

Initial checks:

- App Protection policies exist
- Policies are assigned
- iOS coverage exists
- Android coverage exists
- PIN requirement is visible
- Save As restrictions are visible

Consultant note:

> MDM protects managed devices. MAM protects corporate data on devices you do not own.

## Current Limitations

- Assignment targeting is summarized, not fully expanded.
- CA correlation to compliant-device or approved-app requirements is still future work.
- Executive-specific MAM coverage requires executive group correlation in a later pass.
