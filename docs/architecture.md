# Architecture Notes — Rev 1.1

## Data Flow

```text
Collector -> Raw JSON -> Normalizer -> Finding Rules -> Findings JSON/CSV -> Report -> Evidence Manifest
```

## Design Constraints

- Read-only by design
- Evidence-backed findings
- License-aware
- Permission-aware
- Enterprise-scale collection capable
- No silent assumptions
