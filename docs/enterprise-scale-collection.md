# Enterprise-Scale Collection Requirements

Rev 1.1 requires enterprise-scale collection behavior.

## Requirements

- explicit pagination
- `@odata.nextLink` handling
- 429 throttling handling
- 503 transient failure retry
- `Retry-After` support where available
- exponential backoff
- pilot collection limits
- partial failure reporting
- memory-safe export patterns

## v0.2 Implementation

The `Invoke-M365GraphPagedRequest` utility provides the first implementation of:

- paged Graph retrieval
- retry/backoff
- pilot collection limits
- partial result signaling

Future hardening should add:

- streaming output for very large responses
- per-page checkpointing
- collector resume support
- structured telemetry
