# Security

This tool collects sensitive Microsoft 365 tenant evidence.

## Do Not Commit Output

Do not commit the `output/` directory to source control.

## Sensitive Evidence

Raw evidence may include:

- tenant IDs
- user principal names
- policy names
- app permissions
- mailbox forwarding destinations
- security configuration details

## Read-Only Intent

This project is designed for read-only assessment. Do not add write/remediation functions without a separate safety review.
