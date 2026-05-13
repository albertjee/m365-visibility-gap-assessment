# Mailbox Persistence and BEC Indicators — Rev 1.1 v0.6

## Purpose

Assess mailbox-level persistence and business email compromise indicators.

## Evidence

```text
Get-Mailbox
Get-InboxRule
Get-MailboxPermission
Get-RecipientPermission
```

## Initial Checks

- External forwarding
- Deliver-and-forward
- Inbox rules that forward or redirect externally
- Inbox rules that delete, move, or mark mail as read
- FullAccess delegation
- SendAs rights
- SendOnBehalf delegation

## Consultant Notes

- In BEC scenarios, the mailbox becomes the attacker's operating environment.
- Mailbox forwarding is a persistence control, not just an Exchange setting.
- Protecting the CEO while ignoring the CEO's delegate is not executive protection.

## Current Limitations

- Large tenants require performance tuning and targeted collection.
- Rule collection may be slow because it runs per mailbox.
- Executive-specific correlation will be added in a later executive protection pass.
