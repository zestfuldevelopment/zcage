# zcage-audit-collector

Builds zcage's audit records from what producers say (SEC-AUD-002).

**Unfinished.** There is no service yet: it opens no socket and writes no store.
The records of a decision, an intent, a refusal and a read have no message yet.

## Who says what

A producer sends a message of [`zcage_protocol::message::audit`](../zcage-protocol/src/message/audit.rs).
It holds only what its sender may say. The collector adds the sender's role,
when the message arrived and where the record stands in the log. The collector's
own session has no message, so nobody else can claim its role.

## Why the records fit the schema

The collector loads no schema. Every kind of record it builds is a fixture in
`fixtures/audit/accept`, which `tests/records.rs` holds it to, and CI checks the
fixtures against the schema.

The schema check also has two rules of its own:

| Rule | How the collector keeps it |
| --- | --- |
| `check_links`: an event names itself as no link | Checked: the message is refused. A test covers each link a message can carry |
| `check_links`: the same, for the collector's own session | By the types: those records have no link |
| `check_decision`: a decision's fields agree | Not yet: there is no decision message |
