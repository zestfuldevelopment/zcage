# zcage-audit-collector

Builds zcage's audit records from what producers say (SEC-AUD-002).

**Unfinished.** There is a service in the library but no program, and nothing
runs it. The records of a decision, an intent, a refusal and a read have no
message yet.

## Who says what

There are two sockets, and a role comes from the socket and the user together:

| Socket | Who may use it | What it takes |
| --- | --- | --- |
| The helper's | Root only | Session start and end, workload start, time limit, outcome |
| The launcher's | Anyone but root. The installer lets only the `zcage` group open it | Session start and end |

A producer sends a message of [`zcage_protocol::message::audit`](../zcage-protocol/src/message/audit.rs).
It holds only what its sender may say. The collector adds the sender's role,
when the message arrived and where the record stands in the log. The collector's
own session has no message, so nobody else can claim its role.

## The service

Each message is answered before the next is read. `Kept` means the record is on
disk. A refusal means that nothing of it was written, except `NotKept`, after
which nothing is known: a helper starts no task, and the store may still show
the intent. A store that is missing or not understood is left as it is, and every
message is refused.

| Limit | Value |
| --- | --- |
| A message, from its first byte to its last | 5 s |
| A launcher's connection that says nothing | 5 s |
| Open connections of the launcher's socket, and of them for one user | 64 and 8 |
| Open connections of the helper's socket | 256 |

A connection that is open holds two file descriptors, so the limits together
take up to 640, besides the few that the store and the sockets need. The unit
that runs the program must allow them.

A stop lets a record that is being written finish and be answered, and then ends
the collector's session.

Not done here:

- **Intents.** Nothing checks that a workload's start, a time limit or an outcome
  names an intent that the store holds. It comes with the intent's message.
- **The sockets.** The caller makes them, so their folder, owners and modes are
  the installer's work. Only root may be able to change their folder.
- **A program,** and stopping it on a signal. After a failed sync the store takes
  nothing more, and the program should then end.
- **A limit on how much one user writes.** That is the plan's P10.
- **The user of a peer on systems other than Linux.**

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
