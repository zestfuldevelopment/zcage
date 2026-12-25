# zcage-audit-collector

Builds zcage's audit records from what producers say (SEC-AUD-002).

**Unfinished.** There is a program and its systemd units, and nothing installs
them. No producer sends to it yet and no command asks it anything. It keeps each
command as protected evidence until that expires (the plan's P12).

## The program

```text
zcage-audit-collector <store folder> <evidence folder> <key folder>
                      <helper's socket> <launcher's socket>
zcage-audit-collector init <store folder> <evidence folder> <key folder>
zcage-audit-collector new-key <key folder>
zcage-audit-collector count <store folder> <evidence folder> <key folder>
```

It runs on Linux, as the user that owns the store, and refuses to run as root.
systemd makes the two sockets. The program takes them by the names that systemd
passes along, `helper` and `launcher`, never by their numbers. It starts only if
each is a listening Unix stream socket at the path it was given. SIGTERM ends it
after the record that is being written, and it ends its session.

A later limit on the program's system calls has to allow `pidfd_open` and
`pidfd_getfd`. It takes its sockets with them, and does not start without.

`init` makes an empty store, an empty evidence folder and the first key. Only an
installation does that, so a deleted store does not come back empty. It refuses
if any of the three holds something, so it makes no key over a store that is
there. `new-key` writes a new key for later evidence and keeps the old ones.

**`count` prints two numbers for an uninstall**, which says with them what it
keeps or removes, so that root need not read the store. `12 3` is 12 records and
3 pieces of evidence.

- **Records** are every whole record in the store, the collector's own too: its
  starts and ends, and its records of reads and refusals. So an installation on
  which nothing was launched need not show `0`.
- **Pieces** are the files whose name is a piece's ID, also one that no record
  names. A half-written `<ID>.new` is not counted.
- **It only reads.** It opens no key and no piece, and after a kill it needs no
  repair first. A record that was cut off at the end is not counted.
- **No number** if the store is not understood, if either folder cannot be
  read, or if something else lies in the evidence folder. One line on standard
  error says why, without content of a record. A store that reads but has lost
  records gives the number of those that are there: `check` is what reports loss.
- **No number while the collector runs.** `count` shares the lock that a
  collector holds alone, and does not wait for it. A collector that starts while
  `count` runs cannot open its store, so an uninstall closes the sockets first.

## Evidence

**The command of an intent is written as evidence before the record, and without
it there is no intent** (SEC-AUD-006). The record names the file, its digest and
its size, and holds no argument. [`evidence`](src/evidence.rs) encrypts it under
the current key and binds it to the store, the intent and the user. The design
of it is [zb-m1-evidence.md](../../docs/design/zb-m1-evidence.md). `new-key`
needs no restart.

An intent that cannot have its evidence written, for want of a key, the folder or
random bytes, is answered `EvidenceUnavailable`: nothing of it is written, as
after `NotDecided`. Every other record is taken as before, and every question
answered.

**An intent that is stored already** is compared with its evidence: the same
command is `Kept`, and another one is a conflict, kept with evidence of its own,
or `NotKept` if that cannot be written. It is never answered
`EvidenceUnavailable`. **The published limit:** if the stored evidence cannot be
opened, only what the record holds in the clear is compared.

After its start the collector compares the files with the records, **while it
takes connections.** It looks at the intents that were stored when it started,
and at the files that were there before the first connection. It writes to its
log that it began, then the ID of each file that is lost or damaged, and how
many there are of each kind, also of files that no record names, such as one
that a crash left before its record. A file that is gone is not lost if its
expiry is recorded, and one that is still there then is counted as still to be
deleted. A stop does not wait for the check, and the log then says
that it was not finished. It changes no file. A file that cannot be read is
named with its error, and the check goes on. Only a folder that cannot be listed
ends it, and does not stop the start.

## Old evidence is deleted

After that check, and then once an hour, the collector deletes each file whose
intent it got longer ago than `/etc/zcage/audit.json` allows, which is 30 days
without that file ([the design](../../docs/design/zb-m1-evidence.md#6-retention)).
**`evidence.expired` is on disk before the file goes.** After a crash between the
two, the next round deletes the file and writes no second record. A file that no
record names goes by its own date.

- Each record takes a turn of its own, so a launch waits for one at most.
- A setting that cannot be read stops the round. So does a record that cannot be
  written, and its file stays. The log says how many are waiting.
- If the clock has gained more than an hour on the one that nobody sets since the
  last round, nothing expires until the collector starts again.

## Who starts it

**Once the collector has ended, for whatever reason, only the boot or an
administrator starts it again.** After a failed sync, a later one can succeed
without the data being there, so the next member to connect must not bring it
back. The units in [`packaging/units`](../../packaging/units) do that:

| Unit | What matters |
| --- | --- |
| `zcage-audit.service` | `Restart=no`. It requires both sockets, so it does not run with one. It alone is started at boot. It can write the store and the evidence, not the keys, and dumps no core |
| `zcage-audit-helper.socket` | `/run/zcage/audit/helper.sock`, root's, mode 0600. It stops with the service |
| `zcage-audit-launcher.socket` | `/run/zcage/audit/launcher.sock`, the `zcage` group's, mode 0660. An access list names each member who has a socket at the helper. It stops with the service |

**Starting a socket starts the collector,** so no other unit may pull one in.
`tests/units.rs` holds the files to this, without running systemd.

## Who says what

There are two sockets, and a role comes from the socket and the user together:

| Socket | Who may use it | What it takes |
| --- | --- | --- |
| The helper's | Root only | Session start and end, intent, workload start, time limit, outcome, and `Room` |
| The launcher's | Anyone but root. The installer lets only the `zcage` group open it | Session start and end, decision, refusal, and whether there is room |

A producer sends a message of [`zcage_protocol::message::audit`](../zcage-protocol/src/message/audit.rs).
It holds only what its sender may say. The collector adds the sender's role,
when the message arrived and where the record stands in the log. The collector's
own session has no message, so nobody else can claim its role.

**A version comes first.** On both sockets the producer greets with the version
of the messages that it speaks, and the collector answers with its own. Nothing
more is read from another version, so an older or newer launcher is not read
wrongly. A producer sends through `Connection`, which greets when it opens and
is given up at its first error.

## What a user may ask

On the launcher's socket a user can ask three things, and only about that user's
own records. The user is the kernel's word. No question names one.

| Question | What it holds | What is answered |
| --- | --- | --- |
| `result` | A request ID, nothing else | How far the request got, and how whole the sessions that hold its records are |
| `check` | Nothing | Which of the user's sessions are complete |
| `read` | A request ID, nothing else | The command that was recorded for it, with withheld arguments marked |

A user's records are those that the user's launcher sent, and those of the
helper that say the user ordered them. What another user sends never shows,
whatever IDs it names.

**A result is a success only if it says exit code 0 and `Complete`**
(`Found::succeeded`). An exit code that is stored in a session without its end,
or with something missing, is told with that state. A session is:

| State | It is the first of these that applies |
| --- | --- |
| `Damaged` | A record is missing from it, comes after its end, shares its sequence number, or shares its event ID with another |
| `NoEnd` | It has no closing record. It may still run |
| `Open` | An intent in it has no outcome |
| `Complete` | None of these |

A request whose records are in more than 8 sessions is told as `Damaged`.

**A `read` gives the command, or says why it does not**
([the design](../../docs/design/zb-m1-evidence.md#5-reads)). `zcage audit read`
shows it. The answer is `Expired` once an expiry of its evidence is recorded, or
if the collector got the intent longer ago than the setting allows. It is
`Unavailable` if the evidence or its key is lost or damaged, the file is not the
one that the record names, the request has two intents, or the age cannot be
judged, as when `/etc/zcage/audit.json` cannot be read or understood. Without
that file it is 30 days. The setting counts only if it and its folder belong to root and
nobody else can write to either, as for
[every setting of the computer](../../docs/design/zb-m1-users.md).

**Every `read` is recorded as `audit.read`, before anything is given.** If it
cannot be recorded, the answer is `NotKept` and nothing else. The record names the
evidence only when its content was given. An ID that is another user's takes the
same steps as one that nobody has used, and is answered and recorded like it.
Each read ends its connection, after the same 100 ms as a refused `result`. The
collector wipes some of the memory that held a command and not all of it
([which](../../docs/design/zb-m1-evidence.md#5-reads)).

**A refused `result` is recorded as `audit.read`.** An ID that is another
user's is answered as one that nobody has used: `NoResult`, with the same
record but for the ID asked. It is answered only once that record is on disk,
and `NotKept` otherwise. A result of one's own, and a `check`, are not
protected evidence and are not recorded. A collector that has stopped taking
records answers no question.

**Nor does the time tell the two apart.** A request is looked up by the asker's
user and the ID together, so another user's records are not reached, and both
take the same steps.

**What a question costs** is bounded, however much is stored. A `check` lists
at most 64 sessions, those that are not complete first and each kind with the
newest first, and counts all of them.

**A refused question ends its connection.** After a refused `result` the
connection is first held open for 100 ms, so it keeps its place, also if the
asker has closed it. So one user, with 8 places, can have at most about 80
refusals and reads recorded a second. A record of one takes about 830 bytes, so that is
up to about 6 GB a day for each user who does it. All users together have 64
places, and so up to about eight times that.
**That is no limit on how much.** Anyone who may open the socket can ask for IDs
that nobody has used without end, and a full store stops every launch. Records of
refused launches have no pause and are larger, up to 15.4 KB: about 120 GB a day
on the disk that we measured. The limit is the plan's P10. It is
[designed](../../docs/design/zb-m1-users.md) and not built.

**What an answer does not show.** `lost` in a `check` says that the store, when
the collector opened it, showed that something that had been in it may be gone.
A session that is gone whole is not listed, an older copy of the store is not
seen, and neither is a change to the files while the collector runs. The
answers are built from what it read at its start and has stored since, and
take memory for each session, request and event ID.

## Room for a launch

The helper sends `Room` with the user and its session, and is answered `Granted`
or why not. The launcher can ask first whether there is room. Neither is a
record. What room is, how long it lasts and what a full part refuses is in
[the design](../../docs/design/zb-m1-users.md#room-for-the-end-of-a-launch).
After a start of the computer, the helper sends `Recovered` once it has written
the ends that it can. It then has back the room of every launch from before
that start, whether or not its end is there.
**It holds only for a collector with allowances, started with `start_limited`.**
The program has none, so it grants all room.

## When an intent is taken

The helper's intent names the launcher's decision for each input. The collector
takes it only if each of those is a committed grant that it has kept, from the
user whose order it is, for this request, to the workload and sandbox that the
intent names, under this policy, that has not expired by the collector's clock,
and no two of them are for one input. The intent must name the parent that all
of them share, and none if they differ. Otherwise it answers `NotDecided`: nothing
was written, so the sequence number is free for the helper's next message, and
nothing may start.

**An intent that is stored already is answered `Kept`** without that check, which
it passed when it was written. So the helper can send it again after a lost
answer, also after a restart or after a grant expired. The helper checks the
expiry itself before the start. After a failed sync the store cannot say what it
has, and every answer is `NotKept`.

A grant also ends when, on a clock that nobody sets and that runs during sleep,
the time it had when the collector got it has passed. So setting the host's clock
back does not make a kept grant last longer. **The limit:** after a restart, or
once a grant was forgotten, the launcher can send the decision again, and with a
clock that was set back it is valid once more, for its original time at most.
Only root can set the clock.

An event ID that the store has two records of one user under is no grant, also
after a restart.

The collector holds the grants in memory only, **at most 1024 for one user and
16384 in all**. One goes only when the collector stops, or when room is needed:
the oldest of the sender's own if their share is full, or else the oldest of
whoever holds the most.

A user who fills their share loses their own oldest grants and nobody else's.
Every decision is still stored and answered `Kept`. A new intent that names a
forgotten one gets `NotDecided`, and so does one for an earlier decision after a
restart, until the launcher sends that decision again.

This stops mistakes and shows a skipped decision. It is no boundary against a
program that runs as the owner, which can send a decision that never happened.

## The service

Each message is answered before the next is read. `Kept` means the record is on
disk. A refusal means that nothing of it was written, except `NotKept`, after
which nothing is known: a helper starts no task, and the store may still show
the intent. A store that is missing or not understood is left as it is, and every
message and question is refused.

| Limit | Value |
| --- | --- |
| A greeting, all of it, from when the connection is taken | 5 s |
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

- **Links to an intent.** Nothing checks that a workload's start, a time limit or
  an outcome names an intent that the store holds.
- **Statements.** A caller's reason and claimed identity are recorded as not
  supplied. No message holds them yet.
- **Installing.** Nothing creates the user, the group, the store or the units.
  Only root may be able to change the folder that holds the sockets.
- **A test with the system's systemd.** The units were tried only as a user's
  own, without the users, groups and limits on the service that need root.
- **A limit on how much one user writes, and turns for the writer.** Whoever never
  pauses can hold up the others. [P10](../../docs/design/zb-m1-users.md) is to
  change both.
- **The user of a peer on systems other than Linux.**

## Why the records fit the schema

The collector loads no schema. Every kind of record it builds is a fixture in
`fixtures/audit/accept`, which `tests/records.rs` holds it to, and CI checks the
fixtures against the schema.

The schema check also has two rules of its own:

| Rule | How the collector keeps it |
| --- | --- |
| `check_links`: an event names itself as no link, also in an intent's list | Checked: the message is refused. A test covers each link a message can carry |
| `check_links`: the same, for the collector's own session | By the types: those records have no link |
| `check_decision`: `withheld` is the rest of `requested`, and `delegable` is what `requested_delegable` and `held` share | By the types: a message holds neither, and the collector works them out |
| `check_decision`: `held` is within `requested` | Checked |
| `check_decision`: a grant's ID is not its parent's, nor is that of a denial that says the parent exists | Checked |
| `check_decision`: a grant was made before both expiries, and ends no later than asked | Checked |
| `check_decision`: `request_expired` and `no_common_rights` agree with the times | Checked |
| `check_decision`: `right_unknown` | By the types: a request here holds only `read` and `write`, of a file tree, and there is no such reason to send |
