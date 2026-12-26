# How much one user can cause

**Design for [SEC-RES-004](../requirements.md#sec-res-004) and the stop of [SEC-RES-002](../requirements.md#sec-res-002) · P10 of the [ZB-M1 plan](zb-m1-plan.md#order-after-the-first-slice) · Approved by the squad lead, 24 December 2026**

Nothing here is built. The code follows after ZCAG-80, because both change the collector. **The limits aren't switched on for users before there is a command for a new store** ([below](#10-what-a-user-sees)). A **member** is a user in the group `zcage`.

## In short

- **Each member has an equal part** of the audit store, the places for launches and the memory. Nobody can take another member's part, and neither can all others together. [A group that changes](#when-the-group-changes) is the exception.
- **Within the part, an allowance refills all the time.** So a program that runs wild is slowed down after some minutes. It needs 6 days or more to fill the part, however many members there are.
- **A launch gets room for its end before it starts.** So its last records always have a place, also when the disk is full.
- **A stop needs no room, no collector and no place of a launch.** It comes in on a socket that only this member can use.
- **What changes nothing is counted** once the allowance is used up, and not recorded one by one.
- **No limit looks at the date.** Setting the clock never ends one early.

## For the project owner

Users would notice these four.

| Choice | Proposed | What it means | Other choices |
| --- | --- | --- | --- |
| Size of the audit store | 4 GiB for all members together | About 93,000 launches. **When a member's part is full, that member can start nothing until an administrator begins a new store** | A larger store. It takes longer to open and needs more memory: 4 GiB take up to 25 seconds and 1.5 GB, and more with the evidence |
| Launches in a day | About 2,900 for each member, with up to 4 members. With 8 it is about 1,400. After that, one or two a minute | Ordinary use doesn't reach it. An agent that starts a command every few seconds all day does | Half or twice as many |
| Launches at the same time | 16 for each member and 64 in all. With more than 4 members it is 64 divided by the members | With 8 members each has 8, also when the others do nothing | Let one member use what others leave free. Then others may wait up to 10 minutes for a place |
| Memory for all launches | Half of the machine's | With 16 GiB and one member, about 12 launches of 512 MiB. With 4 members, 3 each | Another share, in the settings |

## 1. What a member can do today

Read in the code and, where it says so, measured on one ARM64 computer with an NVMe disk.

| What | Today | Consequence |
| --- | --- | --- |
| Records from the launcher's socket | No limit and no pause. A record of a refusal can have 15.4 KB | **About 120 GB a day** at the 90 records a second that this disk syncs (measured). The 6 GB that our pages named hold only for refused questions |
| The collector's one writer | Whoever asks next gets it, in no fixed order. One record takes 11 ms (measured, median) | One member who never pauses can use most of the 90 a second. The others' launches can then wait past their 10 seconds and fail (read in the code, not tried) |
| The helper's socket | One queue for all, 64 connections | **Under a flood from one program, another connection waited 8 to 12 seconds and was then closed without an answer** (measured with systemd 255) |
| Places | 16 for each member, 64 in all | Four members can take all. **A member with 16 launches could not even stop one,** because a question needs a place too |
| The launch's file | Made before the collector is asked. The helper's start of a session names no user | A refused order leaves a file for good and two records that belong to nobody |
| `check` and `list` | No limit | They cost processor time, no disk |

## 2. The parts

**Part = total ÷ number of members,** and never less than one launch. The members are those of the group's own list, as for [who may ask](zb-m1-helper.md). For the parts, the helper and the collector read it again once a minute at most.

**Only a listed user gets an allowance.** The collector holds each new connection of a launcher against the list, and uses one for a minute at most. So somebody taken out of the group is refused after that time, also over a connection that was open. A process that runs under a subordinate user ID keeps the group, and is refused: its number has no account. Whoever is refused gets no record, no turn and no entry in the file. The ends of launches come over the helper's socket, and are taken as before.

| Total | Normal value | Most for one member | Where |
| --- | --- | --- | --- |
| Audit store | 4 GiB, of which 64 MiB are the collector's own | The part | Collector |
| Launches at the same time | 64 | 16 | Helper |
| Memory for launches | Half of the machine's | The part | Helper |
| Connections to the collector | 64 | 16 | Collector |

- **Why equal parts and not first come, first served?** With shares that are kept free, "nobody can stop another's launches" is a sum that can be checked. The cost is that places stay empty.
- **With one member there is nothing to share,** and that member has everything but the 16 launches. That is the usual case.
- **When the parts don't add up,** because there are more than 64 members or little memory, each still gets one launch at a time, if there is room. Then others can be in the way. `check` says so. [Where this begins](#6-places-and-memory) is a number.
- **The settings** are `audit_bytes`, `launches` and `memory_bytes` in `/etc/zcage/limits.json`, which only root can write. If it isn't there or can't be read or understood, nothing new starts, and no default is used in its place ([SEC-CFG-002](../requirements.md#sec-cfg-002)). A stop still works.

An installation writes `{"format": 1, "audit_bytes": 4294967296, "launches": 64}`.

| Member | Values |
| --- | --- |
| `format` | 1. Another one is refused |
| `audit_bytes` | At least 128 MiB |
| `launches` | 1 to 1024 |
| `memory_bytes` | At least 1. Without it, half of the machine's memory. More than the machine has counts as all of it |

**One function reads this file and [`audit.json`](zb-m1-evidence.md#6-retention)** (`zcage_protocol::setting`). The file and its folder have to belong to root, and nobody else may write to either. A link is refused, and so are a pipe, more than 4096 bytes, an unknown member, a member given twice, and any value but a whole number.

### When the group changes

**Something new needs room in the member's part and in the total.** Both are checked, so the total is never passed. But records are never taken out of a store, so a change of the group can leave less than the parts promise.

| Change | What happens |
| --- | --- |
| Somebody joins | The parts get smaller. Whoever is over the new part keeps what they have and gets nothing new. **If one member had filled the store alone, the new one can start nothing** |
| Somebody is removed | Their records stay and still take room. The parts of the others are worked out from what is left. Their running launches go on to their end, 10 minutes at most, and keep their places until then |

**Published limit:** in the store, "nobody can stop another's launches" holds for a group that stays the same. After a change, the way out is [a new store](#10-what-a-user-sees). `check` tells the new member that the store is full and that it isn't their doing, without a name. Places and memory are free again as soon as launches end.

## 3. The store: what is charged

**Each record is charged to a member with its length, and at least 4 KiB.** So a limit in bytes is also one on the number of records: 4 GiB hold a million at most. That matters because the collector keeps something of each in memory.

| 4 GiB as | Time to open | Memory at its peak |
| --- | --- | --- |
| 1 million records of 4 KiB (measured, the store alone) | 24 s | 0.7 GB |
| 1 million of the smallest, each a session of its own (worked out from 400,000: 2.4 s and 0.6 GB) | 6 s | 1.5 GB |

The files were in memory for this. A disk adds the time to read them. **This is for the records alone, as before ZCAG-80.** Since then the collector also lists the files of evidence before it takes connections, and reads them afterwards, so nobody waits for that. It also keeps what each intent says of its command. Measured with 93,000 launches, each with one intent of a short command and its evidence and no other record: 3.2 s until connections are taken, 0.5 s more until the files are read, and 0.43 GB of memory at the peak.

**An ordinary launch is charged with 44 KiB:** eight records (32 KiB), its evidence, the later record that the evidence expired, and its file in the helper's folder, with 4 KiB each. A long command line costs more. So the store's limit covers everything that a launch leaves on the disk.

| Who writes | Who is charged |
| --- | --- |
| The launcher | Its user, whom the kernel names |
| The helper, for a launch | The launch's user. The helper names them when it asks for room, before it makes a file |
| The collector, for a question | The asker |
| The collector's own session, and the counts | The collector's own 64 MiB |

**A session's end is paid with its start.** So a member whose allowance runs out in the middle still ends the session properly. The launcher drops the record that a limit refused, with whatever waits behind it except the end, because nothing of them is stored. The end takes the next number, so the session has no gap. What the launcher dropped is not in the store, so the last record of such a request can be a decision that doesn't say how it ended. It pays no space on a full disk: a member can leave many sessions open, so the end of a launcher's session uses nothing of what is [set aside](#room-that-is-really-there) for launches. There it can be refused as not kept, and the session then stays without an end.

Nothing is given back when evidence expires. That keeps the sum simple and on the safe side.

### Room for the end of a launch

**The helper asks for room before it makes the launch's file.** This is a new message, `Room`, with the user and the session. The collector sets aside **108 KiB** and answers, or says that there is none. Then nothing was made and nothing is left over. 96 KiB are for the records and 12 KiB for the launch's file, its evidence and the later record that this expired.

- **96 KiB are more than a launch can write.** Each kind of record is written once at most. With the longest names and 64 rules each, a start, an intent, the workload's start, the time limit, a lost launcher, a stop, an unresolved and a final outcome, and the end come to no more than 87 KB. A stop may have 12 KiB and is written once.
- **40 KiB of the 96 are kept for what ends the launch:** why it is ended (the time limit or that its launcher is gone, never both), an unresolved and a final outcome, each under 12 KiB, and the end of the session, 4 KiB. The other records may use 56 KiB, and more never takes the space of an end.
- **The 96 KiB for records and the 12 KiB beside them are counted apart.** So long evidence takes none of the records' room.
- **Evidence over 4 KiB** is charged with the intent, by its real size. If there is no room for it, the intent is refused with `OverLimit`. **The collector checks that before it writes the evidence,** at the same place as the grants. So `OverLimit` always means that nothing was written, and the sequence number stays free. Nothing starts.
- What was not used is free again when the session ends.
- **Once the collector has the intent, it refuses no record of that launch because of a limit.** After a restart it finds the open intents in the store and sets their room aside again. A launch that had room and no intent yet has to ask again.
- The 96 KiB are also the **audit quota of one task**, which SEC-RES-004 wants. No task can reach it in ZB-M1, because a task causes no records itself. A test does it with a made-up producer: the record is refused with `audit_quota`, and the launch ends with that.
- **The start of the session is recorded right after the file is made,** and no longer after the copies. So each file belongs to a record that somebody paid for.

**Built:** `Room` and its answer, in the collector. It keeps the rules above, and these:

- **Until the session has started, the room belongs to the connection that asked** and ends with it, also when the collector closes it after refusing something. So a helper keeps that connection until it has recorded the start. After that the room ends with the session, also one that another run of the helper closes. A restart of the collector keeps room only for a session whose intent is stored.
- **64 sessions at most have room at once.** Another gets `busy`. So does one for which there is room only once an open launch has ended. `StorePartFull` means that the records alone leave no space.
- **An intent without room counts like a `Room`,** and needs the 96 KiB plus its own evidence and the later record. This is also so for one whose event ID and command are stored already. Where that would be `busy`, the intent gets `OverLimit` with 60 seconds. Nothing is written and the helper gives the launch up: it would send a `busy` one again, and the launch would start later.
- **A session that never gets its end keeps its room until the computer's next start,** also after a restart of the collector. Only a launch file that is lost or damaged leads to that. After a start, no launch of an earlier one can still run. So once the helper has written the ends that it can, it says `Recovered`, and the collector gives back the room of every launch from before that start. Its records stay as they are: a missing end stays missing. Only the helper's socket is believed. It is answered once the file of usage has it, and is refused as not kept if that can't be written. A session whose room was given back gets no new one: it is refused as `invalid`. The collector tells the starts apart by the boot ID in its file of usage, and keeps there where in the log this start began. **With a lost or damaged file of usage** it doesn't know that: a `Recovered` frees nothing until the computer has started once more, and rooms that were given back before are set aside again. **A first file, and one that `next` emptied, name no start of the computer,** so the collector takes no position from them either. It can't know whether the computer has started, and launches may be running, for example where the first file is written beside them. `recover` passes over a launch that runs and still says `Recovered`, so a position taken then would give its room away. Until the computer's next start, a `Recovered` frees only what the file already said was old: nothing for a first file. The rooms of launches that never got an end stay taken for that long, and count like any other: they can hold up their member, and 64 of them everybody, until that start, never longer. The collector's first run writes this start into the file, and nothing begins before it is there, so the next start is seen.
- **Nothing begins before that place is in the file.** Otherwise a crash would put it later, and a `Recovered` in the same start of the computer could free the room of a launch that still runs. Until the file is written, the collector refuses as not kept a `Room`, the launcher's question, a decision, a session's start and an intent, so the launcher says `audit_unavailable`. It still takes the ends of launches from before. It tries the file again by itself, and its log says what an administrator has to do. The same holds if the file cannot be read and the new one cannot be written, because then nobody knows that the computer has not started since.
- The message of a helper's session start names nobody. With room, it is charged to the launch's user and waits in that user's turn, and **its record names them** ([below](#restarts-and-the-clock)).
- The launcher can ask whether there is room, with a message of its own that records nothing and sets nothing aside. It asks for what `Room` needs. A yes promises nothing: `Room` decides.
- The audit quota refuses a record of a launch with room that would take its records past 96 KiB, with what is kept for the ends counted as used. It never refuses the time limit, that a launcher is gone, an outcome or the end of the session.

**Built in the helper:**

- It asks for room before it makes anything, and records the start of the session on the same connection, before the copies. If the collector restarted in between, it asks again, and a no ends the launch.
- A start that waits in a launch's file is sent with room too. **Published limit:** if no room is given then, it is sent all the same, with the end of the session, and nobody pays for the two records. The start may have arrived, and the file doesn't tell whether it did.
- **A workload's start that is refused over the audit quota** ends the launch, and its outcome is `terminated`, `resource_limit_kill`, `audit_quota`. The helper gives the refused record up and gives what follows it the free number. Such a record was never stored, and what follows it was never sent. **Published limit:** if the refusal comes only after the launch has ended by itself, the outcome says how it ended, and the workload's start is missing.
- After a start of the computer, `recover` says `Recovered` when it has looked at every launch and each one from before that start is over. **Published limit:** otherwise the old rooms stay taken until a later `recover` says it. A damaged file doesn't hold this up, because no end of it can be written.

**Not built:** nothing but the sandbox tests asks the launcher's question yet. And **the collector's program has no allowances yet** ([below](#restarts-and-the-clock)), so it grants every room and sets nothing aside.

### Room that is really there

A number in the program is no space on a disk that somebody else fills. So the space is taken in advance:

- **A segment of the store is allocated whole, 64 MiB, when it is made.** Its visible length doesn't change, so the format stays as it is (tried on ext4). Other records go into a segment only while the room set aside still fits behind them. It is 6 MiB at most, for 64 launches.
- **The launch's file gets 256 KiB when it is made,** and gives them back when it is cut down. All words of a launch are written there first. So the last word is on the disk even if the collector is away.
- **The next segment is always there already,** allocated and empty, under the name `new-file`, which the format has for a file being made. This is needed because nothing is ever added to a segment with a broken end. So after a crash in the middle of a write, the room in it is lost, and the ends go into the next one.
- If a next one can't be allocated, no room is given: launches and questions are refused. What ends a launch goes on in the segment that is there, or in the one that is ready.
- If a second segment breaks while the disk is full, the ends wait in the launch files.
- **When a segment is left, the space behind its end is given back.** Cutting it to the length that it has does that and changes no byte (tried on ext4: 64 MiB became 3). At the start, the collector does it again for older segments.
- **Published limit:** some filesystems can't allocate in advance. zcage works there without this promise, and `check` says so. On a copy-on-write filesystem, such as btrfs, the allocation can succeed and still promise less, because a block that is written again may need new space. We haven't tested one.

**Built:** the [store](../../crates/zcage-audit-store/README.md#space) does the segments, which the collector's program writes with already, so it takes up to 128 MiB of disk. A segment gets its name with its first record in it. It keeps the room of the launches free, once the program has allowances. If no next segment can be had, `Room`, the launcher's question and anything that begins something new are refused as not kept. What `check` says is not built. The helper takes the 256 KiB of a launch's file before the file has a name, so a disk without them starts nothing.

## 4. The allowance

A member's allowance is what they may use now. It fills up steadily and never above its size. The size is also what comes back in 24 hours.

| Allowance | Size | Pays for | Why |
| --- | --- | --- | --- |
| Launches | An eighth of the part, 128 MiB at most | Everything that belongs to a launch, also refused ones | 128 MiB are about 2,900 ordinary launches. **A part is never full before 6 days, and 4 GiB of one member not before 28.** So there is time to see it coming |
| Questions | A 64th of the part, 8 MiB at most | A refused `result`, and each `read` of evidence, allowed or not | 8 MiB are 2,048 records. It is apart from the other, so a script that asks for a wrong ID in a loop doesn't cost launches |

**Over the limit things get slow and don't stop.** With 128 MiB there is room for the next launch about 70 seconds after the allowance ran out, and then for two a minute. With 8 members it is two and a half minutes, and then one a minute. A question gets a record every 42 seconds.

| Request | Gets a record | Over the limit |
| --- | --- | --- |
| A launch: decisions, refusal, session | Yes | Refused at its start with `over_limit`, before the policy is asked, and counted |
| `result` for one's own ID | No, as today | Still answered |
| `result` for another's or an unused ID | Yes | `OverLimit` for both, and counted. So the two still can't be told apart |
| `read` of protected evidence | Yes, before the answer | Refused, and counted. **Nothing is shown without a record** |
| `check` and `list` | No, as today | Not limited by the allowance |
| **First stop of a launch** | Yes, in the launch's own room | **Works** |
| Stop again | No. It changes nothing | Works, and says the same |
| Stop of an unknown or another's ID | Counted | `unknown`, the same bytes for both |

A refused request keeps its connection for 100 ms, as today.

**The helper's `check`** mounts a filesystem and reads gVisor and the image. It takes one of the member's places for launches, and only one runs at a time for each member.

### The count

- The collector counts for each member and kind of request, in the file `/var/lib/zcage/usage/usage`. It is replaced as a whole at most every 10 seconds after a change, every 10 minutes while only time passes for an allowance or a count, and when the collector stops.
- **A crash loses the counts of 10 seconds at most.** With 16 connections that wait 100 ms each, that is up to 1,600 requests for one member. So a count always means "at least".
- **Once a day, a count that isn't zero becomes a record,** and a day is one that the computer was on, added up over restarts. The record is `requests.counted`: the member, the kinds, the numbers and the time that it covers. It is a new type, so the version of the audit format stays. It costs each member 4 KiB a day at most, from the collector's own 64 MiB. If these are ever used up, the count stays in the file alone.
- The helper tells the collector its counts of unknown stops once a minute. If the collector is away, these are lost. The stops themselves don't wait for it.

### Restarts and the clock

- **The allowance is measured with the clock that nobody can set** and that goes on during sleep (`CLOCK_BOOTTIME`), as a task's time limit is ([below](#a-task-ends-at-its-time-limit-on-any-disk)). So a jump of the date changes nothing.
- The file also holds the allowances, with the boot ID and the last record that they include. After a restart of the collector it adds the records that came later. **So a crash gives nobody a new allowance.**
- **After a restart of the machine, the time it was off doesn't count,** because only the date could tell how long that was. A limit can last longer because of that, and never shorter. The time it was on counts. After a crash, up to 10 minutes of it can be lost.
- If the file is missing or damaged, every allowance starts empty, and the log says so. The next launch then waits a minute or a few. **The file carries a digest of what it says,** so a digit that a damaged disk changed is found. It is no defence against whoever can write the file, which is the collector's account and root.
- **An entry leaves the file when it is as good as new:** both allowances full and nothing counted. The collector reads 2 MiB at most and never writes more, which is room for 8,000 entries. **Published limit:** with more, those with the most left are left out, their counts are lost, and after a restart whoever has no entry has no more than the least of theirs had.
- **A first file is written only where nothing has its name,** also where that is damaged or a link. So an upgrade leaves the file as it is and gives nobody a new allowance. An administrator has to look at what is there.
- **A first file is one for the store that is there:** it has that store's ID and its last position. So what was recorded while there were no allowances costs none, and each member begins with a full one. It still counts for their part of the store. **Published limit:** what was recorded after the file that a start finds is charged at that start, so if the file couldn't be replaced for days, those days are charged.
- **If the thread that writes the file ends,** the collector has failed: it ends its session and stops.
- The part of the store is worked out from the records themselves at each start. No message of a launch without an intent names its user, so **the collector names them in the record of the session's start:** `ingestion.caller`, the member it set room aside for, protected like `who.caller` ([schema](audit-schema.md)). The end of the session follows by its epoch. So a restart, a crash or a lost or damaged file of usage changes nothing about these numbers. A start that is sent again is the same record, whether or not there is room then, because `ingestion` is not part of what was sent. The format stays `zcage.audit/v1`: nothing is released, and no store exists outside tests.
- **A start that gets no room stays nobody's,** and so does the end of its session, 8 KiB in all. With the limits on, that is a start that waited in a launch's file and was then refused room (above). It waits there only if it did not get through the first time: the collector or the helper stopped, or the record could not be kept. No way for a member to cause that on purpose is known. A launch that is refused room from the outset makes no record. What the collector writes before it has allowances names nobody either.

**Built and not used yet:** the collector's [`allowance.rs`](../../crates/zcage-audit-collector/src/allowance.rs) and [`usage.rs`](../../crates/zcage-audit-collector/src/usage.rs) have the two allowances, the file, the counts and `requests.counted`, for a caller of `start_limited`. **The program calls `start`, which has no allowances, so nothing is limited yet.** For that it needs the size of the store and the number of members (ZCAG-84), the boot ID, and the folder `usage` with a first file in it: **the collector's unit must be allowed to write that folder, and the installer's list must have it.** Without the first file every allowance would start empty.

What is built differs from the above in this:

- The collector can be asked before the policy whether there is room, and nothing asks it yet. So a launch over the limit is refused at its first record.
- The collector's own 64 MiB are not counted, so `requests.counted` is always written.
- `store_part_full` doesn't say how much is used or what the part is.
- Not built: the helper's counts of unknown stops, and what `check` shows.

## 5. The writer takes turns

One record at a time is written and synced, for everybody. So the order decides who waits.

1. What ends a launch comes first.
2. Then each member in turn, one record or question each, no matter how often somebody asks.

**So a member waits for one record of each other member at most,** and for the ends of launches, of which there can be 64. An intent takes three syncs, for its evidence, the folder and the record, and everything else one. On the measured disk, with 8 members, that is about a second. The helper waits up to 10 seconds. A disk that needs more than 100 ms for each sync could reach that with 64 launches ending at once. Their records then wait in the launch files, and nothing is lost.

**Built:** [`turns.rs`](../../crates/zcage-audit-collector/src/turns.rs), which the collector's program uses already. A record or question that has waited 10 seconds for its turn is refused as `busy`, and **then it was not kept**. A launcher that gets that for its first record starts nothing, and the helper sends its own again. What has arrived completely keeps its place, also if its sender hangs up, and its connection counts until then. Half a message takes no place.

## 6. Places and memory

**All helpers count together.** Each launch holds a [slot](zb-m1-helper.md#user-ids), a link that names its user and request. Its target also gets the memory that is set aside. A helper takes a lock, adds up the slots, and makes its own only if the member's part and the total allow it. The kernel frees the lock if the helper dies, and a slot goes only when nothing of its launch is left. **So a launch that can't be ended goes on counting for its own user.**

| Memory for one launch | |
| --- | --- |
| The task's limit | 512 MiB in the example, 1 GiB at most |
| The copies of its inputs | Up to 64 MiB, and two pages for each entry |
| [gVisor and the image, read into memory](zb-m1-artifacts.md) | 25 MB |
| The helper and its writer | **32 MiB, an estimate.** To be measured in the first run in the unit |

**The largest launch needs 1.2 GiB. The parts add up if each holds one,** and then nobody gets more than their part. That takes 2.5 GiB of the machine's memory for each member, so 20 GiB for 8. With less, a member's only launch may be larger than their part, if there is room. **Published limit:** on such a machine, others with large launches can be in the way.

**Built:** [`places.rs`](../../crates/zcage-helper/src/places.rs) has the parts, the sums and the slots, and each launch takes its slot from there. It runs in the sandbox tests on both CPUs. `Shares::read` takes them from the settings and the machine's memory. If either can't be used, it gives an error for the log and no numbers, so nothing new can start and the answer is `settings_unusable`. The number of members comes from the group.

**Questions need memory too.** A helper that refused at once used about 2 MB (measured). One that answers reads one launch's file at a time, twice, with 1 MiB at most. It is counted with 8 MiB.

| Questions at once | Connections | Memory at most |
| --- | --- | --- |
| One member | 8 | 64 MiB |
| 8 members | 64 | 512 MiB |
| 64 members, all of them at once | 512 | 4 GiB |

**This is set aside from the total before the parts are worked out,** with 64 MiB for each member, but never more than a quarter of the total. With more members than that covers, launches could still take memory that questions need, and `check` says so. A question lasts 10 seconds at most: 5 for the greeting and 5 for the answer.

The limits inside one task and those of the helper's unit have their own page. So has the processor. **Published limit:** a member with 16 busy tasks makes the machine slower for everybody. Each task may use one processor, for 10 minutes at most.

## 7. One socket for each member

**Each member has `/run/zcage/helper/<number>.sock`, with their user number. It is theirs, mode 0600.** Today there is one socket for all.

| Tried here with systemd 255, as an ordinary user | Answer during a flood |
| --- | --- |
| The same socket | After 8 to 12 seconds, closed without a word |
| A second socket | After 6 to 33 ms |

- **Why not a limit for each user on the one socket?** systemd has that for local sockets only since version 256, and Ubuntu 24.04 has 255. It also doesn't help with the queue, which all would still share.
- **It takes the place of the access list for this socket.** A new member gets in without a new login, because the socket is theirs. The collector's socket keeps its list. It has one queue too, but the collector takes connections itself and refuses at once.
- One template, `zcage-helper@.socket`, starts the same service as today, and the user is still in the name of each launch's unit. The step that makes today's list starts one socket for each member. It has to run again after a change of the group, as the list does.
- **Who asks is always the kernel's word** and never the name of the socket. If the two differ, the helper refuses. So the name only decides which queue somebody waits in.
- **A removed member's socket stays until that step runs again.** The helper refuses them all the same, because it reads the group at each connection.
- **24 connections for each: 16 for launches and 8 that only questions can use.** So a member with 16 launches can still stop them.
- At most 10 starts a second for each (`PollLimitBurst=20` in 2 seconds). Without that, a flood would keep the machine busy with starting units.
- **The log:** systemd writes some lines for each start. The unit gets `LogLevelMax=notice`, and what a caller can repeat at will gets no line of its own. Otherwise a member could push other programs' lines out of the journal.

## 8. A stop always works

| What could be in the way | Why it isn't |
| --- | --- |
| The allowance or the part is used up | A stop asks for neither |
| The store is full, or the collector is away | The helper answers from the launch's file. The mark of a stop is in `/run`, which is in memory |
| The disk is full | The same. **The task is ended first and the record is written afterwards.** The launch's file has its space already |
| All places are taken, by oneself or by others | 8 connections for questions, on one's own socket |
| Another member floods zcage | Their own socket has its own queue |
| The machine was restarted | Then no task runs any more. The boot service writes the ends down |
| The collector was restarted | It finds the open launches in the store |
| The clock was changed | No step looks at the date |
| `limits.json` can't be read | Only a launch reads it |

**What still can fail:**

- The member's own program floods the member's own socket. Ending that program helps, or an administrator who stops the launch's unit.
- A process that the kernel can't end. The launch is then `unresolved`, as [designed](zb-m1-helper.md#settle).
- The launch's file is damaged and its helper does not work any more. [`stop` is then not answered](zb-m1-helper.md#request-ids-list-and-stop), and the time limit ends the task.
- The machine has no memory left to start the helper that takes the question. The time limit still ends the task.

### A task ends at its time limit on any disk

**Built (ZCAG-96, SEC-AUTH-004, SEC-RES-002).** On GitHub's machines a sandbox case tests it, with only the helper's own write held up. The thread is in [`ender.rs`](../../crates/zcage-helper/src/ender.rs), and [`task.rs`](../../crates/zcage-helper/src/task.rs) starts it. With one thread, a slow or hanging disk held the end back. The second thread only ends the sandbox.

**Before the start.** `runsc create` makes the sandbox's group. Before `runsc start`, the first thread opens that group's `cgroup.kill` and `cgroup.events`, makes a timer and starts the second thread. If any of this fails, nothing starts (`host_failure`). From then on the second thread opens nothing, asks for no memory, and writes no record and no log line. It does not report to the watchdog, which would hide a helper that hangs.

**At the deadline,** and at once [at a stop or when the launcher is gone](zb-m1-helper.md#stop-running), it writes `1` to `cgroup.kill`, and again every 5 ms until the group is empty, for 10 seconds at most, because one write can pass over a process. **An answer from the task doesn't stop this:** also then it writes at the deadline, unless it was told that the launch is over. The first thread may hang after the answer and before the cleanup. Only what is recorded differs.

**If the launch ends first,** the first thread tells it so and waits until it is gone, on every path and before any group is removed. A late write can't hit another launch: the handle belongs to the group that was opened. Tried without root on Linux 7.0: after the group was removed and made again under the same name, the write through the old handle failed, and the process in the new group lived.

**The clock** is `CLOCK_BOOTTIME`, which counts sleep. The deadline, the timer, every wait for the task and the recorded times use it. The last check rounds the time of day up, so the deadline is never after the expiry. After each wait before the start, the first thread looks again and starts nothing whose time is over. The timer does not wake a computer. After a sleep, the task runs until the thread gets the processor.

**Its own end, or the limit.** The first thread sends gVisor the question for the end right after `runsc start`, before it records the start. Were it asked afterwards, a slow write would move the recorded end, and a long one could lose the status. The second thread watches that connection without reading it, and looks once more just before its first write. **The task's own end is a whole answer that had arrived by then, and that the first thread can read.** The second thread only sees that there is something to read. It gives the status and, as the end, that time. **Published limit:** an answer that arrives after the first thread's last look and before the write, a matter of microseconds, is not read, and the launch ends as the time limit. A closed connection or a broken answer from before the deadline is no end of its own and stays `unknown`. Anything else is the time limit, ended at the write.

**The records** are the first thread's, when it gets to them: the cancellation with the time of the kill, then the outcome. So here the task is ended *before* the reason is in the file. **Published limit:** if the first thread never gets back from the disk, the watchdog ends the helper, `settle` says `unknown`, and no record says that it was the time limit. The intent holds the task's limit and names the decisions, which hold the expiry. So a reader of an `unknown` can see that the time was over.

**A hanging disk can also hold the second thread:** the kernel may have dropped pages of the program's own file, and reading them again waits for the disk. So once the second thread has started, the first locks what the helper has mapped (`mlockall`), and nothing starts if that fails. It is safe Rust, the helper is root and needs no other setting of its unit, and the program and its libraries map about 3.3 MiB (measured, ARM64, an optimised test build), within the 32 MiB counted for a helper. What is mapped later isn't locked, and the second thread maps nothing. **Published limit:** no test shows this on a disk that really hangs. What is behind it is the watchdog and `RuntimeMaxSec`.

**If the write to `cgroup.kill` fails,** the thread tries for its 10 seconds and leaves the error for the first thread. That one ends the group as today and names what stays. If it hangs too, the watchdog (about a minute), `ExecStopPost` and `RuntimeMaxSec` are behind it, as today.

**A launcher that is gone, and a stop.** The same thread waits for both (ZCAG-72), because a stop has to work while the disk hangs. It holds the connection to the launcher and the folder of the marks from before the start, waits for the one and looks for the other once a second. A look that fails is no stop. The first thread writes the reason.

**Tests without root.** Plain files stand for the two group files, and a socket for gVisor. What the helper does after `runsc start` is `see_to_the_end`, which [a test](../../crates/zcage-helper/tests/time_limit.rs) calls against a real collector.

- The disk takes 2 s at each of the three syncs in turn, for a task of 1 s: the kill is written within 500 ms after the deadline, and the records say the time limit and that time.
- An answer before the deadline, with the disk still busy, keeps its status. One after the write does not.
- The same slow disk at the record of a gone launcher does not move the end.
- A made-up clock jumps past the deadline: the task is ended at once, also if the kill does not end the fake Sentry. A jump during the note of the start starts nothing. No test shows the real timer through a sleep.
- Told that the launch is over, the thread writes nothing. Without the group's files or its timer, starting it fails.

**What no test without root shows:** that `Task::start` starts the thread before `runsc start`, starts nothing if the thread or the memory lock fails, and drops the thread before the sandbox's group and the view go.

**On GitHub.** The case `fail.time-limit-slow-record` has a word of the helper for tests, `slow-record`: it waits 20 seconds where it writes the record of the start, less than the watchdog. A task with 5 seconds that never ends must be gone by 7, its record must say the time limit and that time, and the helper must show locked memory. Only the helper's own write is held up, and no disk hangs. The helper must also end well, so it has unmounted its view after the thread has ended the task.

## 9. The worst case

With the normal values. The numbers are upper limits and not what to expect.

| | One member, alone in the group | One of 8 members | All 8 together |
| --- | --- | --- | --- |
| Records on the first day | 272 MiB | 142 MiB | 1.1 GiB |
| Each day after that | 136 MiB | 71 MiB | 0.55 GiB |
| Most in the store | 4 GiB, after 28 days or more | 504 MiB, after 6 days or more | 4 GiB, after 6 days or more |
| Besides that, for a time | 132 MiB | 130 MiB | 144 MiB |
| Launches at the same time | 16 | 8 | 64 |
| Memory | Half of the machine's | A sixteenth | Half |

"Besides that" is the rest of the segment in use, the one that is ready, and 256 KiB for each open launch.

The table is for a group that stays the same.

**What stays possible:**

| When | Others | The member |
| --- | --- | --- |
| One member uses up everything they can | Launch, ask and stop as before. A record waits for one more record | Stops and lists launches, asks for their own results. Running tasks go on to their end. Reading evidence has to wait, because it needs a record |
| All members do | Nobody is left | The same. All ends are recorded |
| Other programs fill the disk | No new launch, for anybody. **zcage can't prevent that.** An administrator can give `/var/lib/zcage` a disk of its own | Stops work, and ends are recorded |

## 10. What a user sees

| Reason | Text | When it ends |
| --- | --- | --- |
| `over_limit` | How many seconds until there is room for one launch | By itself, in a minute or a few |
| `store_part_full` | That an administrator has to begin a new store. It says how much is used and what the part is | Not by itself |
| `too_many_launches` | How many are running and how many may | When one ends |
| `no_memory_left` | What the launch needs and what is free of the part | When one ends |
| `settings_unusable` | That an administrator has to look at `/etc/zcage/limits.json`. What is wrong with it is only in the helper's log | Not by itself |
| `busy` | Try again. The launcher does that itself for up to 10 seconds | Soon, or when an open launch ends |

- `check` shows the member's part and what is used of it, and warns from three quarters of the store on. The collector writes that to the log too, once a day, for the administrator.
- **None of these says anything about another member,** as long as the parts add up. If they don't, `busy` shows that others are using zcage.

**A new store.** A full part ends only with one. There is no command for it yet, and ZCAG-84 is the ticket for it. It has to wait until no launch is open, stop the sockets, move the store and the evidence away together, make new ones and start again. Afterwards `result` and `read` don't find earlier launches, and an administrator can check the old store as a copy. The helper's small files stay, so a request ID is still used only once.

## 11. Every number

| Number | Reason | Cost |
| --- | --- | --- |
| Store 4 GiB | The most that opens in about 25 s and fits into 1.5 GB of memory | A launch right after boot waits that long |
| At least 4 KiB a record | Limits number and bytes with one sum. It is also a block on the disk | Small records count for up to eight times their size |
| 64 MiB for the collector | 16,000 records: with 8 members and one count a day, over 5 years | 1.6% of the store |
| Allowance: an eighth of the part, 128 MiB at most | 2,900 launches in a day, and a week or more to a full part | A heavy day is slowed down, sooner with many members |
| Questions: a 64th, 8 MiB at most | More refused questions than a person or a sound script asks | The same for `read` |
| 96 KiB for a launch's records | 87 KB is the largest possible | 6 MiB with 64 launches, given back |
| 64 MiB ready as the next segment | A broken end must not cost the last records | 64 MiB of disk, always |
| 8 MiB for a question | The helper's own memory and two readings of a file | Up to a quarter of the memory for launches |
| 256 KiB for a launch's file | An order's message has 64 KiB at most, and the rest is about as large as the records | 16 MiB with 64 launches, given back |
| 16 and 64 launches | From the [helper's design](zb-m1-helper.md). 64 need 1.6 GB for gVisor and the image alone | |
| 8 more connections | A few questions at once, each 5 s long at most | |
| 10 starts a second | A launch takes longer than a second, so 16 at a time stay below it | At most 640 starts a second with 64 members, which only all of them together reach |
| Count every 10 s | Each time is a sync, which takes 11 ms | Up to 1,600 lost in a crash |
| Half of the memory | The rest is for the system and for other programs | |

## 12. Tests

All users are made up, and the clock is handed in. **"No root" means that it runs in the ordinary tests.**

| Test | Where |
| --- | --- |
| One user floods with sessions, refusals and refused questions. The allowance ends it. A second user's launch gets all its records, each within one turn | Collector, no root |
| 8 users use up their parts, and each gets exactly the part. With 7 full, the last can still launch | Collector, no root |
| Over the limit: another's and an unused ID get the same bytes. A `read` shows nothing. One's own `result` is answered | Collector, no root |
| Allowances and counts after an ordinary restart, after a kill at each step of replacing the file, with the file missing and with it damaged. Never more allowance than before, and at most 10 seconds of counts lost | Collector, no root |
| The date jumps forward and back by a year, and the boot ID changes: no limit ends early | Collector, no root |
| The largest launch, with the longest names and 64 rules, stays under 96 KiB. **If somebody makes a record larger, this fails** | Collector, no root |
| Somebody joins a full store, and somebody is removed: the total is never passed, the parts are worked out again, and `check` tells the new member | Collector, no root |
| Evidence that doesn't fit: `OverLimit`, no file, no record, and the same sequence number can be used | Collector, no root |
| A crash in the middle of a write, and then a disk that says "full": the ends are in the segment that was ready. After it, the older one has no space behind its end | Store, no root |
| Every record after an intent is taken with an allowance of zero, a full part and a store that can't allocate | Collector, no root, with a disk that says "full" |
| The made-up producer goes over 96 KiB: that launch ends with `audit_quota`, and another finishes | Collector, no root |
| 100 helpers at once take places: never more than the part and the total. One is killed with the lock held. An unresolved launch still counts | Helper, in an ordinary folder, no root |
| A stop with a disk that says "full", no collector, no readable `limits.json` and 16 launches: the task is ended before anything is written | Helper, no root |
| The text of the units: the socket's owner, 24, 10 a second, the log | Helper, no root |
| A connection whose user isn't the one in the socket's name is refused, and so is a removed member whose socket is still there | Helper, no root |
| Each member's socket while another floods | **Sandbox run.** It needs two members with sockets of their own |
| A disk that is really full: launches are refused, a stop works, the ends are there afterwards | **Sandbox run,** with a small filesystem that root mounts |
| The memory of 16 launches, against what was set aside | **Sandbox run** |

**The last three are open.** They need the helper in its unit, and two of them more than today's permission. For two members: of the two test users that are allowed, one may use zcage and one may not. And a mounted small filesystem is new as root. Both are asked for when the code exists.

## 13. What changes elsewhere

| Where | Change |
| --- | --- |
| Messages | `Room` with its answer, `OverLimit` with the seconds, counts from the helper. New reasons. So a new version of the messages |
| Audit format | The new type `requests.counted`. A launch without a place or memory is refused as `prerequisite_unmet` with that name in `unmet`. Neither changes an existing type |
| Collector and store | Turns, allowances, the file of usage, a segment that is ready, giving back what is behind the end of an old one, and one more folder that the collector may write in |
| Helper | Asks for room before the file, records the start of the session before the copies, the lock and the sums, no line for what can be repeated |
| Units of ZCAG-70 | One socket for each member in place of the access list on `helper.sock` |
| Installer | The folder for the usage, `limits.json`, the command for a new store (ZCAG-84) |

**Order:** first the collector's turns, allowances and count, after ZCAG-80. Then `Room` and the allocation. Then places and memory in the helper. The sockets come with the helper's unit (ZCAG-70). **Until ZCAG-84 is done, the limits run only in tests.**

## Left out

- **A limit for each program of a member.** They have the same user, so nothing here can tell them apart. One's own program can use up one's own part.
- **Taking old records out of the store.** That would need [a design of its own](zb-m1-evidence.md#6-retention). It would make a new store unnecessary.
- **Lending free parts to others.** See the choice at the top.
- **The limits of a broker** (SEC-RES-004 in ZB-M3).
