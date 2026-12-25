# zcage-audit-store

zcage's audit store: append-only files that one user owns, and the check that says what is missing from them ([SEC-AUD-004](../../docs/requirements.md#sec-aud-004), [SEC-AUD-008](../../docs/requirements.md#sec-aud-008), [SEC-CFG-002](../../docs/requirements.md#sec-cfg-002)). It is the first part of P4 in the [build plan](../../docs/design/zb-m1-plan.md#4-the-audit-store).

**The [collector](../zcage-audit-collector/README.md) writes it.** This crate takes records that its caller built and names a sending user for each. It does not ask the kernel who that is, and it does not judge a record against the [audit schema](../../docs/design/audit-schema.md). No matrix row is met by it.

## Format 1

A store is a folder with mode 0700. Its files have mode 0600.

- `format` is exactly three lines: `zcage audit store 1`, `records zcage.audit/v1` and `store <32 hex digits>`, each ending with a newline. The digits are random.
- `segment-0000000000000001` and on. No segment grows past 64 MiB.
- `new-file` is a file being made. It is given its own name once it is whole, so it never holds anything that was acknowledged. While the store is open it is mostly the next segment, [allocated](#space) and empty.
- Anything else in the folder makes the store unknown.

All numbers are big-endian. A segment starts with a header of 92 bytes.

| Bytes | Content |
| --- | --- |
| 8 | `zcageseg` |
| 4 | Format version, 1 |
| 16 | Store ID, as in `format` |
| 8 | Segment number, as in the name |
| 8 | Log position of the first record that may be here |
| 8 | Where the good data of the segment before ends, or 0 |
| 8 | How long the segment before was when this one was made, or 0 |
| 32 | SHA-256 of the 60 bytes above |

Then records, each in a frame.

| Bytes | Content |
| --- | --- |
| 4 | Length of the record, at most 1 MiB |
| 4 | The same, with every bit turned over |
| 4 | The user that sent it |
| length | The record, as JSON |
| 32 | SHA-256 of the length, the user and the record |

Segments are numbered from 1 without a gap. In segment 1 the first position is 1 and the last two numbers are 0. In a later one the good data ends at 92 or more, and the length is at least that and at most 64 MiB. Segment numbers, log positions and sequence numbers run from 1 to 2^53 - 1, as in the audit schema. At the largest, nothing more is written.

Only `init` makes a store, and installation is to call it once. Opening never makes one, so a deleted store does not come back empty.

## Writing

One record is written and synced before the next. So only the last record of a store can be unfinished. Nothing is ever cut or rewritten.

- **A cut.** Bytes at the end of the last segment are an interrupted write if they are shorter than the two length words, or their frame reaches past the end, or they are all zeros, or they are one whole frame with a wrong sum. They are kept. The next record starts a new segment, whose header says where the old one is good and how long it is, after the old one is synced. Each of these four can also be an acknowledged record that was cut or damaged later, so the check always names both.
- **A segment that holds no record** is one whose write was interrupted before a byte of it arrived, or one whose records were cut away. The check names it, and the writer leaves it and starts the next.
- **Anything else that cannot be read** makes the store unreadable. It is not read or written, and its bytes stay. A power cut could in rare cases leave such bytes. Then an administrator has to set the store aside.
- **A failed write**, such as on a full disk, is not acknowledged. The next record starts a new segment. If the write was to start one, nothing of it is left.
- **A new segment is named with its header and first record in it**, so a crash leaves none without a record.
- **A failed sync** stops the writer for good, because a later sync can falsely succeed. The service that runs it must not restart it by itself.
- **Opening** reads and checks the whole store first, then syncs the last segment, because a record there is acknowledged again when it is sent again.
- **A record sent again** by the same user, differing in `ingestion` only, is not written again. Another record under the same event ID is written, and both stay.

## Space

The writer takes space on the disk before it writes into it (SEC-RES-004). This is on Linux. A file's length stays what was written into it, so the format is as above and a copy needs nothing.

- **The segment that is written to and the next one are allocated whole**, 64 MiB each. So an open store takes up to 128 MiB, also while it holds little. A store that is closed keeps what it took.
- **When a segment is left, what was taken behind its end is given back**, and no byte changes. Opening does it again for every segment but the last.
- **A caller can set bytes aside** (`set_aside`). Then `append` writes into a segment only while they still fit behind the record. `append_end` may use them.
- **On a full disk or a quota** there is no next segment, and `room` says so. With bytes set aside, `append` then refuses a record that would use them, also after a write that failed, and `append_end` goes on in the segment that is there, or in the one that is ready. A write that failed leaves a segment that nothing more is added to, so its room is lost. **With no next segment ready, the end then goes into one for which no space is kept,** and a full disk can refuse it. Any other failure to allocate counts as a full disk. Part of an allocation that failed is given back with its file.
- **A next segment that could not be had is tried for again** when `room` is asked or a segment is begun, and else after 256 records. On a disk that is nearly full, one try can take all that is left for a moment, from other programs too. So `room` and the beginning of a segment try at most once in 5 seconds after a try that failed, and until then the answer stays. So after space was freed, the next try comes with the first `room` or beginning of a segment that is 5 seconds or more after the last failed one, or after 256 records.
- **A segment that isn't allocated**, such as one from before or one made while the disk was full, is left as soon as there is one that is.
- **Published limit:** some filesystems can't allocate in advance. The store works there without this promise, and `room` says yes. On a copy-on-write filesystem, such as btrfs, the allocation can succeed and still promise less, because a block that is written again may need new space. We haven't tested one. Nothing tells the user yet.

## Checking

`check` reads a store or a copy of one and changes nothing. It reports missing segment files, segments shorter than they were or without a record, missing log positions, records outside every session of the collector's, missing and repeated sequence numbers, sessions without their end, records after an end, several records under one event ID, intents without an outcome and interrupted writes. A session and an event ID belong to the user that sent them, so one user's records cannot disturb another's.

**Every record must lie between the start and the end of a session of the collector's.** Nothing would show that a record outside one, and all that follows it, had been cut off. So a store that was just made, with no such session, is not complete either. The collector is to write the start of its own session before anything else, its end after everything else, and to take the role `collector` from no one else.

A copy of a store that is still being written has a collector session without an end. It is never called complete. A check beside a running writer can also catch a record half written.

## Evidence

`check_evidence` checks a store, or a copy of one, together with its folder of
evidence ([SEC-AUD-006](../../docs/requirements.md#sec-aud-006)). A
`launch.intent` names a file by its ID, which is 32 hex digits, with the digest
and size of the stored, encrypted bytes, so no key is needed. It reports the
files that are **lost**, those that are **damaged** and the names that **no
record holds**. A file that is gone has **expired** if a later `evidence.expired`
names it. One that is still there beside such a record is **still to be deleted**,
as a crash between the two leaves it. An expiry that was recorded sooner than the
days that it states allow is reported too. A file that **can't be read** is
reported with the error, and isn't called lost. **A check whose folder goes away
meanwhile fails** and calls no file lost. None of these makes a session
incomplete.

The days count from when the collector got the intent, **corrected by its
`clock.read` records** where its clock was wrong, or by how long the computer
has been on since, whichever says first that they have passed
([retention](../../docs/design/zb-m1-evidence.md#6-retention)). There is no command for either check yet.

## What is not seen

- **A cut at the end of a collector's session.** All that follows can be removed, whether by cutting a segment there, by taking later segment files away or both, and nothing shows. Only a header left behind with no record after it shows. A test takes away each file of a store and cuts each segment at each byte, and finds no other such place.
- **An older copy of the whole store** put in the place of the newer one.
- **A change made by somebody who can write the store**, which is the collector's user and root. The sums find damage. They are not signatures, and whoever rewrites a record can rewrite its sum.
- A producer that never got a first record in leaves no session.

## Opening takes longer as the store grows

A writer reads every record when it opens, and keeps every event ID in memory. On one ARM64 machine, release build, with the store on a filesystem in memory and records of about 4 KiB, which is a large one:

| Records | Size | Time to open | Peak memory |
| --- | --- | --- | --- |
| 10,000 | 39 MiB | 0.2 s | 47 MiB |
| 100,000 | 397 MiB | 2.2 s | 173 MiB |
| 300,000 | 1.2 GiB | 6.8 s | 272 MiB |

So past about 100,000 records the start takes more than a few seconds, and a cold disk adds its own reading time. Nothing removes old records: only the content of a command expires ([retention](../../docs/design/zb-m1-evidence.md#6-retention)). To measure again:

```sh
cargo run --release -p zcage-audit-store --example start_time -- 100000
```
