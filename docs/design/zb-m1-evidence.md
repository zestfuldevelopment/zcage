# Protected evidence

**Design for [SEC-AUD-006](../requirements.md#sec-aud-006) and the reading and keeping of [SEC-AUD-004](../requirements.md#sec-aud-004) · P12 of the [ZB-M1 plan](zb-m1-plan.md#order-after-the-first-slice) · 24 December 2026**

P12a to P12e are built and tested without root ([pull requests](#pull-requests)). The checks on GitHub machines (P12f) are still to come, so the matrix row stays Pending.

## In short

- The only sensitive content that ZB-M1 records is the command line.
- The helper withholds arguments that look like credentials before anything is written.
- The collector encrypts the command line into a file of its own, which the audit record names. The key is in a folder of its own.
- `zcage audit read <request ID>` asks the collector, which records every read.
- After the retention time the file is deleted. The audit record stays, and the check tells "expired" from "lost".

## What the project owner decided

On 24 December 2026, after seeing the other choices (ZCAG-90):

| Choice | Decided | Other choices |
| --- | --- | --- |
| How long command lines are kept | 30 days. An administrator can set 1 to 3650 days, and a user can't | 7 or 90 days |
| Whether they are recorded at all | Always, and encrypted. There is no switch to turn it off | A switch for the administrator. The schema leaves room for it |
| Removing old records without content | Not in ZB-M1. They stay | Design it as a part of its own |

**What a key file protects** is a limit of this design: a copy of the store, and not a removed disk. Binding the key to the computer's security chip can come later (see [The key](#4-the-key)).

## 1. What is protected

Every field that ZB-M1 records, or has a place for:

| Content | Where | Treatment |
| --- | --- | --- |
| Arguments, with the program as argument zero | `launch.intent` | **Protected.** Credentials are redacted first, the rest is encrypted |
| Working directory | `launch.intent` | Clear. It is always `/` |
| Input names | Decisions | Clear. Whoever asks for the launch chooses them: up to 128 letters, digits, `.`, `_`, `:` and `-` |
| Profile and rule names | Decisions, intent, refusals | Clear. The owner chooses them |
| Resources | Decisions | Clear. A resource's key is a digest of its device, inode and creation time, and holds no path |
| User, request, event and grant IDs, rights, expiry, times, results, exit status, reasons, unmet names | All | Clear |
| Machine name and CPU | Workload records | Clear |
| Correlation ID | Decisions, refusals | Clear. It is a UUID, and `zcage` sends none today |
| Rationale | Caller statements | Evidence, as the schema has it already: the record holds a reference. No message carries one yet |
| Claimed identity | Caller statements | Clear. A name of at most 256 characters, in the record as the schema has it. No message carries one yet |
| Snapshot digest, destination | | None in ZB-M1 |
| Paths and names of files, contents of inputs | | Never recorded |
| Environment | | Never recorded. The helper sets the workload's own, and the caller's is not sent |
| Workload output | | Never recorded |
| Prompts and tool inputs | | There are none before ZB-M3. They will use the same form |

So the protected content is the command line, and nothing is added to make the store look fuller. It is what [SEC-AUD-003](../requirements.md#sec-aud-003) asks to be kept exactly, and it can hold paths, search terms, source text and credentials.

The schema also calls requesters, the caller and requested rights `protected`. That means they stay out of routine telemetry. They are not encrypted: the collector must know whose each record is to answer only that user, and in ZB-M1 the rights are only `read` and `write`.

**Published limit:** a copy of a store shows who asked for what kind of launch, when, on which machine, with which names, and how it ended.

**Left out.** Encrypting whole records: a check would then need the key, and the plan says that the fields for completeness stay clear. Keeping the program's name clear: a copy would show what was run.

**Routine telemetry** is the journal. The helper and the collector never write an argument to it, and a test holds them to that.

## 2. Redaction

**Who and when.** The helper, when it builds the intent's message, before it writes the message into the [launch's file](zb-m1-helper.md). So a withheld argument is in no launch file, message, record or evidence. The message's arguments get a type of their own that only the redaction function and the message decoder make, so the real command cannot be put there by mistake. It is one pure function in `zcage-protocol`, tested without root.

The real command still reaches the sandbox. Its specification holds it, in the task's folder under `/run/zcage/work`, which only root and the task's file server can enter, until the task's cleanup removes it.

**What is withheld.** A whole argument, with `withheld_reason` `suspected_credential`. Its position and the count survive, and its length and digest are not recorded. It is withheld when one of these holds:

1. It contains a known shape. A **word** here starts at the start of the argument, or after a character that is not a letter or a digit, so `task-runner` and `disk-usage` don't start an `sk-`. Each prefix must start a word and be followed by enough:

   | Shape | Needs after it |
   | --- | --- |
   | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` | 20 letters, digits or `_` |
   | `sk-` | 20 letters, digits, `-` or `_` |
   | `xoxa-`, `xoxb-`, `xoxp-` | 10 letters, digits or `-` |
   | `AKIA`, `ASIA` | Exactly 16 capitals or digits |
   | `eyJ`, a JSON web token | Two more parts after dots, each part 10 characters at least |
   | `Bearer` and a space | 8 characters without a space |
   | `Authorization:` | Any value |
   | The header of a private key | Nothing |

   It also contains a shape if it holds a URL with a password before the `@`, or a URL with anything before the `@` whose scheme is `http` or `https` or ends in one of them, as in `https://TOKEN@host/repository` and `git+https://TOKEN@host/repository`.
2. It gives a value to a secret's name, as `name=value` or `name: value`. After case, `-` and `_` are ignored, the name ends in `password`, `passwd`, `secret`, `secretkey`, `token`, `apikey`, `accesskey`, `privatekey`, `credential`, `credentials` or `authorization`.
3. It follows an option whose name ends in one of these, such as `--token`: as the next argument, or as the next word inside one argument, as in a script.

The exact patterns are a list in the tests, with made-up secrets and with ordinary arguments that must stay, such as `task-runner`, `disk-usage`, `--token-file` and `--max-tokens`.

**Published limit: some arguments are withheld without need.** `max_token=100`, `--page-token 3` and `http://name@host` hold no secret and are withheld, because a name or a shape is all that the helper can judge. That is the right side to err on, and the record says that something was withheld.

**Published limit:** this finds some secrets and not all. It does not find `-p secret`, `-u user:password`, a name and value with spaces around the `=` such as `password = x`, a secret with no known shape, one split over two arguments or one that is encoded. That is why the rest is encrypted too. A command line is also shown to other local users in the process list while `zcage` runs, and is kept in the shell's history, so it is no place for a secret.

**Left out.** Redacting in the collector: the helper's file would already hold the secret. Withholding part of an argument: the schema replaces a whole one, and a part shows the secret's shape. Patterns that the owner adds: more for root to read, and it can come later.

## 3. The cipher and the package

**XChaCha20-Poly1305**, from RustCrypto's [`chacha20poly1305`](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305), with its default features off and `alloc` and `zeroize` on.

| Fact | |
| --- | --- |
| Version | 0.11.0 |
| Licence | Apache-2.0 or MIT, as for every package it brings |
| Oldest Rust | 1.85. zcage pins 1.100.1 |
| New in `Cargo.lock` | `aead` 0.6.1, `chacha20` 0.10.2, `chacha20poly1305` 0.11.0, `cipher` 0.5.3, `cmov` 0.5.4, `ctutils` 0.4.9, `inout` 0.2.6, `poly1305` 0.9.1, `universal-hash` 0.6.1, `zeroize` 1.9.2 |
| Advisories | RustSec, read on 24 December 2026: none against this package. Three of those it brings have had one, for older versions than these: `chacha20` (RUSTSEC-2019-0029), `cmov` (RUSTSEC-2026-0003) and `ctutils` (RUSTSEC-2026-0385) |
| Reviews | One, by NCC Group in February 2020, [five person-days](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/). The package's notes say it found nothing significant |

**What this design relies on without having read it.** The full report of the review: its link no longer works, so only NCC Group's summary could be read. That the review found nothing significant is the package's statement. Which version was reviewed, and whether XChaCha20 was in its scope, is not checked. The package has had releases since, which that review did not see.

**So zcage tests the cipher itself.** XChaCha20-Poly1305 has no published standard, only an [IETF draft that expired in 2020](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03), and the package says so. P12b runs that draft's test vector for the whole cipher (appendix A.1) against the package, so that an update which changes the cipher fails a test. The package's own tests also run Project Wycheproof's vectors for it. Vectors show that the output is right for those inputs, not that the code takes constant time or has no other flaw.

The package's code for particular processors uses `unsafe`. zcage's own code stays without it.

**A nonce is never used twice.** Each evidence file gets 24 new random bytes from the kernel. There is no counter and no saved state, so a crash, a restored backup or a copied disk cannot repeat one. That two of a billion files under one key get the same nonce has a chance of about 1 in 10^40. Without random bytes nothing is encrypted.

**What a file is bound to.** The authenticated data is these, in this order, each of a fixed length:

| Part | Bytes | Taken from |
| --- | --- | --- |
| The label `zcage.evidence/1` | 16 | The collector |
| The store's ID | 16 | The audit record |
| The evidence's ID | 16 | The audit record |
| The intent's event ID | 16 | The audit record |
| The launch's user, `who.caller` | 4 | The audit record |
| The key's ID | 16 | The file's header, which also says which key to read |

The user is the launch's, as the record names it. It is not the user in the store's frame, which is root for every intent, because the helper sends them. So a file that was moved to another record, store or user does not open, and a changed key ID fails too.

**The file.** `zcageevd` (8 bytes), format version (4), key ID (16), nonce (24), then the encrypted text and its tag. The text is JSON with the arguments, in the schema's forms. Its name is the evidence's ID. It is not padded, so its size shows about how long the command line was.

**Left out.** AES-256-GCM (`aes-gcm`, in the same review): its nonce is 12 bytes, too short to draw at random without a limit, and a counter has to survive crashes and restores. AES-GCM-SIV: it forgives a repeated nonce, which 24 random bytes don't need, and that review did not cover it. `ring`, `aws-lc-rs` and libsodium: they bring C or assembly into the collector. A new key for each file, wrapped by a main key: it adds a step and gains nothing when a file is deleted whole.

## 4. The key

| Question | Answer |
| --- | --- |
| Where | `/var/lib/zcage/keys`, beside the store (`/var/lib/zcage/store/audit`) and the evidence (`/var/lib/zcage/store/evidence`), not inside them |
| Owner and mode | `zcage-audit`. Folder 0700, files 0400. So the collector and root can read it |
| Files | `key-<ID>`, which holds 32 random bytes, its ID and a sum that shows damage, and `current`, which names the key for new evidence |
| Who makes it | The installation, with `zcage-audit-collector init`, which makes the store, the evidence folder and the first key, as `zcage-audit` |
| Use | The collector reads `current` and the key that it names each time it writes evidence, so a change needs no restart. It reads the key that a file names when it reads that file. Each time it checks owner, mode, type and sum, and it wipes the key from memory afterwards. The unit can write the store and the evidence and not the keys, and gets `LimitCORE=0` |
| The folder, `current` or the key that it names is missing, unreadable, damaged or open to others | The collector runs. Every record without content works as before, and so does its check. No new intent is taken ([Failure](#8-failure)), and reads of evidence under a key that cannot be read say it is unavailable |
| An older key is missing or damaged | Only reads of the evidence under it say it is unavailable. New launches go on under the current key |
| Change | `zcage-audit-collector new-key`, by an administrator, also while the service runs. It writes the new key whole and syncs it, and then replaces `current` by renaming, so the collector reads the old name or the new one. The next launch uses the new key. Old keys stay to read old evidence, which expires in time. Nothing is encrypted again |
| Uninstall | Keeps store, evidence and keys, or removes all three when asked to remove the data (P6) |
| Reinstall | `init` never replaces a store. Over an existing store it makes no key: only `new-key` does, so evidence does not become unreadable without somebody asking |

**Published limit.** The key is on the same disk as the evidence. It protects a copy of the store and the evidence folder that leaves without the keys. **It does not protect a removed disk, a disk image or a backup that holds the keys too.** Disk encryption does that. Leave the keys folder out of backups, or keep its backup apart.

**Left out.** Binding the key to the computer's security chip (`systemd-creds` with TPM2) would protect a removed disk. Not every computer has one, we have not tried it, and a reset chip loses every key. It can come later without changing a record. A passphrase: the collector starts at boot with nobody there.

## 5. Reads

One new question on the launcher's socket: `read`, with a request ID and nothing else. The collector takes the user from the kernel and looks up the user and the ID together.

| The request | Answer | The `audit.read` record says |
| --- | --- | --- |
| The asker's, with evidence | The command line, with withheld arguments marked | Allowed, given |
| The asker's, with an expiry recorded, or older than the retention time | Expired | Allowed, expired |
| The asker's, with the file or its key lost or damaged, with two intents, or with a setting that cannot be read and no expiry recorded | Unavailable | Allowed, unavailable |
| The asker's, without an intent | Nothing was recorded | Allowed, nothing recorded |
| Another user's, or an ID nobody has used | `NoResult`, as for `result` | Denied |

- **A recorded expiry decides.** Once `evidence.expired` is on disk the answer is `Expired`, also if the retention time was raised later. Without one, evidence older than the retention time is `Expired` too, before the next round has deleted it. Without a setting the collector cannot know the age that is allowed, so it shows nothing.
- **The record is on disk before the answer.** If it cannot be written, the answer is `NotKept` and nothing else.
- **A denied read says nothing about the record.** Another user's request and an unused ID take the same steps and give the same answer and record.
- **Limits.** One request ID for each question. A command line that fitted into an order fits into an answer. After each read the connection is held for 100 ms and closed, as after a refused `result`.
- **Published limit:** until [P10](zb-m1-users.md), nothing limits how often a user reads, and each read makes a record. After that, a read over the limit is refused and shows nothing.
- **Root** is refused on this socket, so it cannot read through the collector. Root can read the key and the files, and we publish that.
- `zcage audit read` shows the arguments through `zcage-display`, so they cannot act on the terminal ([SEC-OUT-002](../requirements.md#sec-out-002)). `--json` gives them as data.

**What is wiped from memory, and what is not.** The collector wipes the text that it encrypts, the text that it decrypts for a read or to compare an intent that is sent again, the arguments that it takes for an answer, and the answer itself. **It does not wipe** the message that brought a command and what was read from it, the values that the encrypted text is built from, or what its JSON parser used on the way. `zcage` wipes nothing: it shows the command and ends.

**Left out.** Reading by event ID, which a user does not know. A list or a dump of all of one's evidence. A tool that decrypts a copy for an administrator.

## 6. Retention

**Evidence is in files of its own.** The intent's record holds a reference: store, evidence ID, digest, size and omissions. The digest and size are of the stored, encrypted file, so a check needs no key and the digest confirms no guess about the content.

**Writing.** The collector writes the file under a temporary name, syncs it, renames it and syncs the folder. Then it writes the intent. A crash between leaves a file that no record names.

**Expiry.** At its start and once an hour, the collector takes each file whose intent it got longer ago than the retention time, as [corrected for a wrong clock](#6-retention). It reads its clock once for the round, and uses that reading for every age and as the time of every expiry record, so a step of the clock during a round cannot make a record that looks early. For each such file it writes `evidence.expired`, with the evidence ID, the event ID of the record that refers to it (the intent) and the retention time in days. When that is on disk, it deletes the file and syncs the folder. After a crash between the two, the next round deletes the file and writes no second record, also if the retention time was raised meanwhile. A file that no record names is deleted once it is older than the retention time by its own date, without a record. It can hold a command line too, after a crash between the file and its intent, and so can one that still has its temporary name. It is not deleted sooner, because after an old copy of the store was put back, it may be newer evidence. A file with any other name isn't ours and stays.

- **A damaged file expires like any other.** What it held was wanted no longer than the rest.
- **A file that is already gone gets no expiry record.** Nobody saw it expire, so it stays lost.
- **If two records name the same file,** it stays until both are old enough, and the expiry record names the later one.

**Launches don't wait for a round.** Finding out what is due takes one turn at the store, without reading a file, and each expiry record takes a turn of its own, as a member's record does. The files are deleted outside of these turns, and the folder is synced once at the end of the round. A stop waits for one file at most, and the next start goes on with the rest. The records are charged to nobody: [each intent has paid for its later one](zb-m1-users.md).

**A round that can't go on ends.** If a record can't be written, for example because the disk is full, its file stays, and so do those after it. The same goes for a file that can't be deleted. The log says why and how many are waiting, and the next round tries again. **Published limit:** until then the content stays on the disk for longer than the retention time. Nobody is shown it, because `zcage audit read` goes by the age and answers that it has expired. A store that can't take the record of the read answers that it was not kept, and shows nothing either.

**A wrong clock.** An age is counted from when the collector got the record, by its own clock. That clock can be wrong: a computer without a battery for it starts with an old time until the time is set. So the log says what the clock did, and ages are corrected by that.

- **The collector records its clocks** (`clock.read`): the time of day, the time on the clock that nobody sets and that runs during sleep (`CLOCK_BOOTTIME`, as for grants), and the computer's boot ID. It does so at each of its starts, before it serves anybody, and when the two clocks move apart by more than an hour, either way. No round runs before that record is on disk.
- **After a jump,** all that was recorded since the computer's start counts from the time of the jump.
- **A time that is behind the log,** by more than an hour, may be wrong: at a start of the computer, also if no jump ever comes, or after a jump back. A clock that jumps back may have been set right after being ahead, or set wrong, and the log can't tell which. What is recorded in that start of the computer, after a jump back also what it recorded before the jump, waits until the collector reads a time that is past the latest one in the log, and counts from then. So does what later starts record while they are behind too. The log's latest time is never forgotten.

Each counts evidence from a later time or holds it. So **if the collector's clock was never ahead of the true time, nothing younger than the retention time is deleted,** except as the [published limits](#6-retention) say.

**Evidence also expires once the computer has been on for the retention time since it was recorded.** A clock that was once far ahead, say in 2050, would otherwise keep what came then until 2050, and the log can't tell which of two clocks was wrong. It doesn't have to: the clock that nobody sets shows how much time has passed at least.

- **The time on is added up over all starts of the computer:** for each, from the first reading after the evidence was recorded to the last one of that start. What lies before the first and after the last isn't counted, and neither is the time that the computer is off. So the sum is never more than the time that has passed.
- **While the log is in doubt,** which is while records wait for a time past the latest one in the log, the collector also writes `clock.read` once an hour. Without doubt no more records are written than at starts and jumps.
- **The first of the two measures to say "expired" decides.** A computer that is always on is then late by little.
- If the hourly record can't be written, such as with a full store, that time is not counted, and the collector says so in its log.

The records stay with their store, so the check of a copy counts ages the same way.

**A jump ahead also stops expiry.** It would make everything old at once. So before each later round the collector compares the two clocks with the round before. If its clock has gained more than an hour on the other one, it expires nothing until its next start, and writes a line in the log. A computer that only slept is not mistaken for one whose clock jumped. A computer that sets its clock after the collector's start looks like a jump too.

**Published limits:**

- A clock that is far ahead when the collector starts deletes evidence of earlier starts of the computer that is not old.
- A computer that starts with the time at which it was switched off, and never gets the right time, shows nothing in the log. What it records counts as older by the time that the computer was off. The same holds if it is switched off right after the time is set, before the collector has recorded the jump.
- **A time that is past the latest one in the log ends the waiting, although it can still be behind the true time.** What waited counts from it, and so as older by what it is behind.
- **A clock that was once ahead** leaves a time in the log that the right time is behind, whether it is set right while the computer runs or after it was switched off. What was recorded in that start of the computer and since waits until the true time is past that one, so after 20 days ahead it is kept about 20 days longer. Until then it goes only by the time that the computer was on. A computer that is on for 8 hours and some minutes a day counts 8 of them, so 30 days take 90 days, or 103 if it is switched off just before the eighth hourly reading. **One that is never on for a whole hour counts nothing,** and keeps that evidence until a time past the log's latest is read.
- A step of an hour or less is not noticed.
- A file that no record names goes by its own date, which nothing corrects.
- A store from before these records has none, and counts by the times of its records.

**Expired or lost.** The collector checks this after its start, while it takes connections, and `zcage audit check` does it for a copy when it is given the evidence folder.

| File | Expiry record | Verdict |
| --- | --- | --- |
| There, digest matches | No | Kept |
| Gone | Yes | Expired |
| Gone | No | **Lost** |
| There | Yes | Expiry not finished |
| There, digest differs | Either | **Damaged** |
| Named by no record | | Reported |

An expiry record for evidence younger than the time that it states is reported too. **A folder that goes away during the check fails the check,** and none of its files is called lost. Lost or damaged evidence is reported beside the sessions. It does not make a session incomplete, so `result` is as before.

**The setting.** One for the computer, `/etc/zcage/audit.json`, which only root can write: `{"format": 1, "evidence_days": 30}`, with 1 to 3650 days. Without the file it is 30 days. The file is read as [every setting of the computer](zb-m1-users.md) is: it and its folder belong to root, nobody else can write to either, and it is a regular file of at most 4096 bytes. A file that cannot be read or understood, or that names another format, stops new evidence, all expiry and all reading of evidence, and no default is used in its place ([SEC-CFG-002](../requirements.md#sec-cfg-002)). The collector reads it for each new evidence, round and read, so a change needs no restart. It applies by age to all evidence, so a shorter time removes older evidence in the next round. **It is not the user's to set:** a program running as the user could shorten it and erase what it ran.

**Published limits.** Deleting a file does not scrub the disk. A backup made earlier still holds it. Root can set the clock, and [a wrong clock](#6-retention) is corrected only as far as the log shows it. Only the content expires: the records stay, so the store still grows and still takes longer to open ([store](../../crates/zcage-audit-store/README.md#opening-takes-longer-as-the-store-grows)).

**Left out.** A key for each file, deleted while the encrypted text stays in the record: twice the files, the store grows with dead content, and a backup of the keys keeps them. Removing segments of the store: a removal as planned would look like a cut. Writing the store anew: it is append-only.

## 7. The audit schema

`zcage.audit/v1alpha1` becomes `zcage.audit/v1` with these changes, all in one pull request.

1. The version in every record, the schemas' IDs and the store's `format` file. A store of the draft version is refused. None is in use.
2. `launch.intent`: `executable` and `arguments` go, and `command` comes: a reference to evidence. It may be absent with `capture_policy`, which leaves room for a switch. `working_directory` stays. The helper's own log, which it writes while nothing connects it to the collector, keeps no evidence, so it says `capture_policy`.
3. A new schema for the evidence itself: the program and the arguments, in the forms that records use now. The checker's rules on arguments move to it, and still apply to `working_directory` in the record.
4. `audit.read`: the target of a `read` is the request ID, and also the evidence ID when content was given. A new member says `given`, `expired`, `unavailable` or `nothing_recorded`, and is `not_applicable` when denied.
5. A new event type, `evidence.expired`, from the collector. A new type alone would not need a new version.
6. `cancellation.request`: the trigger `caller_gone`, for ZB-M3. The messages get it when something sends it.

The other changes that the plan names are in the schema already: the trigger `launcher_gone` and an intent that names several decisions. So are stop requests and the cancellation triggers for output, resources and audit quota. [P10's count](zb-m1-users.md#the-count) of requests that change nothing is a new type, `requests.counted`, which leaves the version as it is. **Before the pull request merges, cage-lead asks whether another part needs to change an existing type.**

The messages change too, with a new protocol version: redacted arguments in the intent, the `read` question and its answers, and a reason that refuses an intent for lack of evidence, `EvidenceUnavailable`.

## 8. Failure

**No evidence, no launch.** The collector takes an intent only when its evidence is on disk. There is no fallback to clear text, and none to a record without the command.

| What fails | What happens |
| --- | --- |
| The current key is missing, unreadable or damaged; the evidence folder is missing, open to others, full or not writable; no random bytes; the setting file is bad | The intent is refused as `EvidenceUnavailable`. Nothing of it is written, so its sequence number is free, as after `NotDecided`. Nothing starts, and the launcher reports `audit_unavailable` |
| The evidence is written and the record is not | `NotKept`, as today. The file is removed in time |

Decisions, refusals, outcomes, time limits and cancellations hold no content, so they are recorded as before, and running tasks can be stopped ([SEC-AUD-005](../requirements.md#sec-aud-005)). `result` and `check` are answered.

**An intent sent again** is one that the collector may have. If it has, it opens the stored evidence and compares: the same is `Kept`, and another command is a conflict, as today. If it cannot open the evidence, for whatever reason (the key is gone, the file is lost or damaged, it has expired, or the setting cannot be read), it compares the clear members only. If it opens the evidence and finds another command, and cannot write evidence for that one, the answer is `NotKept`. **A stored intent is never refused as `EvidenceUnavailable`.** That would tell the helper that nothing was written, and free a sequence number that is taken. **Published limit:** another command would then not be seen. Only root can send an intent.

The helper's launch file holds the redacted command, readable by root alone, until the launch is over and the collector has its records.

## 9. Tests

All secrets and source text in them are made up.

| Part of the matrix row | Test | Where |
| --- | --- | --- |
| Redaction | A table of made-up secrets, one or more for each rule, and ordinary arguments that stay | Without root |
| Redaction, through the collector | An intent with a made-up token: the token is in no file of the store, the evidence or the launch files | Without root |
| Encryption | A marker is in no byte of the store or evidence. A file moved to another record or store, or to a launch of another user, or with a changed byte or key ID, does not open | Without root |
| Key and setting | The current key missing, open to others or damaged: intents are refused, and `result` and `check` work. An old key damaged: launches go on. After `new-key`, the next launch uses it and old evidence still reads. A setting of another format: nothing is taken, expired or shown, a recorded expiry still says `Expired`, and another user's ID still gets `NoResult` | Without root |
| Reads | Allowed and denied, each with its record on disk before the answer. Another user's ID and an unused one look the same. No content when the record cannot be written | Without root, with a made-up sender |
| Expiry | With clocks that the test sets: kept, expired, lost, damaged, a crash after the expiry record, after which no second record is written, a longer retention time after it, a clock stepped back during a round, a jump forward between two rounds, after which nothing expires, a command recorded before the time was set, a start of the computer that is behind the log, a clock that was ahead and is set back, one that was far ahead when the computer was switched off, where the time on decides, and that the check of a copy says the same | Without root |
| An intent sent again | After its evidence was lost, damaged or expired, its key was lost or the setting could not be read, it is `Kept` and never `EvidenceUnavailable` | Without root |
| Only the collector reads the key | A second ordinary user cannot open the key, the evidence or the store | GitHub machine |
| Source text | A marker in an input file is in no file of the store, the evidence or the launch files after a real launch | GitHub machine |
| Telemetry | The journal holds no argument | GitHub machine, once the project owner has decided on reading it as root |

**What no test shows:** that redaction finds every secret; anything against root; that deleted bytes are gone; what old backups hold; that a nonce cannot repeat, which is a matter of chance; and that the cipher is safe, which rests on the package.

## Pull requests

| | Content | Proof files | After |
| --- | --- | --- | --- |
| P12a | Redaction: the function, the intent's message and the helper | None | Approval of this page |
| P12b | Evidence: the key folder, the file, encrypt and decrypt, the draft's test vector, `init` and `new-key`. The service does not use it yet | `Cargo.lock` | Approval of this page |
| P12c | Version 1: all of [the schema changes](#7-the-audit-schema). The collector keeps the command as evidence, refuses an intent without it, and checks evidence | Schema and fixtures | P12a, P12b |
| P12d | `read`, its records and `zcage audit read` | None | P12c |
| P12e | Retention: the hourly round, the expiry record, and a check that tells expired from lost (ZCAG-91) | None | P12c |
| P12f | The checks on GitHub machines | The workflow | P12d, P12e |

The [matrix row](../verification-matrix.md) of SEC-AUD-006 stays Pending until the evidence has been reviewed.

## Where this differs from the plan

- A key file on the same disk protects a copy of the store, not a removed disk.
- Evidence is in files beside the store, not in its records.
- Retention is one setting for the computer, and covers content only.
