# What zcage tells other programs

**24 December 2026 · Proposed for ZB-M1, part P8** · [Plan](zb-m1-plan.md) · [Requirements](../requirements.md) · [Audit schema](audit-schema.md) · [Helper](zb-m1-helper.md)

A program that starts zcage has four questions. Can this computer do it? Was my launch refused, or did it run? How did it end? What of mine is still running, and can I stop it? This page defines the answers: one message channel and four commands (SEC-PLAT-002, SEC-PLAT-006, SEC-PLAT-007, SEC-AUD-003, SEC-CFG-002).

**Of the four commands, only [`zcage result`](#zcage-result) is built,** with `--json` and `--wait`. The other three and the report channel aren't. The documents, [the table](#one-table-for-ended-and-result), [the samples](#sample-files) and `texts.json` have been in the code since P8a, and `zcage result` is the one command that uses them. The formats are agreed with callers before they count as version 1. Until then they can change.

| | Built, tested without root | Missing |
| --- | --- | --- |
| [Report channel](#the-report-channel) | The launcher's hook right before the start | The channel, its messages, and the check that no task has it |
| [`zcage capabilities`](#zcage-capabilities) | The 14 conditions with their names, and the message `check` | The helper's answer, the user's own files, the document |
| [`zcage result`](#zcage-result) | `zcage result <request ID> [--json] [--wait <seconds>]`, and the collector's answer to a request ID: each row of [the table below](#from-the-records-to-the-answer), with the reason and what is unmet, the cause, the trigger, the status and the correlation ID (message version 16) | The installed collector [never says `end_lost`](#open-ends-with-the-computers-next-start) |
| [`zcage list`](#zcage-list) and [`zcage stop`](#zcage-stop) | The messages, the answers from the launch files, the mark of a stop, and the helper's use of them (ZCAG-72) | The commands |

## Rules for all of them

1. **One JSON object on one line,** in printable ASCII. Every other character is escaped, so nothing in it acts on a terminal. On the channel, each message is such a line.
2. **`format` is a whole number, and `document` is a name.** Each document counts for itself and begins at 1. A reader that doesn't know the number uses nothing else of the document.
3. **A request ID** is a UUID in small letters with hyphens. **A time** is a decimal string, in milliseconds since 1970, as in the other formats.
4. **`null` means that zcage doesn't know.** There are three exceptions, where it can also mean that there is none: `request_id` [in a refusal](#reasons-of-a-refusal), `started_at_unix_ms` [in a list](#zcage-list) and the caller's own [`correlation_id`](#a-name-of-the-callers-own). A field that this page lists is always there, unless the page says when it isn't. zcage never guesses a value.
5. **Never in it:** arguments, paths, user names, text from a policy, and the detailed reason for a denial. The one name that the owner chose is the profile's.
6. **No name is there twice.** A reader refuses a document in which one is.

**Text for people** comes without `--json`. It can change at any time, and no program should read it.

### What may be added without a new number

- **A field.** It never changes what the others mean. So a reader ignores one that it doesn't know.
- **A word** where this page says that the list is open: reasons of a refusal, names of what is unmet or not checked, causes, triggers, stages, and the word in `why`.

Everything else needs a new number, also a new message on the channel and a new word for an answer or a result.

**A reader that meets a word it doesn't know shows it as unknown.** It never counts as a success, as a refusal, as `available`, or as "nothing ran". Only the reason of a refusal is different: the message already says that nothing ran, so an unknown reason stays a refusal.

**What zcage reads stays strict.** [Policies](policy-format.md#what-may-be-added) and [requests](request-format.md#what-may-be-added) refuse every field that they don't know, and [audit records](audit-schema.md#versions-and-unknown-types) have a list of their own. The two reports that exist today, `zcage.settings-report/v1alpha1` and that of `zcage audit read`, keep their form and are promised to nobody.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The good answer. The table in each section says which |
| 1 | Every other answer. The document is printed all the same |
| 2 | The arguments are wrong. Nothing was started, and nothing is printed as a document. A launch still sends `refused` on its channel, [if that can be used](#reasons-of-a-refusal) |

For a launch, 0 means that `ended` is a [success](#one-table-for-ended-and-result), so also that its output is whole. An `ended` whose workload failed or whose output isn't whole is 1. **For `zcage result`, 0 means that the task ended with 0, and nothing is said about its output,** because the audit doesn't record that. So `zcage result … && next` goes on also where the launch itself ended with 1 for the output. A caller that needs the output relies on the channel. **A program reads the document and not the code.** A workload can end with any number, also with 1 or 2, and `zcage` can be killed.

If the document can't be written in full, the code is 1.

## The report channel

The caller opens a pipe and names its writing end: `--report-fd <number>`. Nothing is written to standard output or standard error in its place, because the workload can write there.

- **0, 1 and 2 are refused, and so is anything that isn't the writing end of a pipe.** That is checked before anything else.
- zcage marks it at once so that no program gets it. The helper is told nothing about it. The launcher sends the helper only the handles that it means to.
- **One message is at most 4,096 bytes,** which a pipe takes as a whole. If the names of what is unmet don't fit, the rest is left out and `whole` is `false`.
- **zcage waits up to 5 seconds for room in the pipe.** After that it counts as closed.

### Which version

A caller names the version that it was written for: `--launch-version <number>`. That number stands for the options of a launch and for the channel together, and it is the `format` of every `zcage.launch` message. `contracts.launch_request` in [`zcage capabilities`](#zcage-capabilities) lists the numbers that this zcage knows. Policies, requests and the audit keep numbers of their own.

- **With `--report-fd` it has to be there.** zcage doesn't guess it, because a guess would change with the next release.
- Without the number, or with one that zcage doesn't know, the launch is `refused` with `invalid_request`. **That message always has `format` 1,** so every caller can read it, and `refused` in version 1 never changes.
- Without a channel the number can be left out. Then the options are those of the newest version, and that is promised to nobody.

**Version 1 counts only once the options of a launch are written down.** That page comes with [P8e](#order-of-work).

**One of them is already decided: raw output.** A launch can ask for it explicitly. The caller then gets both streams byte for byte, apart from each other, with none of zcage's own words in them. It is refused with `invalid_request` if either stream is a terminal, and a pipe alone never switches it on. Without the option the safe display applies (SEC-OUT-002). **Whoever takes the raw bytes must make them safe before showing them.** Tests with P8e: all 256 byte values arrive unchanged, a terminal on either stream is refused, and nothing of zcage's is in the streams.

### A name of the caller's own

`--correlation-id <UUID>` is optional. Every message of the launch gives it back as `correlation_id`, and so do [`zcage list`](#zcage-list) and [`zcage result`](#zcage-result). So a caller that crashed before it had stored the request ID finds its launch again.

- It is the audit's [correlation ID](audit-schema.md#caller-correlation-id), with the same rules: a UUID in small letters that the caller makes for one launch.
- **`null` means that the caller gave none.** A malformed one is refused with `invalid_request` and never repeated, so it is `null` there too.
- **It is a claim and only for finding.** Two launches can have the same one, also from another program of the same user, and zcage looks nothing up by it. **So a caller shows a match as unconfirmed and stops nothing by itself because of it.** A person may. Nothing private belongs in it, because it is recorded and shown.

### Messages

All have `format`, `document` (`zcage.launch`), `type`, `request_id` and `correlation_id`. **Before `launching`, nothing that the launch itself sends or prints has the request ID, except a refusal.** So nobody can take the ID for a sign that it has started. Only [`zcage list`](#zcage-list) shows it earlier, as `preparing`.

| `type` | When | Also has |
| --- | --- | --- |
| `refused` | zcage doesn't go ahead. **Nothing ran** | `reason`, `unmet`, `whole` |
| `launching` | The intent is recorded, every limit was read back, and the workload is about to start. **From here on it may run** | `stops_with_caller` |
| `ended` | zcage has nothing more to report | `result`, [what belongs to it](#one-table-for-ended-and-result), and with `terminated` also [`output_whole`](#whole-output) |

```json
{"format":1,"document":"zcage.launch","type":"refused","request_id":"7f3c…","correlation_id":"c0a1…","reason":"prerequisite_unmet","unmet":["noswap","collector_not_checked"],"whole":true}
{"format":1,"document":"zcage.launch","type":"launching","request_id":"7f3c…","correlation_id":"c0a1…","stops_with_caller":false}
{"format":1,"document":"zcage.launch","type":"ended","request_id":"7f3c…","correlation_id":"c0a1…","result":"terminated","cause":"workload_exit","exit_status":{"kind":"exit_code","code":0,"reported_by":"host"},"output_whole":true}
```

**The order is fixed:** one `refused` and nothing more, or `launching` and then at most one `ended`. zcage sends nothing after `refused` or `ended`.

**Both messages of one channel have the same `request_id` and `correlation_id`.** A reader takes nothing from a channel where they differ, or where the order is another one.

**What a caller may rely on**

- After `refused`, nothing ran and nothing will.
- Without `launching`, nothing starts. If it can't be sent, the launch is given up and the audit says `not_started`.
- **Closing the pipe is no way to stop a launch.** zcage can write `launching` right before the close. Nobody reads it then, and the task starts. So a caller that closes the pipe without having seen `refused` or `ended` doesn't know whether the task started. To stop it, the caller sends [a signal](#signals-to-zcage) or uses [`zcage stop`](#zcage-stop), and reads on to the end.
- **Silence means nothing.** If the pipe closes without `refused` or `ended`, for example because zcage was killed, the outcome is unknown, and the task may still run. The caller asks [`zcage result`](#zcage-result) then, [with `--wait`](#waiting-for-the-end) if it is still `open`.
- **The caller and zcage's own launcher are two programs.** `stops_with_caller` is only about the caller, the program that started zcage:

| Who goes away | What happens to the task |
| --- | --- |
| The caller, or it closes the pipe after `launching`, while zcage still runs | It goes on to its end or its time limit. `stops_with_caller` says `false` for every launch of ZB-M1. From ZB-M3 on it is `true` for a task with a budget or credentials |
| zcage's launcher itself, without having asked for a stop, for example after SIGKILL | The helper ends it, whatever `stops_with_caller` says, and the trigger is `launcher_gone`. [Built in ZCAG-93](zb-m1-helper.md#a-launcher-that-is-gone) |

**What not:** `ended` tells of the workload's end and not of its answers, and `launching` is no promise that the workload starts. Another program of the same user could write into the pipe. This protects against the workload only.

### Whole output

**`output_whole` is `true` only if nothing of either stream was lost.** That doesn't say that the bytes are unchanged: without [raw output](#which-version) the safe display changes them, and only raw output is unchanged, byte for byte. It is `false` also if zcage can't tell, and never left out where `result` is `terminated`. It is `false` if:

- writing a byte to the caller's stream failed,
- reading a stream failed, or a stream was cut off: something still held it open a while after the helper's answer, or too much came after that answer,
- zcage has the end from the helper's file, after [the helper went away](#when-the-helper-goes-away), and so doesn't know.

zcage has no limit on output today. One that drops bytes would make it `false` too.

A result whose output isn't whole keeps its exit status, and **it is no success.** `true` says nothing about what the caller then did with the bytes.

### Signals to zcage

**Ctrl-C, SIGTERM and SIGHUP are a stop by the user,** also if they come to a whole process group. zcage asks the helper for the stop, waits for the end as usual and sends `ended`, with the cause `cancelled` and the trigger `explicit_request`. This is the same stop as [`zcage stop`](#zcage-stop). The signals come with P8e and aren't built yet: until then such a signal just ends the launcher, and the trigger is `launcher_gone`.

- **Before `launching`** nothing starts, and the message is `refused` with `cancelled`.
- **A second signal ends zcage at once.** The trigger stays `explicit_request` once the helper has the stop. **Limit:** if the second signal is faster than that, it is `launcher_gone`.
- If SIGHUP was ignored when zcage started, as `nohup` does it, it stays ignored.
- **A caller whose task should outlive it starts zcage in a session of its own.** Otherwise a closed terminal or a signal to the group reaches zcage too.

### Reasons of a refusal

`reason` is the word that `launch.refused` has in the [audit](audit-schema.md#launch-requests). There is one more, `not_authorized`: no input was granted. The audit has no `launch.refused` for that, because the decisions say it. The list is open.

**A new one is `cancelled`:** the launch was stopped before `launching`. The audit gets it as well, with P8e. Its schema allows a later name without a new version.

`unmet` has the names of what is missing, as in the audit, and is empty where the reason needs none. A condition that nobody could check is there too, with `_not_checked` at its end.

**A name is the audit's `token`:** a small letter, then small letters, digits and `_`, 64 at most. So no name can be a path or a sentence. **A name that breaks the rule doesn't keep the refusal back.** It is left out, and `whole` is `false`.

**Each reason and each name in `unmet` has one short English sentence** with what the owner can do. They are one list in the code. zcage's own text on standard error will use it, and callers can copy it from `texts.json` beside the [samples](#sample-files). That file has `format`, `document` (`zcage.texts`), and two objects, `reasons` and `unmet`, from a name to its sentence. It isn't one line. A caller shows its own words for one that it doesn't know. The audit's `caller_not_authenticated` has no sentence, because zcage never writes it.

**`request_id` is always there, and `null` means that there is none.** That happens only in a refusal, and only if the computer gave no random number. The reason is then `prerequisite_unmet`, with `fresh_id` in `unmet`. Such a refusal never gets a record.

**A record that can't be kept is no reason to stay silent.** While the audit store is down or full, the refusal is sent with `audit_unavailable`, and zcage says on standard error what can be done.

**Wrong arguments of a launch,** also an unknown option or version, give `refused` with `invalid_request` if the pipe itself is usable, so that a caller hears more than silence. The code is 2 all the same. The refusal has a request ID and is recorded, like one on a system that zcage doesn't support.

### When the helper goes away

| Before `launching` | After it |
| --- | --- |
| The workload starts only after the launcher's word, so nothing ran: `refused` with `order_refused` | The launcher asks once how the launch ended. If the helper's file says so, that is the message. Otherwise it is `ended` with `unresolved` |

**`launch.refused` is recorded exactly when `refused` is sent.** The exceptions are above: no request ID, `not_authorized`, and a record that can't be kept. After `launching`, a launch that the helper gives up before the start is `ended` with `not_started`, and only the helper records it.

## One table for `ended` and `result`

Both take their words from the audit's `execution.outcome`. The code gets one function for it, so that they can't differ.

| The audit's `result` | The audit's `cause` | `result` | `cause` | `trigger` | `exit_status` |
| --- | --- | --- | --- | --- | --- |
| `not_started` | `setup_failed`, `host_failure` | `not_started` | The same | Not there | Not there |
| `not_started` | `cancelled` | `not_started` | `cancelled` | From `cancellation.request` | Not there |
| `terminated` | `workload_exit` | `terminated` | The same | Not there | Exit code or signal, or `null` |
| `terminated` | `cancelled` | `terminated` | `cancelled` | From `cancellation.request` | As recorded, or `null` |
| `terminated` | `resource_limit_kill`, `host_failure` | `terminated` | The same | Not there | As recorded, or `null` |
| `not_started` or `terminated` | Absent | The same | `null` | Not there | As in the rows above |
| `unresolved` | Always absent | `unresolved` | Not there | Not there | Not there |

- **`trigger` is there exactly if the cause is `cancelled`.** It is `null` if the record of the stop was lost. The words are those of the [audit schema](audit-schema.md#who-said-it), such as `wall_time_limit`, `explicit_request` and `launcher_gone`.
- **`exit_status`** has `kind` (`exit_code` or `signal`), then `code` or `signal`, and `reported_by`. That is `host` if the sandbox reported it to zcage, and `workload` if only a process inside said so. If both said something, the host's is taken. With gVisor it is `host`. The audit's `core_dumped` isn't in it.
- **Only this is a success:** `terminated`, `workload_exit`, and the code 0 with `reported_by` `host`, **and on the channel [`output_whole`](#whole-output) `true`.** `zcage result` has no such field: its success says that the task ended with 0 and nothing about its output. A task that was stopped can end with 0 too, so the cause comes first.
- `unresolved` says that nobody knows whether the task is gone. The true end can still be recorded later. The channel sends nothing more, and `zcage result` then has it.
- `detail`, the helper's more exact reason, stays in the audit. **So a caller sees `resource_limit_kill` and not which limit it was.** It can also be a limit of zcage and not of the task: with ZCAG-89, a launch that uses up its share of the audit store is ended this way.

## `zcage result`

`zcage result <request ID> [--json] [--wait <seconds>]` asks the audit collector, and nobody else, because the answer has to match the audit. The document is `zcage.result`.

| `answer` | When | Also has | Code |
| --- | --- | --- | --- |
| `refused` | A refusal is recorded. Nothing ran | `reason`, `unmet`, `whole` | 1 |
| `open` | No end is recorded, and zcage can't rule out that one comes | | 1 |
| `ended` | An end is recorded, and no record of its sessions is missing or in question | `result` and [what belongs to it](#one-table-for-ended-and-result) | 0 for a success, otherwise 1 |
| `in_doubt` | An end is recorded, but a record is missing that could say something else | The same as `ended`, and `why`: `records_missing` | 1 |
| `unknown` | Everything else | `why`, except where [nothing may be said](#unknown-says-no-more-than-it-has-to) | 1 |

```json
{"format":1,"document":"zcage.result","request_id":"7f3c…","correlation_id":"c0a1…","answer":"ended","result":"terminated","cause":"cancelled","trigger":"wall_time_limit","exit_status":null}
```

**How to read them**

- **`open` means that no end is recorded.** It doesn't mean that the task is running, and never that nothing ran.
- **For `in_doubt`, the outer word comes first.** Whatever stands inside, nobody may conclude that the task succeeded or that nothing ran. That includes `not_started`: the missing record could say that it ran. Whether it still runs, what stands inside decides: with `terminated` it doesn't, because the helper records that only after it has seen that the sandbox's group is gone. `not_started` and `unresolved` say nothing about that.
- **`in_doubt` isn't the audit's `unresolved`.** With `in_doubt` an end is recorded, and another record that could contradict it is missing. With `unresolved` zcage couldn't tell whether the task is gone.

### Waiting for the end

**With `--wait <seconds>`, 1 to 60, the answer comes as soon as it isn't `open` any more,** or at the end of that time with what holds then. If it is still `open`, the caller may start the next wait right away. **Nobody asks without `--wait` on a timer.**

**A wait is a question asked again,** and no message of its own. While the answer is `open`, the command pauses for a second and asks again, on a new connection. The last question comes when the time is over. So the collector holds nothing for a wait, and a question about one's own launch writes no record.

- **`busy` doesn't end a wait.** It says that all places are taken at this moment, and nothing about the launch. If the last question gets it too, the answer is `not_reached`.
- **Anything else that is no answer ends it at once,** with `not_reached`. The `open` of an earlier question is never the answer.
- **A wait ends at most 20 seconds after the time that was asked for,** because one question has 20 seconds at most for what it sends and reads. `connect` isn't part of them, and takes time only while the collector's queue of connections is full. A caller that sets a limit of its own puts it above that.

**After `not_reached`, a caller waits 5 seconds before it asks again.** Such an answer gets no record, so it uses up nothing of the user's allowance.

A caller with several launches uses [`zcage list --wait`](#waiting-for-several-launches).

### From the records to the answer

The first row that fits counts.

| The store has | Answer |
| --- | --- |
| Two ends that contradict each other | `unknown`, `why` is `records_disagree` |
| A refusal of the launcher, and from the helper `terminated` or the start of the workload | The same |
| A refusal of the launcher, and from the helper nothing or `not_started` | `refused` |
| An end, and a record of one of its sessions is missing or in question | `in_doubt` |
| An end | `ended` |
| Only decisions, the last one about each input is a denial, and the launcher's session is closed and whole | `refused` with `not_authorized` |
| No end, and the last record is from before [a start of the computer that has been recovered from](#open-ends-with-the-computers-next-start) | `unknown`, `why` is `end_lost` |
| No end, and a record of one of its sessions is missing or in question | `unknown`, `why` is `records_missing` |
| An intent, or something that follows one | `open` |
| Only decisions, one of them a grant that is the last word about its input, and the launcher's session is closed and whole | `unknown`, `why` is `records_missing`. The [audit schema](audit-schema.md#launch-requests) calls it a gap |
| Only decisions, and the launcher's session isn't closed | `open` |

- **A record of a session is missing or in question** if there is a gap in its numbers, two records have one number or one ID, a record follows the close, or more sessions hold records of the request than are looked at. **A session that only has no closing record yet doesn't count.** A session is one of the request's if a stored record of it names the request. The launcher's session is still open when the helper records the end, and a killed launcher never closes it. So `ended` says how the launch ended, and not that its records are complete. `zcage audit check` still reports a session without its closing record as incomplete (SEC-AUD-008).
- **Why a refusal may stand beside `not_started`:** the helper can refuse after the intent, and then both write a record. Both say that nothing ran. The channel said `refused`, so this does too.
- **Why an intent without an end stays `open`, also beside a refusal of the launcher:** any program of that user can send a refusal over the user's own socket, so it doesn't overrule an intent. Once the start of the workload is recorded, the two contradict each other, and the second row holds. After an honest refusal the helper or the recovery records `not_started`, and then the answer is `refused`. If no end ever comes, it goes [as for every open launch](#open-ends-with-the-computers-next-start).
- **`unresolved` and a true end don't contradict each other,** whichever of the two is stored first. The true end counts.
- **Of two refusals that differ, the first one by session and number counts.** Both say that nothing ran.
- **A decision is the last word about its input by the session's numbers,** not by the order of arrival. With more inputs than a launch may have, one of them counts as granted.
- **A refusal beside `unresolved` is `ended` with `unresolved`.** That is the careful side: something may still run.
- **Why the session has to be closed for `not_authorized`:** an optional input can be denied before the next one is granted. Until the launcher has ended, a denial isn't the last word.
- **`in_doubt` is an answer of its own** so that a reader who only looks for `ended` is on the safe side. There is no finer rule: it is also `in_doubt` if the missing record could only be one that contradicts nothing.

### What `open` becomes after a crash

| What died | What is recorded, and when | Then the answer is |
| --- | --- | --- |
| The helper, after the intent and before the start | `not_started`, by the unit's stop command | `ended` with `not_started` |
| The helper, during the task | `terminated` without a cause, by the same | `ended`, cause and status `null` |
| The same, and a process survived | `unresolved`, and the true end once the group is empty | `ended` with `unresolved`, later with the end |
| The computer | The same, by `zcage-recover.service` at the next start, before anybody can launch | As above |
| The collector | The records wait in the launch's file until it is back | `unknown` until then, because nobody answers |
| zcage's launcher, during the task | The helper ends the task and records `cancelled` with `launcher_gone`. **Built in ZCAG-93** | `ended`, cause `cancelled`, trigger `launcher_gone` |
| The launcher, after its decisions and before the helper's intent | Nothing, ever | `open` until a start of the computer has been recovered from, then `unknown` with `end_lost` |
| The helper, and the launch's file is lost or damaged | Nothing, ever | The same |

In the last two rows no end will ever come, and the collector can't tell that from a launch that is still at work. `zcage list` shows more: a launch that isn't in a whole list isn't running.

### `open` ends with the computer's next start

No launch survives a start of the computer. After each one, `zcage-recover.service` records the ends that it can, and then says `Recovered` to the collector. **It says that only once every launch from before the start is over,** with its end delivered. A launch whose file is damaged doesn't count, because no end of it can be written. The collector keeps the position in its log at which this start began, and **takes it over when it accepts `Recovered`.** So if a launch has no end and its last record is before the position that was taken over, none will come, and nothing of it runs.

**Until the collector has accepted `Recovered`, such a launch is `open` or `records_missing`,** also if the recovery never finishes, for example because an end still waits in its file or a launch's file is of another version. The position of the start alone would be too early: it is noted before the recovery has written anything.

**The installed collector never says `end_lost` yet.** The position is part of the file of usage, and the collector has that file only once it is started with allowances. The program starts it without them until ZCAG-82 switches the limits on. Until then there is no position, and `open` stays.

- **The position counts once it is in the file.** The collector takes it over for `end_lost` when the file with it is written, so that a crash can't take it back and make the launch `open` again.
- **`end_lost` must never cover a launch that still runs.** If the file couldn't be written at the computer's start and the collector then crashed, its next run would take a later position for the start, with launches of now before it. So after a start of the computer the collector lets no launch begin before the file has the position. It still takes the ends of old ones, which can't make the position wrong. A file that names no start of the computer [gives no position](zb-m1-users.md) either.

### `unknown` says no more than it has to

`why` is there only if it says nothing about whether the ID exists for somebody else:

| `why` | Meaning |
| --- | --- |
| `not_reached` | The collector can't be reached, is busy, speaks another version, or takes [no more questions](zb-m1-users.md) of this user for now. It says nothing about the ID |
| `end_lost` | The asker's own launch. No end is recorded and none will come, because it is from before a start of the computer that has been recovered from. **Nothing of it runs any more.** How it ended, or whether it began, nobody knows |
| `records_missing` | The asker's own launch. A record of one of its sessions is missing or in question. **With `unknown` it may still run.** `in_doubt` has this word too, and there [the answer inside](#zcage-result) decides |
| `records_disagree` | The asker's own launch. Its records contradict each other. **Something may still run,** and `zcage list` tells more |

**A user outside the group `zcage` gets `not_reached`, and so does root.** The collector's socket is for that group, and zcage is not for root, so neither is a fault of the collector. An answer of the collector that can't be used whole, such as one with a word that breaks the [rule](#reasons-of-a-refusal), gives `not_reached` too. With `--json` the document says no more. A caller that wants to know why asks [`zcage capabilities`](#zcage-capabilities), which isn't built yet (P8c): it names `helper_access` for a user outside the group, and `audit_unavailable` where the collector takes no connection.

**For an ID without a record, and for another user's, there is no `why`,** and the two answers have the same bytes. `correlation_id` is `null` there, whatever was given. That includes a record that is gone since an administrator began a new store. **`unknown` never means that nothing ran,** also not with `end_lost`.

### Message version 16

ZCAG-93 has version 14, with `launcher_gone` as a new end, and ZCAG-72 version 15, with `stopped`. Version 16 is for this page. The collector's answer is one of those above, with the reason and the names of what was unmet, the cause, the trigger, both exit statuses and the correlation ID, in the words of the records. A reader refuses a word that isn't a token or a list that is too long, and never takes a word that it doesn't know for a success. **The collector keeps the unmet names as one bit each,** so that a request takes the same memory whatever a member sends. It works them out from the records at each start, which an older or a newer zcage may have written. **A name that isn't in its list is not repeated, and `whole` is `false`.** A reason that isn't in its list is `not_known_here`, which is in no list itself, so a caller reads it as a reason that it doesn't know. The record has both. The bits are never stored or sent: records and replies hold the names. A stop by the user is recorded by ZCAG-72 with `explicit_request`. If a record lacks one of them, the answer does too. **The correlation ID comes from the launcher's decisions and refusal.** If those name two different ones, it is `null`.

The helper's own message about an end needs the cause and the trigger as well, or `ended` could say less than `result`. **That comes with `ended`.** Its short word gives both, except that it doesn't say whether the record of a stop was kept, without which `result` has the trigger `null`.

## `zcage capabilities`

`zcage capabilities --json` prints one document, starts no workload and changes nothing that stays. It needs no network and no folder. The document is `zcage.capabilities`.

```json
{"format":1,"document":"zcage.capabilities","product":"zcage","version":"0.1.0","target":"x86_64-unknown-linux-gnu","contracts":{"launch_request":[1],"capabilities":[1],"result":[1],"list":[1],"stop":[1],"audit_schema":["zcage.audit/v1"]},"profiles":[{"name":"builder","backend":"gvisor","state":"unavailable","unmet":["noswap"],"not_checked":["collector"]}]}
```

| Field | Meaning |
| --- | --- |
| `product`, `version`, `target` | This program, its release and what it was built for |
| `contracts` | The versions that it accepts. `launch_request` has the numbers for [`--launch-version`](#which-version). `capabilities`, `result`, `list` and `stop` have the `format` of each document. `audit_schema` has the audit's own names |
| `profiles` | The profiles in the owner's settings, each with its `name`, `backend`, `state`, `unmet` and `not_checked`. `backend` is `gvisor`, or `null` for any other, whose name is the owner's text |

| `state` | When |
| --- | --- |
| `available` | Every condition was looked at and holds |
| `unavailable` | At least one doesn't hold. It is in `unmet` |
| `unknown` | None is known to fail, and at least one wasn't checked |

The code is 0 if the owner's chosen profile is `available`.

- **The names are those of a refusal,** from one list in the code, so that a caller can compare the two. In `not_checked` the ending `_not_checked` is left out, and `texts.json` has the sentence under the name with it.
- **`state` counts every name,** also one that is left out because it [breaks the rule](#reasons-of-a-refusal).
- **The helper looks at the machine** through [`check`](zb-m1-artifacts.md#1-preflight), with the 14 conditions. The user's side adds `usable_store` for a policy, resource or settings file that is unreadable or of an unknown version. On another system than Linux, `linux` is unmet and nothing more is checked.
- **Two new names:** `helper_access` is unmet if the user has no socket at the helper, because they aren't in the group or zcage isn't installed. If the socket is there and nobody answers, `helper_access` and all that the helper would have looked at are `not_checked`. A launch gives the same names.
- **No profile can be shown** if the settings can't be read. Then `profiles` is empty and `unmet` stands beside it, with `usable_store`.
- **On a computer whose configuration wasn't tested,** `tested_system` isn't met, so nothing is `available` there.

**What a caller may rely on:** a profile that isn't `available` would be refused at this moment.

**What not:** `available` is no promise. Nothing was started, so gVisor itself wasn't tried, and every launch looks again. The document says what the computer can do, and not what the policy allows.

**What it costs:** each `check` mounts a filesystem, makes a group and reads gVisor and the image. So a caller asks when it has a reason, and not on a timer. [P10](zb-m1-users.md) limits it to one at a time for each user.

## `zcage list`

`zcage list [--json] [--wait <seconds>]` asks the helper for the user's own launches that aren't over. It works without the collector and after the caller is gone. The document is `zcage.list`.

```json
{"format":1,"document":"zcage.list","whole":true,"launches":[{"request_id":"7f3c…","correlation_id":"c0a1…","stage":"running","started_at_unix_ms":"1790000000000"}]}
```

| `stage` | Meaning |
| --- | --- |
| `preparing` | The workload hasn't started |
| `running` | It has started, or is just about to |
| `ending` | It is being ended, or has ended and is being cleaned up |
| `unresolved` | Nobody can say whether it is gone |

- `started_at_unix_ms` is `null` if the workload hasn't started or the time isn't known. The oldest come first.
- `correlation_id` needs a place in the launch's file and in the helper's answer, which it gets with P8d. For a launch whose file can't be read, `null` means that it isn't known.
- **`whole: false` means that one of the user's launches may be missing:** there are more than 64, the time ran out, the helper couldn't look at everything, or it couldn't be reached, for example while an administrator restarts its sockets. Then an empty list doesn't mean that nothing runs. The code is 0 only with `whole: true`.
- If the helper can't be reached, the list is empty, and the text on standard error says why.
- **A launch whose file can't be read is listed** as `unresolved`, with `why` set to `record_unreadable`. Its ID is in the file's name, which only root can write. Today such a launch only makes the list not whole, so that changes with P8d. No other launch has a `why`.

**A launch that isn't in a whole list isn't running.** The list says nothing about how it ended.

### Waiting for several launches

**With `--wait <seconds>`, 60 at most, the answer comes as soon as one of the launches that were there at the beginning is over,** or at the end of that time. If there is none, it comes at once. So a caller needs one wait for all its launches. It then asks `zcage result` once for each that is gone, and starts the next wait.

**Limit:** a launch that ended right before the wait began isn't noticed by it. The caller sees that in the next answer, after 60 seconds at the latest.

How it could wait, as a proposal: one helper stays for the question and looks once a second. Each question to the helper is a process of its own, with about 2 MB (measured for one that refused at once), and holds one of the user's 8 places for questions. So a user can have one such wait at a time. A second gets at once what comes if the helper can't be reached, and the 5 seconds from above apply. This is built after `zcage list` itself.

## `zcage stop`

`zcage stop <request ID> [--json]` asks for the end of one launch. The document is `zcage.stop`.

| `answer` | Meaning | Code |
| --- | --- | --- |
| `accepted` | The launch is going to be ended, or is being ended already. **It has not ended** | 0 |
| `over` | It had ended before. Nothing was changed | 0 |
| `unresolved` | It is the user's own, and zcage couldn't take the request. **It may still run.** `why` is `record_unreadable` or `not_recorded` | 1 |
| `unknown` | The user has no launch with this ID, or nobody could be asked | 1 |

```json
{"format":1,"document":"zcage.stop","request_id":"7f3c…","answer":"accepted"}
```

- **Asking again changes nothing.** The answer is `accepted` until the launch is over, and then `over`.
- **`unknown` doesn't say that nothing runs.** The same bytes come for somebody else's running launch and for a wrong ID. Whoever wants to know whether it is over asks [`zcage result`](#zcage-result), or looks at a whole [list](#zcage-list).
- **How it ended is never here.** `zcage result` says that, from the audit, so there is one source for it. The trigger there is `explicit_request`, if the stop came first. If the task ended before, it keeps its own end.
- **With `record_unreadable` the user can't do more.** The text says that an administrator has to stop the launch's unit.
- **Another user's ID and one that never was get the same bytes:** `unknown` without a `why`. If the helper couldn't be reached, `why` is `not_reached`, which is the same for every ID.
- The stop itself takes a while. A caller waits for `ended` on the channel, or with [`zcage result --wait`](#waiting-for-the-end).

`unresolved` doesn't fit where the helper can't be reached: then zcage doesn't know whether the ID is the user's own, and the word would say so. That is why that case is `unknown`.

## Sample files

`fixtures/messages/` has a file for each case, with made-up values, and `expected.json` with the reading of each. Callers copy them with their digests, and our own tests read them too. A file holds the messages as a caller gets them: the lines of one channel, which then closes, or one document. Every checkout ends their lines with a line feed only.

**A reading has these fields.** `statement` is `false` if the text says nothing, and then there is no other field.

| Field | For | Meaning |
| --- | --- | --- |
| `request_id`, `correlation_id` | A launch and `result`; `request_id` also for `stop` | As the document has them |
| `refused` | A launch and `result` | zcage didn't go ahead: `yes`, `no` or `unknown` |
| `ran` | The same | `yes`, `no` or `unknown` |
| `may_still_run` | A launch, `result` and `stop`; for `list` it is the launches, each with its `stage` or `unknown` | |
| `success` | A launch and `result` | `true` only if the document says so. `false` doesn't say that the task failed |
| `stopped`, `trigger` | The same | `yes`, `no` or `unknown`. `yes` only with the cause or reason `cancelled`, and not in doubt. `no` only with another one that the reader knows, and not in doubt. `trigger` is there only with `yes` |
| `output` | Where `ran` is `yes` | `whole` or `not_confirmed` on the channel, the second also where zcage can't tell. **Always `unknown` for `result`** |
| `others_are_over` | `list` | `true`: a launch that isn't named isn't running. `false`: nobody may conclude that |
| `accepted` | `stop` | `false` doesn't say whether it is running |
| `available` | `capabilities` | The names of the profiles that are |

| Samples | Expected reading |
| --- | --- |
| `refused` for a missing backend, for a denied input, with two unmet names, with one not checked | Refused, nothing ran |
| `refused` with a reason that nobody knows | Refused all the same |
| `refused` without a request ID | Refused, and there is nothing to ask for later |
| `refused` with `cancelled` | Stopped before the start, nothing ran |
| With a correlation ID, without one, and `refused` for a malformed one | The same as the caller gave, or `null` |
| `launching`, then nothing | Unknown. It may still run |
| `launching`, then `ended` with `not_started` | Nothing ran |
| `ended` with code 0, code 1, a signal, a lost status, a status that only the workload reported | A success only for the first |
| `ended` with code 0 and no cause, and with a cause that nobody knows | No success |
| `ended` with code 0 whose output isn't whole, and with a signal | No success, and nothing confirms that the output is whole |
| `ended` for the time limit, for a stop by the user, for a stop without its trigger | Stopped, each with its trigger or none |
| `ended` with `unresolved`, and with a `result` that nobody knows | It may still run |
| A message with one more field | As without it |
| A message with an unknown `type`, with `format` 2, with a name twice, cut in half, and two messages with different request IDs | No statement at all |
| `result`: each `answer`, each `why` | As in the tables above. A success says that nothing is known of the output |
| `result`: `in_doubt` with `terminated` and exit code 0 inside | No success. It may have ended in another way |
| `result`: `in_doubt` with `not_started` inside | Not "nothing ran". It may have run |
| `result`: `in_doubt` with `unresolved` inside | It may still run |
| `result`: `in_doubt` with a stop inside | Nobody knows whether it was stopped |
| `result`: `unknown` with `end_lost`, with `records_missing` | Nothing runs any more, but it may have run. It may still run |
| `capabilities`: each `state`, an unknown one, no profile, one more field | Only `available` is available |
| `list`: whole, not whole and empty, each `stage`, an unknown one | An unknown stage may still run |
| `stop`: each `answer`, an unknown one | An unknown answer isn't accepted. Only `over` says that it isn't running |

## Tests

**Without root**

- Each sample reads as `expected.json` says, also with Windows line ends, and the program writes the same bytes for the same input.
- A message is 4,096 bytes at most, with the longest names. Every character that isn't printable ASCII is escaped. No document has a field that this page doesn't list.
- For every outcome that the audit allows, the channel and `result` say the same. The test makes the list from the schema and not by hand.
- The table from the records to the answer: each row, and each pair of neighbouring rows in the other order. The records arrive in every order.
- A successful run whose launcher session isn't closed yet is `ended`. A killed launcher is `ended` with `launcher_gone`. A running launch with two open sessions is `open`. Beside a refusal of the launcher, an intent without a start stays `open`, and a start of the workload gives `records_disagree`. Neither is ever `refused`.
- Two launches with the same correlation ID: both are listed, and neither answer mixes them up. A request whose records name two different ones gets `null`.
- `result --wait` and `list --wait`: an end that comes during it, one that never comes, one right before it, a collector that stops meanwhile, and a caller that goes away. For `list`, one wait too many at the same time. For `result`, `busy` in the middle and at the end, and a slow question.
- `texts.json` has a sentence for each reason and each name that the code knows, and no other.
- `end_lost`: a launch with only decisions, with an intent, and with a lost file, from before a start of the computer that has been recovered from. **A launch from before the start is never `end_lost` before `Recovered` is accepted,** also if the recovery stops halfway. The same launch in the same start of the computer is `open`. The crash at a bad moment above, with a launch that still runs: never `end_lost`.
- Nothing that a launch sends or prints before `launching` has the request ID, standard error included. Only a refusal has it.
- A launch with `--report-fd` and no version, with an unknown one, and with an unknown option: `refused` in format 1 with `invalid_request`, the same in the audit, and code 2.
- The bytes for another user's ID and for an unused one are the same, with an empty, a full, a damaged and a new store.
- A closed pipe, a full pipe that nobody reads, a file and a socket in place of a pipe, and the numbers 0 to 2.
- `result`, `list`, `stop` and `capabilities` with the collector or helper away, silent, busy and of another version.
- Each of the owner's files newer and, separately, unreadable, with a good older copy beside it. `capabilities` names it, a launch is refused, and no byte changes.
- Every character outside ASCII in the profile's name.

**In the sandbox, on both CPUs**

- A workload that exits with each of zcage's codes and prints a perfect `refused` message: `terminated`, and the message is only output.
- The open handles inside the workload, in the Sentry, in the file server and in the helper: the pipe is in none.
- A backend that is removed after `capabilities` said `available`: refused by name, and no workload ran.
- The launcher killed before and after `launching`. Before, nothing runs. After, the task is ended, and `result` has the end that the audit has.
- The caller is killed and the launcher isn't: the task goes on, is listed, and can be stopped. The others go on. The second stop changes nothing.
- SIGINT, SIGTERM and SIGHUP to zcage before and after `launching`, to it alone and to its group, twice in a row, and SIGHUP while it is ignored.
- Another user's `result`, `list` and `stop`, and an unused ID.
- A successful, denied, signalled and interrupted command against what an observer outside saw (SEC-AUD-003).
- `capabilities` while a trace of new processes runs: none of `runsc`, and nothing is left.

## Order of work

| Part | What | Waits for |
| --- | --- | --- |
| P8a | The documents, one table, samples, `texts.json` and their tests, without a command that uses them. What may be added to policy and request | The agreement of callers |
| P8b | Message version 16: the reason, cause and trigger in the collector's answer. `zcage result`, with `end_lost` once the position is certain | ZCAG-70, ZCAG-88, ZCAG-89 and ZCAG-93 on main. For `end_lost` also the file of usage (ZCAG-84) |
| P8c | The helper answers `check`, and `zcage capabilities` | ZCAG-70, ZCAG-78 |
| P8d | `zcage list` and `zcage stop` | ZCAG-72 |
| P8e | The page with the options of a launch, the command that launches, the report channel, and signals | P8a, ZCAG-70, ZCAG-71, ZCAG-72 |
| P8f | The cases in the sandbox | All of them |

Each part names the proof files it changes: the samples, the tests, `Cargo.toml` files and the list of cases (SEC-GOV-004).

**Settled already:** `zcage settings --input` and a launch use [one limit of 64 rules](zb-m1-inputs.md#one-limit-for-the-rules).

## Decided

1. **A launch that never gets an end is `open` until a start of the computer has been recovered from,** and then `unknown` with `end_lost`. Until then `zcage list` shows that nothing runs. The other way was a new record when the launcher's connection to the collector breaks.
2. **An end beside a missing record is `in_doubt`.** `unknown` would hide an end that is known, and a field beside `ended` could be overlooked.
3. **Which limit ended a task isn't told yet.** The audit has it in `detail`. It can become a field later, because it changes nothing else.
