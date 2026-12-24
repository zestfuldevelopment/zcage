# More than one input for a launch

**Status:** P7 (b) (ZCAG-73), built. No command starts a launch yet, so the message to the owner about a failed input is only a function so far. The cases with a second user are still to come. It touches SEC-POL-001, SEC-CFG-001, SEC-AUTH-005, SEC-AUD-002, SEC-AUD-003, SEC-FS-001 and SEC-RES-001, and completes none of them.

`zcage-authorize`, the audit format and the collector could already handle several inputs. The gap was the launcher, the message, the helper and the sandbox tests.

## How many, and what counts together

**A launch may have 1 to 16 inputs.** Each one needs an open folder in the launcher, a decision and an audit record. **16 is a choice and not a measurement.** It is small enough that no other limit has to grow. A record could name 64 decisions, so a later version can raise it without a new format of the records.

| What | Counts for |
| --- | --- |
| Bytes and entries (`input_bytes`, `input_entries`) | All inputs together. The folder of each input is one entry, as today |
| Depth of folders | Each input by itself |
| Time to copy, and the waiting for files that have just changed | All inputs together, so the times of the launcher and the helper stay as they are |
| Rules that match | All inputs asked for together, 64 at most. See [below](#one-limit-for-the-rules) |
| Expiry | The earliest of all grants. The task must end before that |

There is no limit for one input alone. An owner who needs one asks for that input in a launch of its own.

## Where they lie

**Each input is `/in/<name>`,** with its name from `resources.json`. For one input nothing changes. A name is 1 to 128 ASCII letters, digits, `.`, `_`, `:` or `-` and starts with a letter or digit, so it is never a path.

The copies are one folder in memory with one size, as today, and `/in` is one read-only mount. So the sandbox's specification and its mounts don't change.

## The message

**Version 3.** Any change to a message is a new version, and both sides refuse another one. The launcher, the helper and the collector are installed together.

| Part | Version 2 | Version 3 |
| --- | --- | --- |
| The input and its grant (`Granted`) | One | A list of 1 to 16, in the order in which the owner asked |
| Who asks and who receives (`requester`, `recipient`) | In `Granted` | Once, for the launch. One launcher asks for one workload, so two inputs can't name different ones |
| The rest | – | Unchanged |

It fits: 16 inputs with 64 rules take less than 13 KiB of the 64 KiB, and the rest stays for the command.

**What `zcag-54-helper` changes in the messages: nothing.** It changes no field, and the version stays 2. It adds one time limit (`NOTE`) beside the messages. But it moves the use of `Granted` from `records.rs` to `audit.rs`, in five places:

| There | With several inputs |
| --- | --- |
| `decisions` of the intent | The decision of each input, in order |
| `parent` | None, if the inputs have different ones. Each input has an authority of its own today, so that is always so with two or more |
| `workload`, `sandbox` | From the launch |
| `rules` | Those of all inputs, in order |
| The helper's own IDs | Differ from the ID of every decision, not only of one |

So the two fit together in either order. Whoever comes second changes these five places.

**The helper checks the list again,** because it can't tell who made the order. It refuses with `invalid_order` if the list is empty or too long, if two inputs have the same name, resource, grant or decision, or if one grant contradicts itself. Two checks go across the inputs:

- **The rules of all inputs together are 64 at most, and none is there twice.** A rule names one resource, so it can't match two inputs. Without this check the record of the intent would fail only after the copies are made, with `audit_unavailable`, which is the wrong reason.
- **No grant is the parent of another input's grant.**

Each grant carries its own expiry. The helper compares the time with the earliest one.

## Copying

**One stream for all inputs,** one folder after the other. The format of the stream doesn't change. The launcher sends them in the order of the message.

**The writer knows the names.** Before, it took whatever folder came first. It gets the list of names and refuses anything at the top that is not the next name, is no folder or is missing at the end. So `/in` always holds exactly the inputs that the records name. What is in each folder is still only the launcher's word.

**The names come through the pipe that the writer has already,** before the stream: their number (1), then each as its length (2) and its bytes. The helper writes them once the writer is in its group, and only then gives the sending end to the launcher. So they always come first, and the launcher can't change them. They take at most 2,081 bytes, which fit into an empty pipe, so root waits for nobody here. As arguments, every user of the machine could read them while the writer runs. The owner's own `zcage` command still shows the names it is given. If the names are missing or wrong, the writer ends with a status of its own, because that is no fault of the launcher's.

**If one input fails, nothing starts.** If several would, the first in the order asked for is named, because the launcher stops there. That also counts for an optional one: it was granted, so the task would find less than the records say. The launcher stops at once and names the input and the entry. So its error has the input's name beside the path below it. The helper refuses with `input_refused` and removes all copies. `launch.refused` names the decision about that input.

**The message to the owner says what they can do:** fix that entry, or start again without the input if it is optional. For an optional one it also says why nothing started: "optional" is about what the policy allows, and this input was allowed.

An input that **the policy** denies is something else, and stays as it is: a required one refuses the launch, and an optional one is left out before anything is copied.

**The inputs are not copied at one moment.** Each file is whole and unchanged while it is read, but a file that moves from one input to another meanwhile can be there twice or not at all. A task gets nothing that way that wasn't granted. One moment for all of them comes with ZB-M2.

**A file with a second name in another input is refused,** like one with a name outside. Then the answer about one input doesn't depend on which others are asked for. The message says that the file also has a name outside *that* input, so it is true in both cases.

## Two inputs with the same name

**This can't reach the sandbox.** Four places refuse it, each by itself:

1. `resources.json` with one name twice is not loaded.
2. The same name asked for twice refuses the launch before any policy is read.
3. The helper refuses the order (`invalid_order`).
4. The writer refuses a folder that is there already.

Names are compared byte by byte, so `Notes` and `notes` are two inputs and two folders.

## One input inside another

**It is refused, as today.** The rule is in [the stores' design](zb-m1-stores.md#a-resource-that-touches-a-store): an input that contains another resource of the store is refused, whatever the policy says about the inner one. Nothing is decided, and `launch.refused` says `prerequisite_unmet` with `input_without_other_resource`. It makes no difference whether the inner one is asked for too. The same folder under two names is refused by the same rule.

If the launcher meets another resource only while it copies, it stops with `input_refused`. With several inputs, "another resource" includes the other inputs.

## One limit for the rules

A policy may have 1,024 rules, but a message names at most 64 for one decision, and a record of the launch at most 64 for all of it. `zcage settings --input` has to know that, or it could promise a launch that then fails.

**The limit is in `zcage-authorize`,** which both use: the rules that match the inputs asked for may be 64 together. More refuse the launch before the core is asked, because such a decision couldn't be recorded. `launch.refused` says `prerequisite_unmet` with `rules_within_limit`, and the report names the number. More than 16 inputs are refused with `inputs_within_limit`, before any folder is opened, so nothing else that is wrong with them is named then. A profile that requires more than 16 is refused in the same way, and `zcage settings` says so without `--input` too. Both names are in the [audit schema](audit-schema.md#launch-requests). This settles the note for P8.

## The audit records

**The format doesn't change.** One `authorization.decision` for each input, and one intent that names all decisions the launch acts on. The collector already checks that no two are for one input, and that the intent names no parent if they differ. An input that was left out isn't in the intent, as today.

## What the owner sees

`zcage settings --input a --input b` gives the answer of a launch. The answer `one_input_only` is gone. A launch and the report take their answer from the same code.

## Tests

**Without root:**

- The message: every field, 0, 1, 16 and 17 inputs, version 2 refused.
- Each of the helper's checks above, taken out once. Among them 40 and 40 rules, one rule in two inputs, and a grant that is another one's parent.
- 17 inputs open no folder.
- The writer: a name too much, one missing, another order, a file at the top.
- Limits on bytes and entries that only two inputs together exceed.
- One of three inputs fails at each place in the order: nothing starts, and the refusal names it.
- The names before the stream: none, 17, one cut short, one that is no name.
- An optional input that fails gets the message with both ways out, and a required one only the first.
- The order doesn't matter for the answer: the same inputs in every order get the same decisions, and the same refusal when one thing is wrong.
- 64 and 65 rules, for one input and spread over two: report and launch say the same.
- The records of a launch with three inputs pass the collector and the audit check.

**In the sandbox, on both CPUs, with a task that starts from real store files:**

- Three inputs arrive under their names, and nothing else is in `/in`. Every one is read-only.
- An optional input that the policy denies is missing, and the task runs. A required one starts nothing.
- One input with a file that can't be read starts nothing and leaves nothing.
- The trace of opens covers the files of all inputs.

**Every case with a second user waits** for the project owner's answer and the test users of ZCAG-70.

## Not in it

Inputs that can be written, limits for one input, another place than `/in/<name>`, and one moment for all inputs.
