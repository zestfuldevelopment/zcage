# The owner's stores and settings

Design for part P7 of the [ZB-M1 plan](zb-m1-plan.md): where the owner's policy, resources, profiles and settings lie, how they are read, and which value of a setting applies (SEC-POL-004, SEC-CFG-001, SEC-CFG-002, SEC-POL-001).

**All three parts are built, and nothing can be launched with them yet:** [`Store::load`](../../crates/zcage-authorize/src/lib.rs) reads the four files, and `authorize_as` settles the settings, reads the repository files and gives the report. The program [`zcage`](../../crates/zcage/src/lib.rs) has the one command `settings`, which shows it. No release has this program. "Seen" marks what was tried on one Linux computer with ext4, and "read" what was found in the source of Linux.

## Where they lie

One folder for each user: `.config/zcage` in the home folder that `/etc/passwd` gives for the user ID the kernel reports.

| File | Holds | If it is missing |
| --- | --- | --- |
| `policy.json` | The rules, in the [policy format](policy-format.md) | Nothing starts |
| `resources.json` | Which folder each name means | Nothing starts |
| `profiles.json` | The profiles, and which one is used | Nothing starts |
| `settings.json` | The owner's own settings | The built-in defaults apply |

- **Nobody else chooses the place.** `HOME`, `XDG_CONFIG_HOME` and every other variable are ignored, and no option, message or repository file can name a folder. Only a test build can.
- A user ID with no entry in `/etc/passwd`, or with two, is refused, as the [helper](zb-m1-helper.md#who-may-ask) does. So is root, and a program whose real and effective user differ.
- **zcage only reads this folder.** It has no code that writes there, so no version of zcage can damage a newer store. The owner uses an editor.
- Only these four names are opened. A copy beside them, such as `policy.json.old`, is never looked at.

**What a program that runs as the owner can still do:** everything the owner can. It can change these files, name another folder as a resource, or ask the helper without zcage ([GAP-01](../threat-model.md#gap-01)). The recorded digest then shows that the policy was another one, but only to somebody who compares. A workload gets neither this folder nor a way to it. A store that only root can write would close more of this gap, but every change would then need an administrator. That is a later choice for the project owner.

## What is checked before a store is used

1. **Each folder** from `/` down to `.config/zcage` is opened from the one before it, and no link is followed. It must belong to root or the user, and nobody else may write to it. **A link at any of them is refused, also at `.config` or `.config/zcage`,** and the message names the link. Many people link these folders, so they will meet this.
2. **Each file** is opened from that folder without following a link and without waiting. It must be a regular file with one name that belongs to the user, and nobody else may write to it.
3. **The checks are made on the open file,** and the bytes come from the same one. If the name is swapped in between, the new file is never read.
4. It reads at most one byte more than the limit: 256 KiB for the policy and the resources, 64 KiB for the other two.
5. **After all four are read,** while they are still open, each name must still lead to the same file with the same size and times. A `settings.json` that was not there must still be missing. Otherwise the launch is refused with `changed`, so a mix of old and new files is not used.
6. The policy's digest is that of exactly the bytes that were read and parsed.

Any failure refuses the launch and names the store, the rule and, if it helps, the command that repairs it. Only a missing `settings.json` in a folder that passed counts as "not there". One that cannot be opened is an error.

- **Access lists are covered.** If a list lets another user write, the group's write bit shows in the file's mode (seen).
- **Many systems create files that the user's own group can write** (seen: umask 002). Such a file is refused, because zcage cannot know who is in the group. The message says `chmod go-w`.
- **Published limits.** Whoever has a link on the way, or reaches the home folder through one, has to use a real folder there. On a network home folder, the server's word is taken for owner and mode. Two changes within one tick of the kernel's clock can look like one, so the owner should replace a file by renaming a finished one.

## Formats

All are strict JSON like the policy: every member is required unless it says otherwise, an unknown or repeated one is refused, and names have the policy's form. `format` is checked first. **An unknown version refuses the whole store,** with no default and no older copy.

```json
{ "format": "zcage.resources/v1alpha1",
  "resources": [
    { "name": "source", "directory": "/home/ada/project",
      "device": 66306, "inode": 9182302, "created": 1798077146 } ] }

{ "format": "zcage.profiles/v1alpha1",
  "use": "explorer",
  "profiles": [
    { "name": "explorer", "rights": ["read"], "required": ["source"],
      "grant_ms": 900000,
      "limits": { "cpu_thousandths": 1000, "memory_bytes": 536870912, "processes": 64,
                  "scratch_bytes": 67108864, "wall_ms": 600000,
                  "input_bytes": 67108864, "input_entries": 10000 } } ] }

{ "format": "zcage.settings/v1alpha1", "messages": "text", "limits": { "wall_ms": 300000 } }
```

- **`created` is new: device and inode are not enough.** On ext4, a folder that was deleted and made again had the same two numbers in 20 of 20 tries (seen). So today's check takes the new folder for the old one. `created` is the folder's creation time in whole seconds, and `stat -c '%d %i %W' <folder>` prints all three. It is 0 if the filesystem does not know it, and then this gap stays. **One more stays open:** a folder that is deleted and made again within the second in which it was first made has the same three numbers (seen). The owner would have to note them in that same second. Two entries with the same device and inode are refused as one folder, whatever their `created` says.
- **A device number can change with a restart** on some disks and filesystems. zcage then refuses. It says to look at the folder first, and how to get the new numbers only if it is the one that is meant. It never corrects the file.
- **IDs are not in the files.** The key of a resource is a SHA-256 over its device, inode and creation time, cut to 128 bits. A profile's is one over the user ID and its name. So records of different launches can be compared, and nobody has to invent a number. Two equal keys are refused, as today.
- `profiles.json` can hold several profiles, so a policy can have rules for each. `use` is the owner's choice. A launch also needs a profile that this version of zcage can enforce, and so far that is `explorer` with only `read`. The launcher checks this before the core is asked, and `launch.refused` says `profile_unsupported`.
- **`backend` in a profile may be left out.** It names what has to isolate the task, and only `gvisor` exists. With any other name nothing starts, and `zcage settings` says `backend_unsupported` with that name. See [the choice of the backend](zb-m1-artifacts.md#2-the-choice-of-the-backend).
- In `settings.json`, `messages` (`text` or `json`) and each limit may be left out.

## Which value applies

**A profile the owner did not choose is refused,** whether a caller or a repository file names it, and also if it allows nothing more. Naming the chosen one is allowed.

| Setting | Sources | What applies |
| --- | --- | --- |
| Each limit | The chosen profile, `settings.json`, the repository file, the caller | **The smallest.** The profile has every limit, so it is the ceiling. A larger value elsewhere has no effect and is reported |
| Inputs | The caller names them, the repository file can leave some out | What both want, and the policy grants. Without a required one nothing starts |
| `messages` | The caller, then `settings.json`, then the default `text` | The first that has it |
| Rights, `required`, `grant_ms`, `backend`, `use` | The profile only | Nobody else can set them |

The order holds the limits that apply, and the message to the helper takes them from there. So no caller can hand over others.

For limits, tighter always means smaller, and 0 is refused. If two sources give the same smallest value, the report names the first in the table's order.

**The repository file** is `.zcage.json` at the top of an input:

```json
{ "format": "zcage.repository/v1alpha1", "profile": "explorer",
  "limits": { "wall_ms": 60000 }, "leave_out": ["notes"] }
```

Everything except `format` may be left out. It has no `messages`, because that neither narrows anything nor belongs to a repository.

**Its writer is not trusted, so it is read with the same care as a store:**

- It is opened only after the core granted `read` on that input and the grant was committed. The file of an input that may only be written has no effect.
- It is opened from the same open folder, without following a link, leaving the folder or crossing a mount point, and without waiting. So a pipe there does not hold up the launch. It must be a regular file. Its owner and mode do not matter, because it can only narrow.
- It may have 16 KiB and 64 names in `leave_out`. If it changes while it is read, the launch is refused.
- One that breaks a rule here, or has another version, refuses the launch, because nobody knows what it wanted to narrow.

**What it can do** is lower a limit or drop an input, so no new decision is needed. While `read` is the only right that an input can have, leaving it out is also the only way to ask for fewer rights. If several inputs have such a file, all of them apply. **One input's file can leave out another input.** That only takes something away, but it can change what a task finds. So the report always says which file left out which input. A name in `leave_out` that is no input of the launch has no effect. The report gives its place in the file and not the name.

**What the records say.** The decision about an input that was left out stays a committed grant. That alone never means that the task had the input: `launch.intent` names in `authorization_event_ids` the decisions that the launch acted on, and **the one about a left-out input is not among them.** The records do not say why it is missing. Only the report does. If a required input is left out, or none remains, or an input's file is refused, nothing starts, and `launch.refused` says `input_refused` and names the decision about that input. The [audit schema](audit-schema.md#launch-requests) says this today for refused files of an input. It says the same for the left-out one.

**The report** (`zcage settings`, as text or JSON) names the four stores with their versions, the policy's digest, the profile, each value with its source, and each value that had no effect. With `--input`, it asks the core as a launch does, and starts nothing. **It leaves no audit record of what the core answered.** The order is dropped at once, and nothing acts on it. It ends with 0 if a launch like this would get an order, with 1 if not, and with 2 for wrong arguments. The JSON has a `format` of its own, `zcage.settings-report/v1alpha1`. P8 decides what is promised to other programs. **If no repository file was read,** because no input was named or the launch would be refused earlier, the report says so: a launch could then get less than it shows. [Several inputs](zb-m1-inputs.md) get the answer of a launch, with its limits. Messages about a store or a repository file give the file, the kind of fault and its place, but no text from the file. The policy's rejections still quote up to 64 characters of the owner's own policy. **A file outside the grant is never opened,** so nothing from it can show.

## A resource that touches a store

A resource is refused if it is a folder of zcage's, lies in one, or contains one. This covers the user's `.config/zcage`, `/etc/zcage`, `/opt/zcage`, `/var/lib/zcage` and `/run/zcage`.

The check uses open folders, not the text of paths. It goes up from the resource to `/`, and from each of zcage's folders too, and compares device and inode. The resource is refused if it is one of zcage's folders, if one of them is above it, or if it is above one of them. A bind mount shows the same two numbers, so another path to the same folder is found. The launcher also never crosses a mount point, so a store that is mounted somewhere inside a resource is not copied either. All inputs of a launch are opened and checked before the core is asked about any. Links to zcage's installed folders are followed for this, because it only matters where a folder really is. The folders above the link count too. A link that leads nowhere refuses the launch. One that is not there yet counts by the folders above it. So `/opt` is refused before zcage is installed too.

So a home folder cannot be a resource. **Published limit:** a filesystem that shows the same files under other numbers, such as an overlay, FUSE or a second network mount, is not recognized. Neither is a second mount of a folder inside one of zcage's installed folders, which only root can make. In ZB-M1 a workload could at most read the owner's files that way, because it only gets copies.

**The same way up is used for a second rule: an input that contains another resource of the store is refused.** Otherwise a folder that the policy denies could be read through the one around it. It is refused whatever the policy says about the inner one, because the core decides one resource at a time, and nobody could tell a wanted overlap from a forgotten one. The inner one can still be used by itself. The refusal names both. Three looks find it:

- **By name:** its `directory` lies below the input's, compared part by part. So it also counts if it was deleted, made again or is not mounted now. For this, `directory` must be absolute, without `.` and `..`.
- **By where its path leads,** if it can be opened. That finds one whose path goes through a link.
- **During the walk:** if the launcher meets a folder with the device, inode and creation time of another resource, it stops. That finds one that was moved into the input. A copy of it is another folder and is not found.

**Either of the two refuses the whole launch, also if the input is optional.** It is a mistake in `resources.json` and no answer of the policy, so the owner should notice it. Nothing is decided then. `launch.refused` says `prerequisite_unmet`, and `unmet` names `input_outside_zcage`, `input_without_other_resource` or both, for all inputs of the launch. A resource that no launch asks for changes nothing. What only the walk finds is `input_refused`, because the grant is there by then.

## Where else device and inode are trusted

| Place | Finding |
| --- | --- |
| The owner's resource, `host::open` in `zcage-authorize` | **They were not enough.** Another folder at the same path should be refused, and one that was made again was not. `created` closes it |
| The unit's control group, in the launch's file | **Enough, together with the boot ID that is stored beside it.** The number has 64 bits: a counter, and above it a second one that goes up whenever the first starts again. So no two groups get the same one until the machine restarts (read, Linux 5.15, 6.8, 6.12 and 6.18, `__kernfs_new_node`). Twelve units started one after the other under one name had twelve rising numbers (seen, Linux 7.0) |
| Files of an input while they are read, `inputs.rs` in `zcage-launcher` | **Enough.** It also compares size, mode, count of names and both times, and it waits until a later change would show in the change time. That time cannot be set back by the file's owner |
| The open folder of an input, from the decision to the last copy | **Enough.** The folder stays open, and while it is open its number is not given to another one |

## Order of work

| Pull request | What |
| --- | --- |
| 1 | Reading the four stores, `created` with the corrected comment and a test that deletes a folder and makes it again, and the check for zcage's folders. `Store::load` takes no place. `Store::fixture` stays for tests |
| 2 | The settings with their sources and the repository file, as a function that returns the report |
| 3 | The program `zcage` with this one command, `settings`. The other commands come with their own parts. The program is in no release and not in `standalone.toml` yet |

**Later:**

- **A version that can enforce the profile `builder`:** the three valid policy fixtures with a rule for `source` are for it, so none of them has started a task byte for byte. `store.valid-policy` starts them with this one name changed to `explorer`, and then takes the files as they are.
- **P5-2b:** another user tries to write the stores. The cases with a running workload are the `store.` ones in [`sandbox-cases.txt`](../../crates/zcage-helper/sandbox-cases.txt).
- **P6:** the installed places in `/opt` and `/etc`, and an example of the four files.
- **P8:** preflight that names a refused store, and the record of such a refusal.
- **ZB-M3:** refusal of an older policy.
- macOS and Windows have no place for the stores yet. There zcage says so and starts nothing.

Listing and stopping launches reads none of these files, so a refused store never prevents them.

**Proof files that change** (SEC-GOV-004): `crates/zcage-authorize/tests/authorize.rs` for `created`, the compile tests in `crates/zcage-authorize/src/seal.rs`, `Cargo.lock`, the text of the audit schema, and the tests that build a `Resource` in `zcage-launcher` and `zcage-sandbox-tests`. The policy's format, its fixtures, the core and its contract stay as they are. New tests get files of their own.
