# The owner's stores and settings

Design for part P7 of the [ZB-M1 plan](zb-m1-plan.md): where the owner's policy, resources, profiles and settings lie, how they are read, and which value of a setting applies (SEC-POL-004, SEC-CFG-001, SEC-CFG-002, SEC-POL-001).

**Nothing here is built.** Today only a test can make a [`Store`](../../crates/zcage-authorize/src/lib.rs). "Seen" marks what was tried on one Linux computer with ext4.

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

1. **Each folder** from `/` down to `.config/zcage` is opened from the one before it, and no link is followed. It must belong to root or the user, and nobody else may write to it.
2. **Each file** is opened from that folder without following a link and without waiting. It must be a regular file with one name that belongs to the user, and nobody else may write to it.
3. **The checks are made on the open file,** and the bytes come from the same one. If the name is swapped in between, the new file is never read.
4. It reads at most one byte more than the limit: 256 KiB for the policy and the resources, 64 KiB for the other two.
5. **After all four are read,** each name must still lead to the same file with the same size and times. Otherwise the launch is refused with `changed`, so a mix of old and new files is not used.
6. The policy's digest is that of exactly the bytes that were read and parsed.

Any failure refuses the launch and names the store, the rule and, if it helps, the command that repairs it. Only a missing `settings.json` in a folder that passed counts as "not there". One that cannot be opened is an error.

- **Access lists are covered.** If a list lets another user write, the group's write bit shows in the file's mode (seen).
- **Many systems create files that the user's own group can write** (seen: umask 002). Such a file is refused, because zcage cannot know who is in the group. The message says `chmod go-w`.
- **Published limits.** A home folder that is reached through a link is refused. On a network home folder, the server's word is taken for owner and mode. Two changes within one tick of the kernel's clock can look like one, so the owner should replace a file by renaming a finished one.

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

- **`created` is new: device and inode are not enough.** On ext4, a folder that was deleted and made again had the same two numbers in 20 of 20 tries (seen). So today's check takes the new folder for the old one. `created` is the folder's creation time in whole seconds, and `stat -c '%d %i %W' <folder>` prints all three. It is 0 if the filesystem does not know it, and then this gap stays.
- **A device number can change with a restart** on some disks and filesystems. zcage then refuses and shows the new numbers. It never corrects the file.
- **IDs are not in the files.** The key of a resource is a SHA-256 over its device, inode and creation time, cut to 128 bits. A profile's is one over the user ID and its name. So records of different launches can be compared, and nobody has to invent a number. Two equal keys are refused, as today.
- `profiles.json` can hold several profiles, so a policy can have rules for each. `use` is the owner's choice. A launch also needs a profile that this version of zcage can enforce, and so far that is `explorer`.
- In `settings.json`, `messages` (`text` or `json`) and each limit may be left out.

## Which value applies

**A profile the owner did not choose is refused,** whether a caller or a repository file names it, and also if it allows nothing more. Naming the chosen one is allowed.

| Setting | Sources | What applies |
| --- | --- | --- |
| Each limit | The chosen profile, `settings.json`, the repository file, the caller | **The smallest.** The profile has every limit, so it is the ceiling. A larger value elsewhere has no effect and is reported |
| Inputs | The caller names them, the repository file can leave some out | What both want, and the policy grants. Without a required one nothing starts |
| `messages` | The caller, then `settings.json`, then the default `text` | The first that has it |
| Rights, `required`, `grant_ms`, `use` | The profile only | Nobody else can set them |

For limits, tighter always means smaller, and 0 is refused. If two sources give the same smallest value, the report names the first in the table's order.

**The repository file** is `.zcage.json` at the top of an input:

```json
{ "format": "zcage.repository/v1alpha1", "profile": "explorer",
  "limits": { "wall_ms": 60000 }, "leave_out": ["notes"] }
```

Everything except `format` may be left out. It has no `messages`, because that neither narrows anything nor belongs to a repository. **It is opened only after the core granted `read` on that input and the grant was committed,** from the same open folder and without following a link. It can then only lower a limit or drop an input, so no new decision is needed. While `read` is the only right that an input can have, leaving it out is also the only way to ask for fewer rights. If several inputs have one, all of them apply. One that cannot be read or has another version refuses the launch, because nobody knows what it wanted to narrow.

**The report** (`zcage settings`, as text or JSON) names the four stores with their versions, the policy's digest, the profile, each value with its source, and each value that had no effect. With `--input`, it asks the core as a launch does, and starts nothing. Messages about a store or a repository file give the file, the kind of fault and its place, but no text from the file. The policy's rejections still quote up to 64 characters of the owner's own policy. **A file outside the grant is never opened,** so nothing from it can show.

## A resource that touches a store

A resource is refused if it is a folder of zcage's, lies in one, or contains one. This covers the user's `.config/zcage`, `/etc/zcage`, `/opt/zcage`, `/var/lib/zcage` and `/run/zcage`.

The check uses open folders, not the text of paths. It goes up from the resource to `/`, and from each of zcage's folders too, and compares device and inode. The resource is refused if it is one of zcage's folders, if one of them is above it, or if it is above one of them. A bind mount shows the same two numbers, so another path to the same folder is found. The launcher also never crosses a mount point, so a store that is mounted somewhere inside a resource is not copied either. Each input is checked when it is opened for a launch, before the core is asked.

So a home folder cannot be a resource. **Published limit:** a filesystem that shows the same files under other numbers, such as an overlay, FUSE or a second network mount, is not recognized. In ZB-M1 a workload could at most read the owner's files that way, because it only gets copies.

## Order of work

| Pull request | What |
| --- | --- |
| 1 | Reading the four stores, `created`, and the check for zcage's folders. `Store::load` takes no place. `Store::fixture` stays for tests |
| 2 | The settings with their sources and the repository file, as a function that returns the report |
| 3 | The program `zcage` with this one command, `settings`. The other commands come with their own parts |

**Later:**

- **P5-2b and P7 (b):** another user and a workload try to write the stores, and the cases with a running workload.
- **P6:** the installed places in `/opt` and `/etc`, and an example of the four files.
- **P8:** preflight that names a refused store, and the record of such a refusal.
- **ZB-M3:** refusal of an older policy.
- macOS and Windows have no place for the stores yet. There zcage says so and starts nothing.

Listing and stopping launches reads none of these files, so a refused store never prevents them.

**Proof files that change** (SEC-GOV-004): `crates/zcage-authorize/tests/authorize.rs` for `created`, the compile tests in `crates/zcage-authorize/src/seal.rs`, `Cargo.lock`, and the tests that build a `Resource` in `zcage-launcher` and `zcage-sandbox-tests`. The policy's format, its fixtures, the core and its contract stay as they are. New tests get files of their own.
