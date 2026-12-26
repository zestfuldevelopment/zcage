# A new audit store

**Design for [SEC-AUD-005](../requirements.md#sec-aud-005) and [SEC-RES-004](../requirements.md#sec-res-004) · ZCAG-84 · Proposed, 24 December 2026**

**Built so far:** the folders `store` and `old`, the steps of the three commands in the installer, and the collector's four words for them. All are tested without root, and the installer's steps still with a made-up collector. **The program doesn't offer the commands yet,** because no unit, account or right is real in these tests. It has to exist before the [limits for each member](zb-m1-users.md) are switched on: a member whose part of the store is full can start nothing until an administrator begins a new store.

"Tried" marks what was tried on one Linux computer, "read" what was found in our own code or units.

## In short

- `sudo zcage-install new-store` waits until no launch is open, puts a new store in the place of the old one and starts zcage again.
- **The two change places in one step of the kernel's.** So at every moment there is one whole store, with its own evidence.
- The old store moves to `/var/lib/zcage/old` and stays until an administrator removes it. Keys, allowances and the helper's files stay where they are.
- The new store says which one it follows, and with which record that one ended.
- It also works when the old store can't be read any more. The administrator then has to say so.

## For the project owner

Both are the default until the project owner says otherwise.

| Choice | Default | Other choices |
| --- | --- | --- |
| What happens to launches that are running | New ones are refused at once, and the command waits for the others: 21 minutes at most, usually less. `--end-launches` ends them instead | Refuse as long as one runs. With several members there might never be such a moment |
| How long an old store is kept | Until an administrator removes it. How long **evidence** is kept is a question of its own, and this page holds for each answer | Remove it by itself after a time. Then records would disappear without anybody asking for it |

## 1. Where the command lives

**In the installer's program, `zcage-install`.** It is root's, and it already has what this needs: the lock, the record of what it is doing, the clean-up after a kill, the way to open folders without following a link, and the list of units. The collector can't do it: it may not stop units, and its unit can't write above its own folders.

**What is inside a store is still written by the collector's program,** started by the installer as `zcage-audit`, as for `init`. Root never writes into a store. It gets four new words:

| Word | What it does |
| --- | --- |
| `space` | Says how much is free, how much the old store could give back, and how much a new one needs. It reads only sizes and changes nothing |
| `next` | Locks the old store, reads its end, makes the new store with its first records and an empty folder of evidence, prints the new store's ID, and keeps the lock until it is told to end |
| `close` | Writes the old store's last records, once it is in its final place, and gives back the space that the store doesn't use |
| `about` | Says how many records a store has, from which days, and how many pieces of evidence are left. It only reads and takes no lock, so it works with the store in use too |

| Word, with its folders | Its one line |
| --- | --- |
| `space <old audit> <folder of the new one>` | `<free> <back> <needed>`, in bytes |
| `next <old audit> <new audit> <new evidence> <usage> [give-back] [broken]` | `<new ID> <read\|unread> <kept\|empty>`. Then it waits until its input ends |
| `close <old audit>` | None |
| `about <audit> <evidence>` | `<records> <first day> <last day> <pieces>`, with `- -` for the days of a store without a record |

It returns 3 if the store can't be read, or `next` finds that it can't be written to, 4 if there is no space, and 1 for anything else. No word gets the folder of the keys.

**The installer trusts no answer that isn't exactly the agreed one.** Another number of words, a signal or no answer in time counts as a failure. So does anything after the line of `space` or `about`, or any word of `close`. What `next` says after its line is read only after the swap, and ignored: by then the new store is in place. `space` has 10 seconds, the others 10 minutes. Then the installer ends the process **and waits until it is gone** before it moves or removes anything. The process also gets the installer's lock, so if the installer itself is killed, no other command begins before both have ended. The collector's program never unlocks it and gives it to nobody, because an unlock would hold for the installer too.

**10 minutes are far more than a store needs.** Measured on 26 December 2026 on one 20-core ARM computer under other load, with a release build and a made-up store in memory: 590,762 records of 73,845 ordinary launches, 1.0 GiB, and as many pieces of evidence. In three runs each, `count` took 8.2 to 8.6 s and `about` 11 to 15 s, and each had 0.4 GB of memory at its peak. **Worked out from that, not measured:** 4 GiB of such records take about 35 s and 1 minute, and 1.5 GB of memory. A disk adds the time to read them. A store of the usual size is [full at about 93,000 launches](zb-m1-users.md), a quarter more than were measured.

**A store that can't be read doesn't stop it.** The installer needs nothing from inside the old store. `next` then only makes the new one.

| Command | |
| --- | --- |
| `zcage-install new-store [--end-launches] [--old-store-is-broken]` | Begins a new store |
| `zcage-install stores` | Lists the stores with size, first and last day, and how many pieces of evidence are left. Changes nothing |
| `zcage-install remove-store <name>` | Removes one old store for good |

All of them run without questions, without a terminal and without a network.

## 2. What goes along

**One folder holds what has to move together,** because two renames can't be one step. So `audit` and `evidence` are in `/var/lib/zcage/store`. **Built:** the installer's list and its steps, and the collector's unit. The steps treat `old` as kept data, whatever is in it.

| Path | With a new store |
| --- | --- |
| `/var/lib/zcage/store/audit`, `store/evidence` | **Move together** to `/var/lib/zcage/old/<name>`, and new ones take their place |
| `/var/lib/zcage/keys` | Stay. The old evidence needs them. No new key is made: `new-key` does that, and works at any time |
| `/var/lib/zcage/usage` | Stays, so nobody gets a new allowance ([below](#the-allowances)) |
| `/var/lib/zcage/launches` | Stay. So a request ID is still used only once, also one from an old store |
| `/var/lib/zcage/installed` | Stays as it is |
| `/etc/zcage` | Stays. A new size of the store is the administrator's to set |

`recovery.log` belongs to our tests and not to an installation. In an installation, these messages are in the journal.

**Owners.** `store`, `old` and each `old/<name>` are root's, 0755, so the collector can't move or swap a store. `audit` and `evidence` in them stay `zcage-audit`'s, 0700, so nobody but the collector and root reads an old store. The name is the random number of the command that moved it. It is not the store's ID, because a broken store may not have a readable one.

**In the installer's list** all four are kept data, and `old` is there, empty, from the installation on. The collector's unit can't write in `old`.

### The allowances

**A new store must not be a way around a limit.** The file `usage` holds what each member has left, and it isn't tied to the store: with another store's ID in it, the collector keeps the allowances and counts all records of the new store as new (read). So it can stay as it is, and a kill at any moment gives nobody more.

One gap has to be closed. The file is up to 10 seconds behind if the collector didn't end properly, and the next start would look for the missing records in the new store. So `next` compares it with the old store. **If the old store has later records of a member, or can't be read, all allowances begin empty.** The same holds if the file has taken off more than the store has, because then the two don't belong together. Then the next launch waits a minute or a few. The counts of refused requests stay. **Empty is every allowance,** also of a member who has no entry in the file yet. Otherwise such a member would start with a full one.

A file that is missing or not understood stays as it is, and `next` answers `empty`, which is what the collector does with such a file. `next` makes no first file, because a lost file would then look like a new installation. The first file belongs to `init`, with the change that switches the limits on.

**That is the last thing `next` changes,** after the new store is on disk. Whatever fails earlier takes nobody's allowance. **Published limit:** if the command goes back after `next` has answered, allowances that were behind stay empty. That can be a disk error in one of the two renames, or `--old-store-is-broken` for a store that can be read.

**The part is new, and that is the purpose.** A member can fill it again, in 6 days at the earliest. Each round needs an administrator, so nobody can fill the disk with old stores by themselves.

## 3. The steps

**`install`, `uninstall`, `new-store` and `remove-store` never work at the same time.** They share the lock on `/var/lib/zcage`, also during the waiting. They also share the file [`begun`](zb-m1-artifacts.md), whose first line gets two new kinds, `new-store` and `remove-store`. **A program that doesn't know them refuses the file and changes nothing** (read: every unknown word in it is an error). Its first line also has the digest of `installed`, so neither command goes on beside another record. `begun` is replaced as a whole when a line is added that a later step relies on, and each line is synced before its step.

| | Step | Written before | If it is killed here |
| --- | --- | --- | --- |
| 1 | Look: there is a complete installation, no other command was interrupted, `store` and `old` are ours and on the same filesystem, and [there is space](#7-space) | Nothing | Nothing was changed |
| 2 | Swap two empty folders of our own, to see that the filesystem can. Then stop [the members' sockets](#4-open-launches), so no launch begins | `begun` with `new-store` | The old store is in place. Until the next start of the computer, no launches |
| 3 | Start the collector if it doesn't run, for instance after a kill in step 5. [Wait for the launches](#4-open-launches), and let the helper hand over the ends that still wait | | As 2 |
| 4 | Stop the collector and its sockets | | As 2 |
| 5 | Look at the space again. `next` locks the old store and makes the new one beside it, as `.zcage-<number>`. It is synced | | As 2, with something half-made that nobody else has the name of |
| 6 | Rename it to `old/<number>`, which replaces nothing | The new store's ID | As 2. `old/<number>` is the new store and still empty |
| 7 | **Swap `store` and `old/<number>`** | | **From here on the new store is in place, and the old one has its final name** |
| 8 | Let the lock go. `close` writes the last records of the old store and gives back the space behind its end | | The old store ends with the record that the new one names. Nothing is missing |
| 9 | Start the units, which also makes the members' sockets anew. When all of them run, remove `begun` | | All is done but for the file, and maybe some units |

**The new store is never swapped into a half-made name.** The clean-up removes whatever is called `.zcage-<number>`. If the old store ever had such a name, a kill at the wrong moment would delete it. So the new one gets its place in `old` first.

**The two are told apart by the ID, not by the step.** After a kill, the command compares the ID in `begun` with the one in `store`. If they are equal, the swap has happened. A folder in `old` is only ever removed as "the empty new one" if it has that ID and `store` has another.

**Sometimes neither is known to be the new one.** The folder in `old` doesn't have the ID in `begun`, and `store` has another one or none that can be read, for instance because its `format` file is damaged. **The folder in `old` can then have everything that was recorded.** So `new-store` and `uninstall` stop and leave it. The answer names it, says which of the two can't be recognised, and says not to delete it but to move it away and keep it. It doesn't say which store is in place.

**What comes after a kill:**

- `new-store` again goes on. Before the swap it begins anew. After it, it only finishes with steps 8 and 9 and begins no further store. It stops nothing and waits for nobody then, because nothing uses the old store any more.
- Between the renaming and the end of the command, both folders are synced again. A power cut must not bring the old store back once `begun` is gone.
- `uninstall` works too. It first removes the half-made store or the empty new one, and then does what it always does.
- `install` and `remove-store` refuse and name `new-store`.
- **A start of the computer in between is harmless.** It starts the units with the store that is in place, and that one is whole. If that was before the swap, launches may run again, so the next `new-store` stops and waits again.

**Published limit:** what the command has found out on the way is only in its answer. If it is killed after the swap, or a unit doesn't start then, running it again doesn't repeat that allowances began empty, that ends of launches were lost or go into the new store, or that the old store couldn't be read to its end.

**After a failure before the swap** the command removes what it made, starts the units with the old store, says that the old store is still in use and why. After the swap it only goes forward.

**If `close` can't do its part,** the command goes on. That can be because somebody started a program by hand that uses the old store, or because the store is broken. The answer says that the old store has no record of its end, and that it may hold space it doesn't use. **No command adds that end later:** once `begun` is gone, it is missing for good, as after a kill in step 8 that is followed by `uninstall`. Nothing is hidden by it, because the new store names the old one's last record.

**If only the sync fails when `begun` is removed,** all is done. Running the command again would begin a further store, so it ends well and says what to do if `begun` is there again after a start of the computer.

**If a unit doesn't start in step 9,** the new store is in place already, and going back would help nobody. The command fails and `begun` stays. It says:

- that the new store is in use and where the old one is
- which unit didn't start, and that `journalctl -u` with its name says why
- that `new-store` is to be run again once that is repaired. It starts what doesn't run yet and removes `begun`.

Until then, `install` and `remove-store` refuse, and launches work as far as the units that run allow. The next start of the computer tries the units again, but only the command removes `begun`. The same holds if the old store's units can't be started again after a failure before the swap: then it says that the old store is in place.

**Why the lock is held until the swap.** The collector finds its files by their path (read). If somebody started its unit by hand between steps 4 and 7, it would go on writing into the old folder and make its next segment in the new one. With the lock it finds the store in use and takes nothing.

**Tried,** without root, on ext4 and on a filesystem in memory: two full folders with different parents change places in one call (`renameat2` with `RENAME_EXCHANGE`). Across two filesystems the call fails and changes nothing.

**Published limit:** if the filesystem can't swap, or if `store` alone is on another disk than the rest of `/var/lib/zcage`, the command refuses before it stops anything. There is no second way with two renames, because after a power cut between them there would be no store. A larger disk for everything in `/var/lib/zcage` works.

*Left out:* a link that says which store is in use. It would work on more filesystems, but everything here refuses links in the path of a store, and this would be the exception. A folder with a number for each store, and a file with the number in use: then the collector, the helper's tests and the checks would each have to read that file first.

## 4. Open launches

**Nothing is taken away from under a launch that still has to write its end.** So the collector runs until all of them are over.

1. `zcage-sockets.service` is stopped, and with it, named for itself, every `zcage-helper@<number>.socket` that is there. That takes in the socket of somebody who has left the group, and one that was started by hand while the service didn't run. Running launches keep their connection and go on. At the end the service makes the sockets again, from the group's list as it is then.
2. The command waits until no unit of a launch is left. A task has 10 minutes at most, its unit 20, and its clean-up one more. So the wait ends after **21 minutes** at the latest. It says how many are running, for whom, and until when it waits.
3. `--end-launches` ends them first, as `uninstall --end-launches` does. Each gets its outcome in the old store.
4. The helper's `recover` hands over every end that still waits in a launch's file.

| What is found then | What the command does |
| --- | --- |
| Everything is handed over | It goes on |
| A process survived its clean-up | It stops, starts the units with the old store and names the launch. Restarting the computer ends it |
| An end can't be handed over | The same, and it says why. **With `--old-store-is-broken`** it goes on |
| A launch's file is damaged | It names the file and goes on. No process and no group of this launch is there any more, and nobody will ever read an end from the file |
| A launch's file is of another version | It stops. Another version of zcage has to settle it |

**`--old-store-is-broken` is a word of the administrator's.** Otherwise one error of the disk would be enough to leave a good store behind. If its two folders are right, its records can be read and no end is waiting, the command says so and refuses the word. If the collector didn't start all the same, the answer has the reason, because a new store wouldn't help against it.

**A store that the collector can read but not write to counts as broken too.** An example is a last segment with another owner or mode, after somebody has copied a store back as root. The collector doesn't start then. So `next` opens the last segment to append, without writing, and sees that a log position is left. If not, it returns 3 and names the file, or with `broken` it makes the new store and answers `unread`. The end of the old store is known, so the new store's first record still names it.

**The answer names the word where it can help:**

- One of the two folders in `store` is missing, or has another owner or mode. The answer says first to put that right, and second how to begin a new store.
- The collector doesn't start. If the journal says that it can't read the store or write to it, the word begins a new one.
- `next` can't read the store, or can't write to it.

**Ends that the broken store couldn't take go to the new one.** They keep their session and their numbers, and the collector takes a record without asking whether it knows the session (read). So the new store has a session without its beginning, and the check shows exactly that: the numbers before it are missing. That is true, and the new store's first record says why. `result` doesn't find such a launch.

**Published limit:** a program that asked the collector directly can still be connected when it stops, for instance to end its session. The end of that session is then missing in the old store and its check says so. The command doesn't wait for that, because anybody could hold such a connection open.

## 5. What the records say

**The old store ends with a session of the collector's that has only a beginning and an end,** and the end's reason is `new_store`. The [schema](audit-schema.md) gets this value with version 1.

**The new store begins with a session of the collector's** with one new record, `store.began`:

| Member | Holds |
| --- | --- |
| `previous_store` | The old store's ID, or that it is unknown |
| `last_position`, `last_digest` | The position of the old store's last record when the new one was made, and the SHA-256 of that record's JSON as the store holds it, so that an administrator can compute it too. Unknown if the store can't be read, and not applicable if it has no record |

- **So somebody who has both can see whether anything is missing.** The old store has to have this record. After it, only the session with the reason `new_store` may follow, which is missing if the command was killed after the swap and never went on, and has no end if it was killed in the middle. Going on adds a whole one.
- These records are on disk before the swap. So no new store is ever in use without them.
- A store without `store.began` is the first one of an installation.
- `store.began` is a new type, so the version stays the same.
- **Published limit:** this is no signature. Root and the collector's user can change both stores, as today.

**The check of two stores** says which one a store follows and compares it with the old one's folder. **It is built as a function of the store's code, `follows`, and no command calls it yet.**

## 6. Evidence in an old store

**The old evidence stays readable with its keys** for the collector and root. But `zcage audit read` no longer finds it, because it looks only in the store that is in use.

**Its time goes on.** Whatever the answer on [how long evidence is kept](zb-m1-evidence.md#6-retention) is, it holds for old stores as well. An old store must not be a place where evidence lasts longer. Expiry isn't built yet, so these are rules for that part:

- **Age.** It counts from the intent, as always. The collector reads an old store once after its start, in the background, and only while it has evidence left. It remembers only names and times. If the store can't be read, the time of the evidence's own file counts.
- **The record goes into the store in use,** because the old one is closed. One record for each piece would be too much: 4 GiB of old launches would need several times the collector's own 64 MiB. So a new type, `store.evidence_expired`, says once a day at most: all evidence of this old store up to this position has expired. Then the files go. So a piece in an old store can last a day longer than the setting.
- **Expired or lost?** For an old store, the check needs the later stores too. Without them it says "gone, reason not known" and not "lost".
- The collector's unit has to be allowed to write in `old`, and only gets that with this part.
- If evidence isn't recorded at all, or is kept until somebody removes it, none of this runs.

**The switch-on of the limits doesn't wait for this. A release with a time for evidence does.**

## 7. Space

**This command is needed most when the disk is full, and a new store wants 128 MiB,** two segments that are allocated whole.

**The command works it out before it changes anything:** what is free for the collector's user, and what the old store could give back, against what the new store needs. That is 128 MiB and one more for the first records. Only sizes are read for this, so it works with a broken store as well. What is free is what the filesystem gives a user without root. **A quota isn't seen.** If the old `audit` is missing, or the collector's user can't open it, the old store counts as giving back 0, and that is an answer like any other. Otherwise such a store could never be replaced.

The old store can give back the segment that was kept ready, which is empty, and the space behind the end of the last one, except for 64 KiB for its last records. **That is between 64 and 128 MiB** if a segment is kept ready, and no byte of a record changes.

| What is there | What the command does |
| --- | --- |
| Enough is free | The new store is made beside the old one, which gives its space back at the end |
| Enough only with what the old store gives back | It gives it back right before the new one is made |
| Not enough | **It changes nothing** and says how many bytes are missing. The old store keeps its space, so whoever could launch before still can |

It looks **twice**: in step 1, so nobody waits for the launches only to hear this, and again before step 5, when the collector has stopped. If the second look finds too little, the old store starts again with everything it had.

**Published limit:** somebody else can fill the disk after the second look. If the old store has given its space back by then and the new one still can't be made, the old one starts again without a segment kept ready. It has to find that space again, and until then no launch starts.

**Tried** on ext4: a segment with 3 MB in it had 64 MiB on the disk, 3 MB after its end was given back, and 64 KiB more could be allocated behind it again.

- **The command never removes an old store to make room.** It names those that are there, with their size.
- If not even `begun` fits, the command refuses before it stops anything.
- **Published limit:** the size in `limits.json` holds for the store in use. Old ones come on top, each with up to that size and its evidence. So do the helper's small files, 4 KiB for each launch ever made, also after a store is removed.

## 8. Listing stores, and removing an old one for good

`zcage-install stores` shows the store in use and then the old ones by their names, each with its size on the disk, its records, their earliest and latest day in UTC, and the pieces of evidence that are left. These are the days of all records and not of the first and the last one, because somebody can set the clock back. The installer finds the size itself. The rest comes from the collector's program. If that can't read a store, the line says why and still has the size. **It also wants the owner and mode of a store's folders as installed, and an [uninstall's count](zb-m1-artifacts.md#the-count) doesn't:** in the list a changed one is the news, while an uninstall is the last chance to say what goes, so it counts whatever the folders allow. **One odd store never hides the others:** if it is missing, is something else or has another mount in it, its line says why its size isn't known. The list then still comes in full, and the command ends with an error code, as it does if the folder `old` can't be read to its end. `remove-store` refuses such a store. The command takes no lock, so it also works while `new-store` waits for launches. A new store that isn't in use yet isn't shown. That is the folder with the name in `begun`, as long as it has the ID in `begun` or `begun` has none yet. Every other folder of this name is shown, so after the swap the old store is there. If neither it nor the store in use is [recognised as the new one](#3-the-steps), its line says that it can hold everything recorded so far. Without an installation it refuses, because the collector's program is missing then.

`zcage-install remove-store <name>` says how many records and pieces of evidence will be gone, and from which days. Then it does it. It takes only a name from `old`, never the store in use, and needs no stop of zcage. A store that can't be read goes as well, and then it says the size and why nobody knows the rest.

1. `begun` gets the kind `remove-store` and the name.
2. The folder is renamed to `.zcage-<number>`. From here on it counts as removed.
3. It is deleted without following a link and without entering another mount. Then `begun` goes.

After a kill, the same command goes on. `install`, `new-store` and the removal of another store refuse and name it. `uninstall` deletes what was already renamed, and before that it says that this store is in none of its numbers: a part of a store can't be counted. **A store that still has its name stays then,** like all kept data: nothing of it is gone yet, and nobody asked `uninstall` for it.

If somebody has removed `old` itself after a kill, each of these commands still gets to its end. Something else in its place stops them, and the answer names it.

If the renaming fails, the store is still there as before, and the command says so. If both names are there, somebody has put a folder back in the meantime. Then the command stops and removes nothing.

- **The keys stay,** because the store in use needs them. If the old evidence had a key of its own, it stays as well.
- An administrator can copy an old store elsewhere first and check the copy there. A copy without the keys shows no command line.
- **Published limit:** deleting doesn't scrub the disk, and a backup still has everything. No record says who removed a store. The journal has a line, and a store that is named by the next one and isn't there shows that it is gone.

| Command | Old stores |
| --- | --- |
| `uninstall` | Stay with everything else that is kept, and so does the account `zcage-audit`, which owns them |
| `uninstall --remove-data` | All go. Before it stops anything it names each store with its size on the disk, as `stores` says it. Before the first thing is removed, and again at the end, it says [how many records and pieces of evidence](zb-m1-artifacts.md#the-count) there are over all stores. One that can't be read is named with its size and doesn't stop it |
| `install` over kept data | Takes `old` as it is, if owner and mode are the listed ones |

## 9. Who learns what

**The administrator, in time.** The collector writes to the log once a day when the store **or any member's part** is three quarters full, with the command. `zcage-install stores` shows the same. At the highest speed that the allowance permits, a part fills in 6 days, so the last quarter takes a day and a half. **Published limit:** nothing sends a message. Who doesn't read the log hears of it from a member.

**There is a second way,** and the message names it: a higher `audit_bytes` in `limits.json`. The store then takes longer to open and needs more memory.

| Who | When | What they are told |
| --- | --- | --- |
| Member | Their part is three quarters full | In `check`: how much is used, and that an administrator should begin a new store |
| Member | `store_part_full` | The same, with the command to pass on. Nothing about others |
| Member | While the command works | "An administrator is beginning a new audit store. Try again later." The launcher finds no socket and reads the kind in `begun`, which everybody may read |
| Member | Afterwards, `result` or `read` for an earlier launch | As for an ID that nobody used. **The help and the manual say why,** because an answer that says more would tell others' IDs apart |
| Administrator | At the end | Where the old store is, its size, how to check a copy and how to remove it. Whether the ends of launches were lost, and that allowances began empty, if that is so |

## 10. Tests

**Without root,** in made-up folders and with a made-up system, as for the installer's steps. They are built. What needs the collector's real program comes with it: the check of two stores, damaged and full stores of its own making, and what `space` counts.

- **A kill at each step,** and also at each single change to the disk. After each: `store` is one whole store with its own evidence, the old one is whole and has every byte, and `new-store` and `uninstall` both get to their end from there.
- A failed sync at each step.
- A kill after the swap, and then a store in use whose ID is missing, cut off or another one: nothing in `old` is removed, and the answer says not to delete it.
- Two members with sockets, one of them removed from the group in between, also with the service not running: nobody can ask for a launch while the store changes, and afterwards exactly the member who is left has a socket.
- A start of the computer after each kill, played with the collector's program: it takes connections, and nothing is written into the wrong store.
- Folders and records swapped for links, files and pipes at each step.
- **The collector started by hand at each step:** it finds the store in use, or works with the one in place.
- Old stores that are full, empty, damaged, of another format, without their `format` file, or without any folder.
- Allowances: a member who has used theirs up has no more after the new store than before, with a proper end and with a kill in the 10 seconds before.
- Launches that end in time, too late, never, and whose end can't be handed over.
- The old and the new store checked together, whole and with the last record taken away.
- An older program with the new kinds in `begun`, and this one with an unknown kind.
- `remove-store` with the store in use, an unknown name, a path and a link as its name.
- **Space:** enough, enough only with what the old store gives back, and one byte too little. In the last case nothing has changed, and the old store has its segment ready. Also with space that disappears between the two looks and after the second.
- **A unit that doesn't start,** each of them, after the swap and after a failure before it. `begun` is there, the unit is named, and the command goes on once it can start.

**With the collector's real program,** built as part b. `next` and `close` are also killed before each change and told that the disk is full, and a collector started on the new store gives each member what `next` answered. Not tried: a disk that is really full.

- `space` with an `audit` that is missing, and with one that its user can't open: it answers, and counts 0 for the old store.
- `next` with `broken` and the same two: it makes the new store, although there is nothing it could read or lock.
- `about` with the store in use, while the collector writes to it, and with a last record that has an earlier day than the first.

**On a real machine only:**

| Case | Why |
| --- | --- |
| `store.new`: launches, a new store, launches again | Real units, accounts and rights |
| `store.new-while-running`: with a launch in the middle, once waiting and once with `--end-launches` | The end is in the old store |
| `store.new-killed`: at each step, then once more | The units' behaviour after it |
| `store.new-disk-full` | Real allocation |
| `store.removed`, and an uninstall with and without old stores | The comparison of the machine before and after |

**These need more than is allowed today,** so they wait for a decision: root running this command at all, killing it, and a small mounted test disk. A restart of the computer isn't possible on these machines. It is played by stopping everything, as elsewhere.

## 11. Order

| Part | Content | Needs |
| --- | --- | --- |
| a | `store` and `old` in the list, the unit and the tests, without a command. A pull request of its own | The steps of the installer on main |
| b | The collector's `space`, `next`, `close` and `about`, `store.began`, the check of two stores | Version 1 of the schema, and the segments that are allocated whole |
| c | The commands' steps with a made-up system and a made-up collector. Built | a |
| d | The commands with real units, and the messages. Only then does the program offer them. The count over all stores that `uninstall` says is built with the installer's part for real machines (ZCAG-86) | b, c, the installer's part for real machines, the helper's `recover` in a unit |
| e | Evidence that expires in old stores | The answer on how long it is kept, and expiry itself |
| f | `stores` and the collector's message say when the store or a member's part is three quarters full | The count for each member on main |

**The limits can be switched on after d.** Part a should come before anything is released, and best before the first real installation on a test machine, because it moves two folders.

**Pages to change with it:** the [installer's](zb-m1-artifacts.md) table and its rules for `begun`, [users](zb-m1-users.md#10-what-a-user-sees), [evidence](zb-m1-evidence.md) with the new paths, and the [schema](audit-schema.md).
