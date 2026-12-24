# zcage-authorize

The only road from a request to a launch order.

```rust
pub fn authorize(store: &Store, inputs: &[&str]) -> Result<LaunchOrder, Refusal>
```

`authorize_as` takes everything that a caller can ask for, and also returns the report on which value of each setting applies. `report` gives that without any input.

It loads the policy, opens each named directory, asks [`zcage-policy`](../zcage-policy/README.md) about each, commits each grant and returns the order. It is the first piece of the [ZB-M1 plan](../../docs/design/zb-m1-plan.md#5-where-the-core-sits). Only `zcage settings` calls it, which starts nothing. So it protects nothing yet. It is not covered by the proof.

- The order holds every input the profile requires, or does not exist. An optional input that is not granted is left out. An order never holds no input.
- An input granted only some of the rights the profile needs counts as denied. Nothing is asked for to pass on.
- The clock is read for each decision, and again before the order is made, when no grant in it may have expired. The order gives the earliest expiry.
- The order and the refusal carry every decision, with what the core was given and answered, so that an audit record can be written.

**The store is the weak spot.** A `Store` says what the owner allows. `Store::load` reads it from the owner's folder, and nobody can name another place. [The design](../../docs/design/zb-m1-stores.md) says what is checked. The other constructors are for tests, behind the `fixtures` feature, which is off by default. A release build with it does not compile. Any code built with the feature can write a wide policy and get a valid order.

**What its tests show.** These relate to SEC-AUTH-005, SEC-POL-001, SEC-POL-004, SEC-CFG-002 and SEC-PLAT-004. All stay pending for the launcher.

- Code outside the crate cannot build, copy, deserialize or change a `LaunchOrder`, make one from a grant, or write a `Store`. The compile tests are in [`src/seal.rs`](src/seal.rs).
- A denying policy, a rejected one, an expired grant, no usable time and a directory the host cannot identify give no order.
- With `read` removed from one of two inputs, the order holds the other only. That it cannot be reached from a running workload is not shown.
- The order holds each open directory that was checked. Replacing the path afterwards does not change it.
- A grant for another request, or decided before the state changed, is not stored.
- A store that others can write, that lies behind a link, that has a second name, that is no regular file or that changes while it is read is refused. So is one in an unknown format or one that cannot be read, also with a good older copy beside it. No byte of the owner's folder changes.
- An input that is one of zcage's folders, lies in one, contains one, or contains another resource of the store is refused.
- A folder that was deleted and made again is not taken for the chosen one.
- Each limit of the order is the smallest that the profile, the owner's settings, a repository file and the caller give, and the report names its source and every value without effect. `messages` comes from the first source that has it.
- A profile that the owner did not choose is refused, also one that allows nothing more.
- A repository file is opened only after its input's grant was committed. It can lower limits and leave out inputs. One with any fault refuses the launch, and no message or report shows its text.

**What it does not do.**

- **It does not look into an input.** If somebody moved another resource into it, only a walk can see that. Whoever walks an input must ask `Input::others` about each folder, as `zcage-launcher` does.
- **A directory handle confines nothing.** `..` and links under it lead outside. Whoever walks it must stay beneath it.
- **It enforces nothing.** Whatever acts on an order must check its expiry again, and refuse a right it cannot enforce.
- **Nothing is recorded.** No audit record is written.
- **A directory is identified by its device, its inode and the second in which it was made.** One that is deleted and made again within that second passes. So does any other with the same device and inode on a filesystem that does not know the time.
- **Only an owner who is another user shows the check of the owner.** The tests cannot make a file of another user without root, so they pretend that the program's user is another one.
- **The clock is trusted.** A clock that went backwards between runs is not noticed ([GAP-14](../../docs/threat-model.md#gap-14)).
- **Linux only.** Other hosts build it and refuse to launch.

Check the compile tests' error codes from the repository root:

```sh
RUSTC_BOOTSTRAP=1 cargo test --locked --doc -p zcage-authorize
```
