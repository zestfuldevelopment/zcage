# zcage-authorize

The only road from a request to a launch order.

```rust
pub fn authorize(store: &Store, inputs: &[&str]) -> Result<LaunchOrder, Refusal>
```

It loads the policy, opens each named directory, asks [`zcage-policy`](../zcage-policy/README.md) about each, commits each grant and returns the order. The order holds every input the profile requires, or does not exist. A denied optional input is left out and listed. An order never holds no input. It is the first piece of the [ZB-M1 plan](../../docs/design/zb-m1-plan.md#5-where-the-core-sits). No program calls it yet, so it protects nothing yet. It is not covered by the proof.

**What its tests show.** These relate to SEC-AUTH-005, SEC-POL-001 and SEC-PLAT-004. All three stay pending for the launcher.

- Code outside the crate cannot build, copy, deserialize or change a `LaunchOrder`, or make one from a grant. The compile tests are in [`src/seal.rs`](src/seal.rs).
- A denying policy, a rejected one, an expired grant and a directory the host cannot identify give no order.
- With `read` removed from one of two inputs, the order holds the other only. That it cannot be reached from a running workload is not shown.
- The order holds each open directory that was checked. Replacing the path afterwards does not change it.
- A grant for another request, or decided before the state changed, is not stored.

**What it does not do.**

- **The caller chooses the store.** `authorize` takes the policy and the directories as arguments, because the owner's stores are not built. So an order is no boundary against the calling program.
- **It enforces nothing.** Whatever acts on an order must check its expiry again, at the time it acts.
- **Nothing is recorded.** A refusal carries the core's reason, but no audit record is written.
- **Directories to `read` only.** Narrowing by the caller or a repository file is later work.
- **A directory is identified by its device and inode.** If the owner's directory is deleted, a new one can receive the same inode and pass.
- **The clock is trusted.** A clock that went backwards between runs is not noticed ([GAP-14](../../docs/threat-model.md#gap-14)).
- **Linux only.** Other hosts build it and refuse to launch.

Check the compile tests' error codes from the repository root:

```sh
RUSTC_BOOTSTRAP=1 cargo test --locked --doc -p zcage-authorize
```
