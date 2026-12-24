# ZB-M1 traces of the condition on `runsc`

These are files that the `sandbox` workflow wrote in two runs on `main`. They are kept here because GitHub deletes the originals on 24 March 2027. The [backend decision](../../decisions/0001-linux-backend.md#what-is-shown-so-far) says what they show, and their limits.

| Run | Commit | Cases, on each CPU | Judged by |
| --- | --- | --- | --- |
| [sandbox 51487144024](https://github.com/zestfuldevelopment/zcage/actions/runs/51487144024) | `b9759505366e04f6174d30de54b53688df069b1e` | 43 of 43 passed | cage-review, on its own ([verdict](https://github.com/zestfuldevelopment/zcage/pull/40#issuecomment-8017315311)) |
| [sandbox 51487379898](https://github.com/zestfuldevelopment/zcage/actions/runs/51487379898) | `1c55ae11ba710b0d2fbc19552ef936303836a459` | 69 of 69 passed | Not covered by that verdict. See the review of [pull request 60](https://github.com/zestfuldevelopment/zcage/pull/60) |

## What is here

For each run, one folder for each artifact, one artifact for each CPU. The files have the paths that they have in the artifact, and are unchanged:

- `run.txt`: the commit, the machine and the digests of the programs.
- `cases/cases.txt`: each case, what it expected and what it saw.
- `cases/trace-*.txt`: the lines of each trace that the check kept, and the tracer's error output, which is empty. `trace.incomplete-fails` cuts a trace short on purpose, so it has an error file and no kept lines.

## What is not here

The logs of the helper, the output of the tasks, the audit records, the list of commands run as root and the list of processes during a task. The tracer's script is not copied either: in all four artifacts it is byte for byte `crates/zcage-sandbox-tests/src/trace.bt` at the commit of the run. The tracer's whole output was never uploaded.

## Digests

[`SHA256SUMS`](SHA256SUMS) has the digest of each file here. From this directory, `sha256sum -c SHA256SUMS` checks them.

These are the digests that GitHub gives for the artifacts' zip files. Each zip was downloaded and checked against its digest, and the files here were taken out of it.

| Run | Artifact | SHA-256 of the zip |
| --- | --- | --- |
| 51487144024 | `sandbox-evidence-ubuntu-24.04-1` | `0ce7df2016e89d5e3652b7e89af40ceb76d543d48181eaba9c784c946cd03ba7` |
| 51487144024 | `sandbox-evidence-ubuntu-24.04-arm-1` | `7a8cb19065363b226ce23f9341f8f73a62f6222e65f165781ac09f9ef5de0745` |
| 51487379898 | `sandbox-evidence-ubuntu-24.04-1` | `e8f2ff7ca4c9b767bff42337dafe3409683d9753a5cc3bb823cc3ce14ebba67b` |
| 51487379898 | `sandbox-evidence-ubuntu-24.04-arm-1` | `03d666ccdfaac1345bbf8c7f25b71e943827a2c05376eed91ab0f0eaec179389` |

## Limits

- The copies prove nothing beyond the runs themselves. Each file is what the code at that commit wrote about its own run.
- A digest of a zip file can be checked against GitHub only while GitHub keeps the artifact.
- The traces support results at their commits only, and see opens of files in memory only (`tmpfs`).
