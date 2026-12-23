# Changes to proof files, for SEC-GOV-004

Every commit on `main` through `8c479841dcc05017126b2059708c6081838873b3`: 30 commits, of which 27 are merged pull requests. The project owner looked over this list on 23 December 2026. The [SEC-GOV-004 record](../../verification-matrix.md#sec-gov-004-approved-proof-changes) gives the result.

Times are UTC on 22 December 2026 unless the date is given. The proof owner is the project's independent reviewer, designated at 22:40:32. **Early** marks an approval given before that. Each approval links to a cage-review comment that names the full commit it approves.

For every pull request here:

- The approval names the exact head that was merged, and was posted before the merge.
- The files merged are the ones approved. PR 27 needed a closer look, explained below table A.
- The approval comment shows no later edit, and no request for changes followed it.

## A. Proof files

The proof workflow, gate, breaks, self-tests, toolchain and dependency pins, the core and its contract. Also every other schema, format and set of negative tests used at ZB-M0. All 15 have the required approval.

| PR and approval | Commit on `main` | What changed | Approved head | Approved | Merged | Early |
| --- | --- | --- | --- | --- | --- | --- |
| [3](https://github.com/zestfuldevelopment/zcage/pull/3#issuecomment-7966491139) | [`3ef5601`](https://github.com/zestfuldevelopment/zcage/commit/3ef5601) | Proof workflow, gate, self-tests, stub core and toolchain pins | `2ec178e` | 20:27:06 | 20:48:44 | Yes |
| [2](https://github.com/zestfuldevelopment/zcage/pull/2#issuecomment-7967538345) | [`cb351c3`](https://github.com/zestfuldevelopment/zcage/commit/cb351c3) | Audit schema, its checker and the fixtures it must reject | `5cba8c4` | 21:01:21 | 21:03:05 | Yes |
| [6](https://github.com/zestfuldevelopment/zcage/pull/6#issuecomment-7968103090) | [`d3733b7`](https://github.com/zestfuldevelopment/zcage/commit/d3733b7) | Decision contract | `66d139c` | 21:19:53 | 21:36:52 | Yes |
| [7](https://github.com/zestfuldevelopment/zcage/pull/7#issuecomment-7968707314) | [`29e5b78`](https://github.com/zestfuldevelopment/zcage/commit/29e5b78) | Gate and self-tests | `a24fe08` | 21:40:05 | 21:43:09 | Yes |
| [11](https://github.com/zestfuldevelopment/zcage/pull/11#issuecomment-7969463355) | [`c8f43b2`](https://github.com/zestfuldevelopment/zcage/commit/c8f43b2) | Audit schema | `53692bd` | 22:05:55 | 22:08:00 | Yes |
| [16](https://github.com/zestfuldevelopment/zcage/pull/16#issuecomment-7969762107) | [`6d5a5f7`](https://github.com/zestfuldevelopment/zcage/commit/6d5a5f7) | Decision contract wording | `545a066` | 22:16:01 | 22:17:10 | Yes |
| [9](https://github.com/zestfuldevelopment/zcage/pull/9#issuecomment-7970416372) | [`25ef32c`](https://github.com/zestfuldevelopment/zcage/commit/25ef32c) | The core, its specifications and tests, required-proof list and breaks. Includes PR 14 | `2a3ff80` | 22:38:46 | 22:41:21 | Yes |
| [22](https://github.com/zestfuldevelopment/zcage/pull/22#issuecomment-7970984470) | [`67a9eda`](https://github.com/zestfuldevelopment/zcage/commit/67a9eda) | Tests that must not compile. Adds serde for tests | `b46ad8e` | 22:58:59 | 22:59:45 | No |
| [10](https://github.com/zestfuldevelopment/zcage/pull/10#issuecomment-7971209359) | [`6b5c127`](https://github.com/zestfuldevelopment/zcage/commit/6b5c127) | Policy loader, its format and the policies it must reject. Workspace manifest and `Cargo.lock` | `f1cb58c` | 23:07:06 | 23:08:25 | No |
| [15](https://github.com/zestfuldevelopment/zcage/pull/15#issuecomment-7970941569) | [`ebff73a`](https://github.com/zestfuldevelopment/zcage/commit/ebff73a) | Decision vectors, their runner and workflow | `1486119` | 22:57:24 | 23:11:48 | No |
| [25](https://github.com/zestfuldevelopment/zcage/pull/25#issuecomment-7971755911) | [`9c395ae`](https://github.com/zestfuldevelopment/zcage/commit/9c395ae) | Request decoder, its format and the requests it must refuse. Workspace manifest and `Cargo.lock` | `335a325` | 23:26:57 | 23:28:40 | No |
| [26](https://github.com/zestfuldevelopment/zcage/pull/26#issuecomment-7972081732) | [`f37b95f`](https://github.com/zestfuldevelopment/zcage/commit/f37b95f) | Proof and audit workflows, gate rules, self-tests and two breaks | `c5e5d21` | 23:38:53 | 23:40:26 | No |
| [24](https://github.com/zestfuldevelopment/zcage/pull/24#issuecomment-7972174817) | [`8a23bc5`](https://github.com/zestfuldevelopment/zcage/commit/8a23bc5) | The remaining rights combinations, and native run records | `9124ff2` | 23:42:16 | 23:46:40 | No |
| [27](https://github.com/zestfuldevelopment/zcage/pull/27#issuecomment-7972349080) | [`957f2f3`](https://github.com/zestfuldevelopment/zcage/commit/957f2f3) | One gate unit test now runs on Unix hosts only. Standalone workflow | `08a82de` | 23:48:53 | 23:50:48 | No |
| [29](https://github.com/zestfuldevelopment/zcage/pull/29#issuecomment-7973103837) | [`8c47984`](https://github.com/zestfuldevelopment/zcage/commit/8c47984) | The missing breaks for the checks in `judge` | `46d80a6` | 23 Dec 00:17:05 | 23 Dec 00:17:55 | No |

[PR 14](https://github.com/zestfuldevelopment/zcage/pull/14#issuecomment-7969793293) added the gate target and breaks for the core. It was merged into PR 9's branch and not into `main`. It was approved early, at `65a4e19`, and is inside PR 9's approved head.

PR 26 changed `ci/gate/src/check.rs` after PR 27 branched, so that file is not identical in PR 27's approved head and on `main`. The lines PR 27 itself adds and removes are identical in both. Merging its approved head into the previous commit on `main` again gives exactly the tree that landed.

## B. Requirement text

`docs/requirements.md` and `docs/verification-matrix.md`. **The first two commits have no approval.** They were pushed before the project used pull requests. The project owner decided on 23 December 2026 that "specifications" in [SEC-GOV-004](../../requirements.md#sec-gov-004) does not include this text, so the check does not need an approval for them.

| PR and approval | Commit on `main` | What changed | Approved head | Approved | Merged | Early |
| --- | --- | --- | --- | --- | --- | --- |
| None | [`eeea48b`](https://github.com/zestfuldevelopment/zcage/commit/eeea48b) | First version of both files | **No approval** |  |  |  |
| None | [`17dab8e`](https://github.com/zestfuldevelopment/zcage/commit/17dab8e) | Platform targets, in both files | **No approval** |  |  |  |
| [5](https://github.com/zestfuldevelopment/zcage/pull/5#issuecomment-7968811533) | [`5dd6e2c`](https://github.com/zestfuldevelopment/zcage/commit/5dd6e2c) | Both files | `a4b2dc4` | 21:43:41 | 21:59:28 | Yes |
| [12](https://github.com/zestfuldevelopment/zcage/pull/12#issuecomment-7969742748) | [`6c01dcb`](https://github.com/zestfuldevelopment/zcage/commit/6c01dcb) | Both files | `d78e5b3` | 22:15:21 | 22:20:45 | Yes |
| [18](https://github.com/zestfuldevelopment/zcage/pull/18#issuecomment-7969949630) | [`d190a00`](https://github.com/zestfuldevelopment/zcage/commit/d190a00) | Both files | `696d251` | 22:22:30 | 22:26:09 | Yes |
| [19](https://github.com/zestfuldevelopment/zcage/pull/19#issuecomment-7970336753) | [`5cce9c0`](https://github.com/zestfuldevelopment/zcage/commit/5cce9c0) | Both files | `e14a0c6` | 22:36:07 | 22:46:32 | Yes |
| [20](https://github.com/zestfuldevelopment/zcage/pull/20#issuecomment-7971134695) | [`0151177`](https://github.com/zestfuldevelopment/zcage/commit/0151177) | Both files | `f043b83` | 23:04:25 | 23:17:05 | No |

The pull request that adds this list also changes both files. It is later than the last commit covered here.

## C. Neither

| PR and approval | Commit on `main` | What changed | Approved head | Approved | Merged | Early |
| --- | --- | --- | --- | --- | --- | --- |
| None | [`8e57267`](https://github.com/zestfuldevelopment/zcage/commit/8e57267) | Licence | None |  |  |  |
| [1](https://github.com/zestfuldevelopment/zcage/pull/1#issuecomment-7966234339) | [`b406436`](https://github.com/zestfuldevelopment/zcage/commit/b406436) | Threat model | `7cd059d` | 20:18:41 | 20:19:11 | Yes |
| [4](https://github.com/zestfuldevelopment/zcage/pull/4#issuecomment-7967862367) | [`5a9aff9`](https://github.com/zestfuldevelopment/zcage/commit/5a9aff9) | Backend decision | `bcba885` | 21:11:53 | 21:12:36 | Yes |
| [8](https://github.com/zestfuldevelopment/zcage/pull/8#issuecomment-7969026039) | [`6164149`](https://github.com/zestfuldevelopment/zcage/commit/6164149) | Audit workflow | `ab2f486` | 21:50:59 | 21:51:33 | Yes |
| [13](https://github.com/zestfuldevelopment/zcage/pull/13#issuecomment-7969749003) | [`ef3967c`](https://github.com/zestfuldevelopment/zcage/commit/ef3967c) | Threat model and backend decision | `9576219` | 22:15:34 | 22:20:55 | Yes |
| [21](https://github.com/zestfuldevelopment/zcage/pull/21#issuecomment-7971551342) | [`49ff731`](https://github.com/zestfuldevelopment/zcage/commit/49ff731) | `standalone.toml` | `4ac5a92` | 23:19:26 | 23:21:25 | No |
| [23](https://github.com/zestfuldevelopment/zcage/pull/23#issuecomment-7971632660) | [`89db6b4`](https://github.com/zestfuldevelopment/zcage/commit/89db6b4) | Backend decision | `bc2c170` | 23:22:26 | 23:23:29 | No |
| [17](https://github.com/zestfuldevelopment/zcage/pull/17#issuecomment-7971157537) | [`9a9a8b7`](https://github.com/zestfuldevelopment/zcage/commit/9a9a8b7) | gVisor trial plan | `249b4cf` | 23:05:15 | 23:45:39 | No |

## Limits

- Approvals are comments from the login that the authors and the reviewer share, so GitHub does not show who wrote them. The reviewer is independent by role only.
- A comment can be edited or deleted later.
- Nothing technically prevents an unreviewed merge until GitHub enforces the approval.
