# ZB-M0 run records

These are the records that GitHub Actions wrote for `main` at `8c479841dcc05017126b2059708c6081838873b3`, the ZB-M0 milestone commit. They are kept here because GitHub deletes the originals on 23 March 2027. The [verification matrix](../../verification-matrix.md#recorded-results) says what they show.

Each file is the `record.json` or `evidence.json` of one artifact, unchanged and named after that artifact. They support results at that commit only.

| Workflow run | What it ran | Result |
| --- | --- | --- |
| [proof 51206634810](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634810) | The proof gate: proof, deliberate breaks and self-tests | Success |
| [audit 51206634726](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634726) | The audit schema checker on three hosts | Success |
| [native 51206634681](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634681) | Workspace tests and decision vectors on four hosts | Success |
| [standalone 51206634702](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634702) | Anonymous clone, build and tests on four hosts | Success for the build. Its demonstration and baseline stages are Blocked, because zcage has no program to run yet |

## Digests

The first digest is of the file here. The second is the one GitHub gives for the artifact's zip file. Each zip was downloaded and checked against that digest, and the file here was compared with the one inside.

| File | SHA-256 of the file | SHA-256 of the artifact |
| --- | --- | --- |
| [audit-evidence-macos-15-1](audit-evidence-macos-15-1.json) | `04c508b0349b2369329cd58412c2a62a419a00494006c644c3f775571546dd43` | `3895f14475fe0247d1edafe6fe7bec679683ccc82b642ac2a94d91a0f32dd841` |
| [audit-evidence-ubuntu-24.04-1](audit-evidence-ubuntu-24.04-1.json) | `bba198ab0330f494f9a6b58e8e2ee6b57bf56ed0642bdaf3d66ae709fc75dd1a` | `a4e375bc10b301869da511c63d1ae68d1cc2668e21dd4fb13669b0922c833f61` |
| [audit-evidence-windows-2025-1](audit-evidence-windows-2025-1.json) | `cab0de62732400a6a039d8ad2468d4e742f7aaaaa5addb8e388c149904b68915` | `c51e69bfe86a3d559f305915d46c6e62359ef48006fcf3ee02926a10b35d14e1` |
| [proof-evidence-1](proof-evidence-1.json) | `8f82ef4ca3073e5e0e05c2865dd93f0dcdda3d79d28fac74388a53213168c3cc` | `c542bdc62857149a5466584d91e8509a7184502414fb640b4f53c3b4bc274608` |
| [record-native-macos-15-1](record-native-macos-15-1.json) | `998af3819c998c4f0c3127b91799680deb5ad09dacfeaa8c441210bcbce2d804` | `2de57490756bb42e942d931ce3ab82e53a0b8da822cc271e0a0fc1eec7d1b2bd` |
| [record-native-ubuntu-24.04-1](record-native-ubuntu-24.04-1.json) | `8729d10fa94abb34afc8ad70aa36623a3f55a60e791c88b161db054dc4d84895` | `a666e566c61ce6e6c622ada7bd3116ac494b05d5470cb101af1674f75a295555` |
| [record-native-ubuntu-24.04-arm-1](record-native-ubuntu-24.04-arm-1.json) | `408b1e545e55b7dd6c0d4fbfb5691ea8a6b70c865b7efdd3755859a69203ab74` | `04138f7655c3fc4c1c6f20a1fd42e3584833b75fed479c99208e0cf2df74f519` |
| [record-native-windows-2025-1](record-native-windows-2025-1.json) | `4cdfb2cab7430391101b38e0a82919e4d777fd9818407c707ed8f78a8b4467c3` | `61966e304eb6e22759a05fe210153cb8f0b51cea4f65f4ac113341cbd63d4734` |
| [standalone-linux-arm64](standalone-linux-arm64.json) | `34e514794f5d6067488eb8112f11924b923676ff7797ad6818855c9b33f59e56` | `7ddda32d8f7f5b6253aee8bbc0608e15c043c8be4470aacfa6f95ae9753060e5` |
| [standalone-linux-x86_64](standalone-linux-x86_64.json) | `c563980e06ff8bb38ff458c74b1bea3c2c973fba72a2681098f0ab67cbd02ad5` | `517858da3ce28fae3ad5f2a5224ad4a5fcdf4ac44f5c2085edc35dea700e77c2` |
| [standalone-macos-arm64](standalone-macos-arm64.json) | `707d540bc26bedfef0a08918362ee013a8907c366d95ea7e9ecb4da5121d707a` | `27766bdd29004e983a9b9379b39dce57fe4d89935202a389b9bb0f5ec31d75ad` |
| [standalone-windows-x86_64](standalone-windows-x86_64.json) | `0fb32be1c78b5396de19f726789b7947209ee3cc39982163fa7ebfce09bd9ee5` | `df52f6e09a43ab1e1a06411887acbc7cd1af97402a0304fc0528a9008253b983` |

From this directory, `sha256sum *.json` prints the first column.

## Formats

The records do not share one format.

| Files | Format | Described in |
| --- | --- | --- |
| `proof-evidence-*`, `audit-evidence-*` | `zcage-evidence/1` | [`ci/README.md`](../../../ci/README.md#evidence) |
| `record-native-*` | `zcage.ci-record/v1` | [Decision vectors](../../../fixtures/decision-vectors/README.md#run-record) |
| `standalone-*` | `standalone-ci/2` | The comments at the top of [`standalone.yml`](../../../.github/workflows/standalone.yml) |

## Limits

- Each run wrote its own record, so a record is only as good as the reviewed workflow and tools at that commit.
- The verifier's own output and the audit checker's full output were in the artifacts. They are not kept here.
