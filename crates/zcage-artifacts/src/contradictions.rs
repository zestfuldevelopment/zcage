//! A list that contradicts itself does not compile (SEC-GOV-005). Each example breaks
//! one rule of the sound list below, and `tests/list.rs` checks that it breaks this one.
//!
//! The sound one compiles:
//!
//! ```
//! use zcage_artifacts::example::SOUND;
//! const _: () = SOUND.check();
//! ```
//!
//! A publisher without an https address:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { publishers: &[Publisher { from: "http://example.org/", ..FROM }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A publisher is there twice:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { publishers: &[FROM, FROM], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A name has two minimums:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { minimum: &[("thing", "v1"), ("thing", "v2")], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A name without an accepted version:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! Two accepted versions of one name for one CPU:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { version: "v4", ..ARM64 }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! The two CPUs accept different versions:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, Artifact { version: "v2.11", ..X86_64 }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An artifact without a minimum:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { name: "other", ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A version that can't be compared with its minimum:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[Artifact { version: "w2.10", ..ARM64 }, Artifact { version: "w2.10", ..X86_64 }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A publisher that is not on the list:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[Artifact { publisher: "somebody", ..ARM64 }, Artifact { publisher: "somebody", ..X86_64 }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An archive from another place than its publisher's:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { from: "https://example.com/thing", ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An archive without a SHA-256:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { sha256: "abc", ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An artifact without files:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { files: &[], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A path that leaves the artifact's folder:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { files: &[("../run", C, "run")], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A file without a SHA-256:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { files: &[("run", "abc", "run")], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A path is there twice:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { files: &[("run", C, "run"), ("run", C, "run")], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A version is there twice for one CPU:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, GONE, GONE], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An accepted file that was withdrawn:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { files: &[("run", B, "run")], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! A path that leaves the archive:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { files: &[("run", C, "../run")], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An archive whose name is no file name:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[Archive { name: "a/thing", ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
//!
//! An archive is there twice:
//!
//! ```compile_fail,E0080
//! use zcage_artifacts::{example::*, *};
//! const WRONG: List = List { artifacts: &[ARM64, X86_64, Artifact { archives: &[OLD, Archive { files: &[("more", C, "run")], ..OLD }], ..GONE }], ..SOUND };
//! const _: () = WRONG.check();
//! ```
