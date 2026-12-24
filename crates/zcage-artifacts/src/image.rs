//! **A proof file:** every change needs the proof owner's approval (SEC-GOV-004).
//!
//! What the root image `preview-1` is made of: packages of Ubuntu 24.04 with its security
//! updates, as they were on 24 December 2026.
//!
//! It has data only, like `list.rs`, which names the rest. Each line of a package is a
//! file of the image: its path there, its SHA-256 and its path in the package. Where the
//! two paths differ, others have a link, and the image has a copy.

use crate::Archive;

pub const PREVIEW_1_FOLDERS: &[&str] = &["dev", "in", "proc", "sys", "tmp"];

pub const PREVIEW_1_ARM64: &[Archive] = &[
    Archive {
        name: "bash",
        version: "5.2.21-2ubuntu4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/b/bash/bash_5.2.21-2ubuntu4_arm64.deb",
        sha256: "1cb8aa182b8124a5304b5d5cf24300e295c9f6ff22a2565fcecae686c0492f09",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/bash", "af955ef55333c8fc9c5aa50df91ad1a629d9a79a9afa125cd5e9629585f78015", "usr/bin/bash"),
        ],
    },
    Archive {
        name: "coreutils",
        version: "9.4-3ubuntu6.3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/c/coreutils/coreutils_9.4-3ubuntu6.3_arm64.deb",
        sha256: "1a0b163febf032934ecc3c7a71769c90a9b68cdbdd8c3afa7f3ef985b4c962da",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/base64", "87ab58037f65de5dd1e586baf1b8ddbe29dbfc184c520d1f176bddaa43190184", "usr/bin/base64"),
            ("usr/bin/basename", "3121c5d58bd2b0d3bbed06b497aa2f528f6ac0ad5b3c61a440715ec147780adf", "usr/bin/basename"),
            ("usr/bin/cat", "d781e83def092309b927149dbf8449d10c491c663231a116cec1eecc903264eb", "usr/bin/cat"),
            ("usr/bin/chmod", "cc2ff09648706f1a3f0f4e2344e5c318748b704a735c86686ebdbb12ec5dc277", "usr/bin/chmod"),
            ("usr/bin/comm", "9ee140cc31ef458f38ba8015d7bd20377c2f0bf2a9d76eea12d6be35830b7183", "usr/bin/comm"),
            ("usr/bin/cp", "fd8f21d72f0dc509f8585ef1750d4de56640d8e82fb0030802dab20828f0b3fe", "usr/bin/cp"),
            ("usr/bin/csplit", "96d0d26c31d25a0d4eb1750bdae0205116b5c7a0115effe9c78c6ee37534ddbf", "usr/bin/csplit"),
            ("usr/bin/cut", "4037c5c24f5cc794653edb5ffb067014c72b706dd1ddf80f581ab51a25b21323", "usr/bin/cut"),
            ("usr/bin/date", "b6e8d0068b369013f18be0bb5fe0e8a28c9077a53fd114bf7fae0438ab81261a", "usr/bin/date"),
            ("usr/bin/dd", "c15f999532da0bfaa22cdb3e6ec361bcfcfc3a07608a24d074bdac639a8c9374", "usr/bin/dd"),
            ("usr/bin/df", "57ef9a6cb23031eb0ec1400af1393b23a1a314593f032c43125110624546b5bd", "usr/bin/df"),
            ("usr/bin/dirname", "9cde0ccab6ad7bda20bb562fb83cccd378d68d4f7fd1bb83fefff56efcf3e3d7", "usr/bin/dirname"),
            ("usr/bin/du", "3880bfb27734a458bb67872cfd7ced31b41928e78671373520a7474328b43ec0", "usr/bin/du"),
            ("usr/bin/echo", "a54dbac70bf94d2d3163aee0a43aadeb96c15b29713c1443a0514326660dd205", "usr/bin/echo"),
            ("usr/bin/env", "d38fa7db8452a564868961fd5e9a0aa787095676b0fd6e497b766ac40ec65c8b", "usr/bin/env"),
            ("usr/bin/expr", "c2c0052b3ba7f6928a96d2e1743a1adc7da44ccd8c1b24bf122a0fbb4d069308", "usr/bin/expr"),
            ("usr/bin/false", "9082861f13e3e176b0b43839a36bc80b454393858e4f5ed24f3a7e51d9c255b7", "usr/bin/false"),
            ("usr/bin/fold", "5b34d282188c3cf0635e0e5914b048f35588d6f3a3924cb66b7332eb402dc84a", "usr/bin/fold"),
            ("usr/bin/head", "0684f563fa5972986eb7ce9dd3af9948ace350e7d1630a0c9d69d27c8e8a042e", "usr/bin/head"),
            ("usr/bin/id", "aa7f875861c8e64c4fd6a0b4832ad8ca2a5cda90f4148cbba4e9dc2d2234b9da", "usr/bin/id"),
            ("usr/bin/join", "09f059fe07c45725cad4fc0dda8833dae1f12aee17fd4bdc46baf311a6bf1f2d", "usr/bin/join"),
            ("usr/bin/ln", "3ebecec09cbbe1edcf8c36850995c8ab23f761a4745197cf56f625a29db4ebd1", "usr/bin/ln"),
            ("usr/bin/ls", "fd9344759be2490eb7f1053ac1bb52924bc54695c420a973b9875bb60863d427", "usr/bin/ls"),
            ("usr/bin/md5sum", "d9df4abbdc029ddfbc758e2c8f9aab1513e6e5901aaf04e9cccb18d1b5d2ef7d", "usr/bin/md5sum"),
            ("usr/bin/mkdir", "c6b74da2a9ed761863676979dacb866171bad41ec129ef4c78719818691f2971", "usr/bin/mkdir"),
            ("usr/bin/mktemp", "6ce8c9ba6a27500baed441615abce2674612c1bf0991f7274291d2c8d5122b73", "usr/bin/mktemp"),
            ("usr/bin/mv", "f0dcd30bdbee2065bd4a9149eb9de767c78eba023c94482b5a2d586128aeab23", "usr/bin/mv"),
            ("usr/bin/nice", "7e567eba797de909a48f94f8562f019c6c5ba4e0a00831201e0d821fc89b97bc", "usr/bin/nice"),
            ("usr/bin/nl", "5ae122dc92825e0e23e4c4b0e532aece40d59b761019507fbbe524c2971c6e0c", "usr/bin/nl"),
            ("usr/bin/nproc", "edf7f6b0e9bfc3ed9c4eb4877994c56c385aa0a5bf155771a8e55ca38f197016", "usr/bin/nproc"),
            ("usr/bin/od", "c103e7f653d6b968b2538584d61b1084b9942c9d93d4b65b4d9525b5bd6bec1d", "usr/bin/od"),
            ("usr/bin/paste", "d27a174e91016d0a091edcc2f134bbe3e82a729452e7e45e2faceec2d3e9fea1", "usr/bin/paste"),
            ("usr/bin/printenv", "5ecb128501e3b647394e9fbf150fa6ff7e183af37bef713e8e474530036404c0", "usr/bin/printenv"),
            ("usr/bin/printf", "6979d9268494252778e0a6c2cee7dc553c6f2972e3e0e8f9b430a1db2c44439f", "usr/bin/printf"),
            ("usr/bin/pwd", "467c8185c9a12c326b567fd0ece4ddba26a39e22d3a663e0c3df9eee481c77f2", "usr/bin/pwd"),
            ("usr/bin/readlink", "ca85270bfc923c930577f93d5123ce9d09193df7d8ed040c80b5ab8ff99d2fc5", "usr/bin/readlink"),
            ("usr/bin/realpath", "3e544caaf21b36684807b1cdc49e3eb05944deffbcbc09d436061b0ebbdd6285", "usr/bin/realpath"),
            ("usr/bin/rm", "65d7b44db9c8f2efb2e0fa8995593838ae35eaa32afe82dc1b389b6cf36e0d82", "usr/bin/rm"),
            ("usr/bin/rmdir", "c4814494f65124b38f83766ec98214c74591fb0e54234200afca58c858eee21b", "usr/bin/rmdir"),
            ("usr/bin/seq", "099ad288ae027b13d11c4f50c7c306f63f1e903b5a6362227919174315e7098b", "usr/bin/seq"),
            ("usr/bin/sha256sum", "a077f232a92c082920430659ec57b49a388b3564c4f4f512698d9cbd6e7512a9", "usr/bin/sha256sum"),
            ("usr/bin/sleep", "5b814cc93d7f2110d40c936f5f86a6135de783ae2a28afe25eabac4ecc25bf10", "usr/bin/sleep"),
            ("usr/bin/sort", "b3ce36cee55096f27e272a99cf77e38e13ce3dc3a2a6410282e400948aa16e55", "usr/bin/sort"),
            ("usr/bin/split", "f965269c115f831bd76e36b4c581b1d1a10bc6a7b8ab0dc6270ff3ba175d3264", "usr/bin/split"),
            ("usr/bin/stat", "cb620f40df0a87f49ffa0b2e3f587f26a0f7040c42d2e4955a32952196389ae1", "usr/bin/stat"),
            ("usr/bin/sync", "99ab089c0f9b548e033e5ebb29279dc48e5c8d0d6b643e29236a5964ab8aa248", "usr/bin/sync"),
            ("usr/bin/tac", "c49c7aee3bc4ad311ec36ab5d23331a1bbb40cf9ceb07b2ef92b7c9f4cf34188", "usr/bin/tac"),
            ("usr/bin/tail", "55411ac808c8057508665c5760e444b3a0f46105ad652d1bfe0d37799e5f4e1c", "usr/bin/tail"),
            ("usr/bin/tee", "8183a4fb9cfb3d2b4ff6db44ca1ae771e3d1aa9f7886fc14cb4bc4debb23763f", "usr/bin/tee"),
            ("usr/bin/test", "ddd36aa26acb90592c58bbeeb9d1917cdd8594ddb84978261f7c57b5fe82ffbc", "usr/bin/test"),
            ("usr/bin/timeout", "e9019c0a2fc634096cc1237f68b015fa8eb72f80cfc7d3fe69a1a4e2d9a24980", "usr/bin/timeout"),
            ("usr/bin/touch", "b0c84980c81f208e7f7763782c6ad79f2b7734365add539b956c44a6fdba2ad3", "usr/bin/touch"),
            ("usr/bin/tr", "8921ec5afe3898e9f1dbe2e0f568d36de759332547aa28874ddd03ff3954e92e", "usr/bin/tr"),
            ("usr/bin/true", "a82c1b5fd392d72148d53992a860224ff3753cb2dc8909e9bdd1620e54ee1b88", "usr/bin/true"),
            ("usr/bin/truncate", "651b678b45f37af6f2ec5fedfae69daffbe871367d02dc51bd5d9cde734875f6", "usr/bin/truncate"),
            ("usr/bin/uname", "3546dcb97c9bf54b891d85c64fb876584e2cb9b589c6efcab4a45f3b0a8994ac", "usr/bin/uname"),
            ("usr/bin/uniq", "cf9d72682ee0d95b7952f9a84451dfc79376cd7ed007f384e902f87d2888d7f4", "usr/bin/uniq"),
            ("usr/bin/wc", "6563a48d60c202eeca372277d01f6a6b1947503471548a2c96b85f13132179a0", "usr/bin/wc"),
            ("usr/bin/yes", "8d3b19c0753868a021af892e58300b0da40d40152111770f7f04cc35e1b6b1ff", "usr/bin/yes"),
        ],
    },
    Archive {
        name: "dash",
        version: "0.5.12-6ubuntu5",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/d/dash/dash_0.5.12-6ubuntu5_arm64.deb",
        sha256: "ff6f0bbd178f02160f3b1de49650b2d9686aace1ac7bf14f85201f8502f1df20",
        #[rustfmt::skip]
        files: &[
            ("bin/sh", "c883d9c27228339580994a1d0ea960645368c7d1b960a712bd0c655860c2d0d7", "usr/bin/dash"),
            ("usr/bin/dash", "c883d9c27228339580994a1d0ea960645368c7d1b960a712bd0c655860c2d0d7", "usr/bin/dash"),
            ("usr/bin/sh", "c883d9c27228339580994a1d0ea960645368c7d1b960a712bd0c655860c2d0d7", "usr/bin/dash"),
        ],
    },
    Archive {
        name: "diffutils",
        version: "1:3.10-1ubuntu0.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/d/diffutils/diffutils_3.10-1ubuntu0.1_arm64.deb",
        sha256: "ff3729fe2ae35a0861566a11255cc5d7e2fd2e4a6e2dd0d389507307d084614d",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/cmp", "58f9f2038d6eb030a70357c2e67ad9b048af0ca09eca754a5a70990e3e79b41f", "usr/bin/cmp"),
            ("usr/bin/diff", "b625bd93c2e95289175b29fcf1b740794dce60e1472057e502d08501145ebbfc", "usr/bin/diff"),
        ],
    },
    Archive {
        name: "findutils",
        version: "4.9.0-5build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/f/findutils/findutils_4.9.0-5build1_arm64.deb",
        sha256: "260f15b1da771ce33c9179970aab3fbc0104620628d1826b8b9de19ea4483fe4",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/find", "1ee9e96c55e9d3551cebb991882087c5b21d18c4b4ead73203ca84ab54940ce1", "usr/bin/find"),
            ("usr/bin/xargs", "e4d376e8f56a26f8e968566585c6cdbf593e5c77d271b5a16d85d449e57d5993", "usr/bin/xargs"),
        ],
    },
    Archive {
        name: "grep",
        version: "3.11-4build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/grep/grep_3.11-4build1_arm64.deb",
        sha256: "275938cc6b1e4ab16f803bcc62961ee88312298d9d36b5b1e7a3590d795e3921",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/egrep", "10caa507f39367738ca977a5f2014406159064b072dbade0c0c23a40597f66da", "usr/bin/egrep"),
            ("usr/bin/fgrep", "f1bdb63da98989d55e56cef651139f70448d4c8f6ea40bb02610be439e29bf0c", "usr/bin/fgrep"),
            ("usr/bin/grep", "fb7efa5f6b958b44258b08ab860b086aaa0446b8b50564b3d43367b2ba4ed407", "usr/bin/grep"),
        ],
    },
    Archive {
        name: "gzip",
        version: "1.12-1ubuntu3.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/gzip/gzip_1.12-1ubuntu3.2_arm64.deb",
        sha256: "2b9d72b48c5fb2bf266295a87a73cf69646b34f24f0249c04d051ee765a6b72b",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/gunzip", "55c2f67ca4c3cca0ebac659f0075461dd671ec4937ecd6c71123bb49ed322ebd", "usr/bin/gunzip"),
            ("usr/bin/gzip", "1c1a57a660e7b675923730961f496e6429767e416913cb97258816a650d67eca", "usr/bin/gzip"),
            ("usr/bin/zcat", "f0b4d86b6a10064b7f2f41a452ab5437f61d4f17d8b1ab3488f3f345519f4f8d", "usr/bin/zcat"),
        ],
    },
    Archive {
        name: "jq",
        version: "1.7.1-3ubuntu0.24.04.4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/j/jq/jq_1.7.1-3ubuntu0.24.04.4_arm64.deb",
        sha256: "b0c0b1e73b99de3af227025e449beffa4f6b7f1db1131ed33e39005d671c1fb9",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/jq", "4465f399667ff8919e9eecf0635613365db650781dbd22fdfd828fbeb1e3da11", "usr/bin/jq"),
        ],
    },
    Archive {
        name: "less",
        version: "590-2ubuntu2.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/l/less/less_590-2ubuntu2.1_arm64.deb",
        sha256: "8afcfde098723965c4a11981ce09551d0e2da0733db4631415e3aa876ffa858c",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/less", "039b19ff05ac123d77b7056664d72a40c5d0ace9b2faac4368146019b03b2c11", "usr/bin/less"),
        ],
    },
    Archive {
        name: "libacl1",
        version: "2.3.2-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/a/acl/libacl1_2.3.2-1build1_arm64.deb",
        sha256: "9085ce0c1a9ff8da0ffdbfa3aaf34c2f7504c46ba17198d3a6b9c968398ce495",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libacl.so.1", "a666c735fee97b39a6cc03c3beeae1773f6a80794b8d07a7f94f495433ef40f6", "usr/lib/aarch64-linux-gnu/libacl.so.1.1.2302"),
        ],
    },
    Archive {
        name: "libattr1",
        version: "1:2.5.2-1ubuntu0.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/a/attr/libattr1_2.5.2-1ubuntu0.1_arm64.deb",
        sha256: "750d0f25a7e4cfbcb16efffb9ef83c099b8af75db38f77675dd8d0ad88db5ec0",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libattr.so.1", "939aaf3a68ae53277dc86a296f4964da5ccbd749d7f898c754e6793ec06c135b", "usr/lib/aarch64-linux-gnu/libattr.so.1.1.2502"),
        ],
    },
    Archive {
        name: "libc6",
        version: "2.39-0ubuntu8.14",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/glibc/libc6_2.39-0ubuntu8.14_arm64.deb",
        sha256: "c19b04f568eb86e020b2f5e6726e4c6a28409855fbc0eacd9bdaa9e43be92c2c",
        #[rustfmt::skip]
        files: &[
            ("lib/ld-linux-aarch64.so.1", "17aafd60b8af29e13d97cb95a97fc50e9983c2513e38b8e5f05150aef991ccb7", "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"),
            ("usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "17aafd60b8af29e13d97cb95a97fc50e9983c2513e38b8e5f05150aef991ccb7", "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"),
            ("usr/lib/aarch64-linux-gnu/libc.so.6", "9db693e382cb4cda12f704feccff81c48a26e5d47887671f52cc9431c2c80947", "usr/lib/aarch64-linux-gnu/libc.so.6"),
            ("usr/lib/aarch64-linux-gnu/libm.so.6", "e342cb3abe6053f695187bacef656bc7a1c583efe33af46308bb2da53dfaf8fc", "usr/lib/aarch64-linux-gnu/libm.so.6"),
        ],
    },
    Archive {
        name: "libgcc-s1",
        version: "14.2.0-4ubuntu2~24.04.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/gcc-14/libgcc-s1_14.2.0-4ubuntu2~24.04.2_arm64.deb",
        sha256: "4523d90c86019f5c8c2306694e9406af7e52c77b4ec49712e6a289206bbfd26f",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libgcc_s.so.1", "4b1fc3679b4d1a1881b53e8f86c68c204f36964719676f9caf367b44da547926", "usr/lib/aarch64-linux-gnu/libgcc_s.so.1"),
        ],
    },
    Archive {
        name: "libgmp10",
        version: "2:6.3.0+dfsg-2ubuntu6",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/gmp/libgmp10_6.3.0+dfsg-2ubuntu6_arm64.deb",
        sha256: "8b09803a6318428836ed522f8891edb2a7cf3197433d6aa1bbdedcd07d4124db",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libgmp.so.10", "00f2c07fa3d2cea34ad9ad77ed5d203d247b3dae231874a67341264d6553a789", "usr/lib/aarch64-linux-gnu/libgmp.so.10.5.0"),
        ],
    },
    Archive {
        name: "libjq1",
        version: "1.7.1-3ubuntu0.24.04.4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/j/jq/libjq1_1.7.1-3ubuntu0.24.04.4_arm64.deb",
        sha256: "a004b9654f3d1423f74298ef50549ff6bb320330e01ecdb237a0d5d57c9f5b2c",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libjq.so.1", "46b33c7e39c77cb26fb261e9c404d2bacfd652b1bbbb6ecdf6efd3495c17fd90", "usr/lib/aarch64-linux-gnu/libjq.so.1.0.4"),
        ],
    },
    Archive {
        name: "libonig5",
        version: "6.9.9-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/libo/libonig/libonig5_6.9.9-1build1_arm64.deb",
        sha256: "12044a8919f3aae339652bfcd8b424245d6606a6124ae3ce08682485c12b124f",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libonig.so.5", "f30e3f30287be9fa0ecd115787c37a2f766c4352eab51b5db805f3d4b1cba0b4", "usr/lib/aarch64-linux-gnu/libonig.so.5.4.0"),
        ],
    },
    Archive {
        name: "libpcre2-8-0",
        version: "10.42-4ubuntu2.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/p/pcre2/libpcre2-8-0_10.42-4ubuntu2.2_arm64.deb",
        sha256: "3209171ab2f528843351af0cb51fced4eab5b5f3456f3f2b025c40bec70bf7a0",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libpcre2-8.so.0", "127de4a771344c3fe17cfe896007d618e1fd904dd322a364698fea2d79d363a8", "usr/lib/aarch64-linux-gnu/libpcre2-8.so.0.11.2"),
        ],
    },
    Archive {
        name: "libselinux1",
        version: "3.5-2ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/libs/libselinux/libselinux1_3.5-2ubuntu2_arm64.deb",
        sha256: "07a4937bc8eb5a30373a6dcbd54f72761981d4dc342cd62b2e5fb5efe7f0b9b7",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libselinux.so.1", "dc82279772bfeba6b1a9f325c22bfec9e35559bfccd253b110da0469663e2b84", "usr/lib/aarch64-linux-gnu/libselinux.so.1"),
        ],
    },
    Archive {
        name: "libssl3t64",
        version: "3.0.13-0ubuntu3.18",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3.18_arm64.deb",
        sha256: "c32cf1b23fd72bce119ddd73f742cbc988fab9cb72d183b6838f53e022eb0e61",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libcrypto.so.3", "dfcf0d909d6c3ea0ad05410d54504d2fb92a45a96d1d2918cd40f3e67b0a2ee4", "usr/lib/aarch64-linux-gnu/libcrypto.so.3"),
        ],
    },
    Archive {
        name: "libtinfo6",
        version: "6.4+20240113-1ubuntu2.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/n/ncurses/libtinfo6_6.4+20240113-1ubuntu2.2_arm64.deb",
        sha256: "00570dce13bd89b31e4f433001fb0a55436e57a76370afbae6c5ac491b3dd3e9",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libtinfo.so.6", "2d2f2bb5a2dd09a3f54dfe7847a7f601203a0e3fed210cb58df740d07989f554", "usr/lib/aarch64-linux-gnu/libtinfo.so.6.4"),
        ],
    },
    Archive {
        name: "mawk",
        version: "1.3.4.20240123-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/m/mawk/mawk_1.3.4.20240123-1build1_arm64.deb",
        sha256: "a6fa75e49de6327ccdbf664e905cde229df77116a966c310e81c778eba756dca",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/awk", "38a07fb3962f22f50f09ed60bb7cc945053f25cd48519b974e597c4ee7a97a0c", "usr/bin/mawk"),
            ("usr/bin/mawk", "38a07fb3962f22f50f09ed60bb7cc945053f25cd48519b974e597c4ee7a97a0c", "usr/bin/mawk"),
        ],
    },
    Archive {
        name: "patch",
        version: "2.7.6-7ubuntu0.24.04.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/p/patch/patch_2.7.6-7ubuntu0.24.04.2_arm64.deb",
        sha256: "4a553e82ea4277bdf514e45c6c3cb2fc3a467756dc8a670ca2ce7a70aad4ccfb",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/patch", "70a166f0fb00465f35c477c0e547ada2a0f29bc8c168fa65a39464ce45abc568", "usr/bin/patch"),
        ],
    },
    Archive {
        name: "ripgrep",
        version: "14.1.0-1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/universe/r/rust-ripgrep/ripgrep_14.1.0-1_arm64.deb",
        sha256: "71fe8a5667bc87d2bca175a3426c6ec518e0679cc821d23ae7056de7096f04de",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/rg", "51407f46525cf368f99011044fae7aa00912dce6467731f97bb7cf423e2bd702", "usr/bin/rg"),
        ],
    },
    Archive {
        name: "sed",
        version: "4.9-2ubuntu0.24.04.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/s/sed/sed_4.9-2ubuntu0.24.04.1_arm64.deb",
        sha256: "b1c2453ed3616c1f0ab948db0aacceb213205182e108df6bec1278378ade39a9",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/sed", "39ca7d42a112f32abd4f2a016c8a0d1777a5fd75608f8e1a5d80ac161337a0fe", "usr/bin/sed"),
        ],
    },
    Archive {
        name: "tar",
        version: "1.35+dfsg-3ubuntu0.5",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/t/tar/tar_1.35+dfsg-3ubuntu0.5_arm64.deb",
        sha256: "615f7cd4df806ad057c15000fbe676af9067e9adecbb0b02c80185a1440f8f08",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/tar", "7fa9a971732862e37c82066f8677b9f146a60da7404ba3a3d90a08b89a91f11a", "usr/bin/tar"),
        ],
    },
];

pub const PREVIEW_1_X86_64: &[Archive] = &[
    Archive {
        name: "bash",
        version: "5.2.21-2ubuntu4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/b/bash/bash_5.2.21-2ubuntu4_amd64.deb",
        sha256: "73de311a21e094e29ac01527d2b52226cc87fde0a5b57032902251b426d92c66",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/bash", "bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1", "usr/bin/bash"),
        ],
    },
    Archive {
        name: "coreutils",
        version: "9.4-3ubuntu6.3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/c/coreutils/coreutils_9.4-3ubuntu6.3_amd64.deb",
        sha256: "e1e9a17892be0cc83b7cea747edf331ffeb6d6c010b4db296e60d888e8e9274c",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/base64", "6ea972c8cb3fe829c13a030c2b4f4a5194f792d7305b19005197d085aad5001f", "usr/bin/base64"),
            ("usr/bin/basename", "fc455c57afe3afb1772c097c6be408725ece261be9182840a490bbe1545992c8", "usr/bin/basename"),
            ("usr/bin/cat", "0d5c6788b9e87eb2f6672ae7dd1fb1fc9e4d13b930d988f28e4c040ff5b79c19", "usr/bin/cat"),
            ("usr/bin/chmod", "636dc2e0792244a537121ec10b6e140797cb8d27d231f5c1d025148d1b0c6fc8", "usr/bin/chmod"),
            ("usr/bin/comm", "b7d01216432beb6b35012fc884c7d5c52c85a4ad7798d5aa000fb01a80b67e7b", "usr/bin/comm"),
            ("usr/bin/cp", "95cdd604fdf0a292e349d27d1a80170ca0913bd3bbd9d2c0fcfc6c8adaebe2f0", "usr/bin/cp"),
            ("usr/bin/csplit", "4e8e75e25ef5560bec12a18f12df4f55e9bfbbebc571e60d77f98cc79b22c937", "usr/bin/csplit"),
            ("usr/bin/cut", "74e458a2da3a338c2b9e9a9180c300ed344f214d5f9de79dc39f7fa050d9c476", "usr/bin/cut"),
            ("usr/bin/date", "7d870c845fe650dffb1f55f3db9233a1815213de3f4d1db5d0c2af06c2d22752", "usr/bin/date"),
            ("usr/bin/dd", "12ad2eac319076241332f01205749b7a2ede42c07a95ea0f789cbcc31cf60512", "usr/bin/dd"),
            ("usr/bin/df", "83dbe7428a5c042b6199c2ee147684fa578b71e9fd4b83e7d1bdb03b9510bba8", "usr/bin/df"),
            ("usr/bin/dirname", "0c6767fd8f78935fef72524709bf57e147498a077eaf47ad29eacf8f8e8d4413", "usr/bin/dirname"),
            ("usr/bin/du", "872ef616defa9ecfc93c50a8da5d6144b4dfc93378882ad82198369433bd16c1", "usr/bin/du"),
            ("usr/bin/echo", "5c63567e30e1e9c99aabecc1b87a3780b3c134e3854de88c4ed48bedab736bf7", "usr/bin/echo"),
            ("usr/bin/env", "886e5fa8be716b03eeda48856e0f04493f2969fc148fb7812594ffac647fa050", "usr/bin/env"),
            ("usr/bin/expr", "4e159963030de45b4ebada281b17f819fc07e210998a7f67aeb85dc89caec356", "usr/bin/expr"),
            ("usr/bin/false", "e51fc98d1215569a555c03c991835c234d6f05ded01a23ae99a33b8854270e86", "usr/bin/false"),
            ("usr/bin/fold", "d196b816df8bf67282fd7095261b31882c65be4b5fa0fc62dc2dc6b4ebdfddf0", "usr/bin/fold"),
            ("usr/bin/head", "2f990e7472d0c4dc6826c4afd827c61288d8a7f5e12debe8b116a99eeab7b83e", "usr/bin/head"),
            ("usr/bin/id", "0e967a87e22a60b330c6dbdc7affe1dda41f342f14d20877725f0486d8777df2", "usr/bin/id"),
            ("usr/bin/join", "b4b2b25ae04bcebd4a7a3b39be93abd9d2f2b2a92db7e9c8e9c6dc71db5a387d", "usr/bin/join"),
            ("usr/bin/ln", "059a363e62adcc10e14e55b5c82df6945509303eb32370b02c461311329ad261", "usr/bin/ln"),
            ("usr/bin/ls", "2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf", "usr/bin/ls"),
            ("usr/bin/md5sum", "21968db5562ce701ba4a652264118949f325eaa2beea252111543b301bda24bf", "usr/bin/md5sum"),
            ("usr/bin/mkdir", "430c3f949d7d328cd835722f5bbddeac0956fbdfbbb6a197e0abb1def3ed27e2", "usr/bin/mkdir"),
            ("usr/bin/mktemp", "7e4b5260cd8eebb68c28c66dd279394aee9139ff6e3b7023d21c875821bc3110", "usr/bin/mktemp"),
            ("usr/bin/mv", "c5ef5f09e99844e7c49049d78ed26e23ff0e8b65a04da9ac2d62164882b9945e", "usr/bin/mv"),
            ("usr/bin/nice", "2f92f24856db2e178fd91b02d28a5dbe0b4678de62738edfde0ece66b0f57c5d", "usr/bin/nice"),
            ("usr/bin/nl", "14f7165df986194d9465a0cc042b06bc5a288a0679b24bd4dbe34738378218b3", "usr/bin/nl"),
            ("usr/bin/nproc", "5d25a8867b414553be24f2aa1c37bb90295f7dae8c1d25e4cedd57ee1f18e1cc", "usr/bin/nproc"),
            ("usr/bin/od", "4effe765b188099f41fcb8ac6009d065b0859a97f1b2dd50c222dee0843195c6", "usr/bin/od"),
            ("usr/bin/paste", "9d0ac518136b059c37f8e6dbad3a6a091067ab160957e83870be9302de19a683", "usr/bin/paste"),
            ("usr/bin/printenv", "7522ab6ff863af560dc7ffc55e534d75b828c36972a60016a85db25a66d8c2de", "usr/bin/printenv"),
            ("usr/bin/printf", "e6b0e5cee964f1bbee2111700cabb1b1c9d15821b062f197dd8efa2993d202ab", "usr/bin/printf"),
            ("usr/bin/pwd", "f173f66d77b31d7e49036a3bf9b06eb12d21a067fc030e4ba8a456608f925bfa", "usr/bin/pwd"),
            ("usr/bin/readlink", "4c6117ae99adf14e90ee49c860ca6f827db657423d0d0b3e4f6eb29d39daebe0", "usr/bin/readlink"),
            ("usr/bin/realpath", "3e57a30f3d83065ac5a5feaf47b5c0fe94bac4207b9d9ce148caac7359b68a89", "usr/bin/realpath"),
            ("usr/bin/rm", "78721a1709e77e74163f73067cef7049496463325adb300f4b7fd6155fca1c62", "usr/bin/rm"),
            ("usr/bin/rmdir", "a5f021a2a7ebbde761e035114aacc1ef071bbc81d85e6431b843d9e25a0ce85f", "usr/bin/rmdir"),
            ("usr/bin/seq", "1382e6983a5e69b202a5941483b5208157eda15aace592c7ee75497cb7123ee1", "usr/bin/seq"),
            ("usr/bin/sha256sum", "4d2db56c867e5324e0084c9e897f6360d37517de77ac96f2bd31494223d69a60", "usr/bin/sha256sum"),
            ("usr/bin/sleep", "8ac215ec4c1ce4a9c23a10cd3e5898d60419bdfab1ac7444d6bdd1690701de24", "usr/bin/sleep"),
            ("usr/bin/sort", "0052ad741146f4c344e61a9606b37209df7113ae9d569c620d1640e176d982d3", "usr/bin/sort"),
            ("usr/bin/split", "5f9cc578c48bce4f13a1edbc3bec537308387680b94078723049c9a2b4818bc1", "usr/bin/split"),
            ("usr/bin/stat", "166809d4415b69e598e9ad20539e85223394cb7db38903b0b0a9104a13434739", "usr/bin/stat"),
            ("usr/bin/sync", "e26bfa29a87f5b859bf0281e6b6e5d6aa3e2e5e68f6b72698a4a1dc6158a2974", "usr/bin/sync"),
            ("usr/bin/tac", "c881001d336258d2df953d11aa1aa5bebda797057c78c49934c3e4410e515f1e", "usr/bin/tac"),
            ("usr/bin/tail", "03806be6481b4232405b9a16cb6d2a615977f12b2fd49fc6eabcefc6c6abbbdc", "usr/bin/tail"),
            ("usr/bin/tee", "743845c7f838dfb667f5557ae4f7144fe1ca329b94bd8fc2b23029a705f67e51", "usr/bin/tee"),
            ("usr/bin/test", "f789529392eab055ddbd6d4e3f44f6499ce7706ed623078c704406bc9f085b53", "usr/bin/test"),
            ("usr/bin/timeout", "12690a043dfd555a6c14ccc1564f5649c18f1762c0d6ff66729948130898ec52", "usr/bin/timeout"),
            ("usr/bin/touch", "7b8215bcfe35218b0c084d89a2e0c42d921b94a7d92af525e72bbb460c68b9dc", "usr/bin/touch"),
            ("usr/bin/tr", "35ee22fe3bc5387017902f243d19f5d967e74d9f682b10d1c25fe0bce2b03733", "usr/bin/tr"),
            ("usr/bin/true", "8a63c98320173f79e263115e10cefc170155e47d1fd4b5a70e4429d2699cae28", "usr/bin/true"),
            ("usr/bin/truncate", "e6ec904a5419d3cf75b44f889e710f04bc31ee542b60d0127f440cbc6b4616f0", "usr/bin/truncate"),
            ("usr/bin/uname", "c6e023b172383fae5318c600e6f2f3a153513df62bf06ad6c9269296d2a78e89", "usr/bin/uname"),
            ("usr/bin/uniq", "d41e6d21d82a59878ce50fd5a8ec60d0ca33e107b52d6f633fa40bddb953a764", "usr/bin/uniq"),
            ("usr/bin/wc", "9005273a966c875547a4317288bdd92e7b2aa49ad86bc9978121242106405e6b", "usr/bin/wc"),
            ("usr/bin/yes", "f7bee5c97e510592cc16f088ecfb6a2af84d61ad5821abfb2628b43850e9551e", "usr/bin/yes"),
        ],
    },
    Archive {
        name: "dash",
        version: "0.5.12-6ubuntu5",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/d/dash/dash_0.5.12-6ubuntu5_amd64.deb",
        sha256: "e97728d8deaa51300255f0572bbd68b9549e0894a184c056dc420fc4e0ba0781",
        #[rustfmt::skip]
        files: &[
            ("bin/sh", "86d31f6fb799e91fa21bad341484564510ca287703a16e9e46c53338776f4f42", "usr/bin/dash"),
            ("usr/bin/dash", "86d31f6fb799e91fa21bad341484564510ca287703a16e9e46c53338776f4f42", "usr/bin/dash"),
            ("usr/bin/sh", "86d31f6fb799e91fa21bad341484564510ca287703a16e9e46c53338776f4f42", "usr/bin/dash"),
        ],
    },
    Archive {
        name: "diffutils",
        version: "1:3.10-1ubuntu0.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/d/diffutils/diffutils_3.10-1ubuntu0.1_amd64.deb",
        sha256: "c2acc7889f1d75986c40bee57c0875c02146a9c8833980abfb0a6c62c52301d3",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/cmp", "b4589abb5222ad6aa4ef63ac31006766f99d1b82cdee30316349f3ad37b80189", "usr/bin/cmp"),
            ("usr/bin/diff", "0c153b6b0a4270d47b0282651202c2fe34d6d8895f478aa383c34a8867c26b04", "usr/bin/diff"),
        ],
    },
    Archive {
        name: "findutils",
        version: "4.9.0-5build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/f/findutils/findutils_4.9.0-5build1_amd64.deb",
        sha256: "96490acdee09245bb47ff4684dc59a7ac3b29619da868ef3e9d8323c61a02ac4",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/find", "ac1ea1c5391de921aca1572f1bf25d03707beb3887b27c16a5b4948fd553941b", "usr/bin/find"),
            ("usr/bin/xargs", "fa3818410ee7be85ca1484ce44e7c3043fb2d0b8402b42dcd9c3ffca78eb02fa", "usr/bin/xargs"),
        ],
    },
    Archive {
        name: "grep",
        version: "3.11-4build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/grep/grep_3.11-4build1_amd64.deb",
        sha256: "fc0fdc5983ea3d3579ccf335e51dec69684a0dd9bb915734999c5733add9507a",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/egrep", "10caa507f39367738ca977a5f2014406159064b072dbade0c0c23a40597f66da", "usr/bin/egrep"),
            ("usr/bin/fgrep", "f1bdb63da98989d55e56cef651139f70448d4c8f6ea40bb02610be439e29bf0c", "usr/bin/fgrep"),
            ("usr/bin/grep", "20a35a4c18f2fe9e6305c1cbf866b9c0fcc3f957132ae66028c99ec353bb0a80", "usr/bin/grep"),
        ],
    },
    Archive {
        name: "gzip",
        version: "1.12-1ubuntu3.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/gzip/gzip_1.12-1ubuntu3.2_amd64.deb",
        sha256: "4067522fbffe22672e4cf683bfc32e4a304bc872cf76f10049ab36d1a9eedb91",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/gunzip", "55c2f67ca4c3cca0ebac659f0075461dd671ec4937ecd6c71123bb49ed322ebd", "usr/bin/gunzip"),
            ("usr/bin/gzip", "afea077ce127d4fa9ad410d3066ba2b54dea19c0b44f04adf56c72d5f7b7a9bb", "usr/bin/gzip"),
            ("usr/bin/zcat", "f0b4d86b6a10064b7f2f41a452ab5437f61d4f17d8b1ab3488f3f345519f4f8d", "usr/bin/zcat"),
        ],
    },
    Archive {
        name: "jq",
        version: "1.7.1-3ubuntu0.24.04.4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/j/jq/jq_1.7.1-3ubuntu0.24.04.4_amd64.deb",
        sha256: "afa803034086dfc969acde018c61c1962e01d699be180bb15a1c9bf01348a190",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/jq", "eee6f2ae7194cf9ea6d8fbfb7132a1556bb54ed19b21f89e2f1de8a2452eec85", "usr/bin/jq"),
        ],
    },
    Archive {
        name: "less",
        version: "590-2ubuntu2.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/l/less/less_590-2ubuntu2.1_amd64.deb",
        sha256: "f26481c7f5e492e7536f9e75a9aa237f4772b637cdc933f356bc567e180b8a39",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/less", "e20f1a08ab7d3b00e67967eaf34d282bfebcf21e246b95617ca12c237f834f67", "usr/bin/less"),
        ],
    },
    Archive {
        name: "libacl1",
        version: "2.3.2-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/a/acl/libacl1_2.3.2-1build1_amd64.deb",
        sha256: "892dd9edaded972367e19713e5b0a3144409d9ef6613da5b7734a56f8e8f582b",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libacl.so.1", "ba442836b16175d51fd1497753e4dafb42d29d2e7d47f0ec6fe7ce97a68ad647", "usr/lib/x86_64-linux-gnu/libacl.so.1.1.2302"),
        ],
    },
    Archive {
        name: "libattr1",
        version: "1:2.5.2-1ubuntu0.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/a/attr/libattr1_2.5.2-1ubuntu0.1_amd64.deb",
        sha256: "a99e2e2dfcefbc0e9c99fdc0b284c8b35eaa58744163aaed476de1c93d3c4ef4",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libattr.so.1", "5651ee014f2f42621f80995f44c10b478a0781fbfc54d2d120fb22df35ba3f22", "usr/lib/x86_64-linux-gnu/libattr.so.1.1.2502"),
        ],
    },
    Archive {
        name: "libc6",
        version: "2.39-0ubuntu8.14",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/glibc/libc6_2.39-0ubuntu8.14_amd64.deb",
        sha256: "d8a19cfaa7f524f8027ba84763c984c2ca1667cc73f22c8bf9b9f8160e1019b6",
        #[rustfmt::skip]
        files: &[
            ("lib64/ld-linux-x86-64.so.2", "f71b2e91eeb83b69f3ab1b68cb85e1092fcf7c722782f26c4621e6b4d1e0c978", "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
            ("usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "f71b2e91eeb83b69f3ab1b68cb85e1092fcf7c722782f26c4621e6b4d1e0c978", "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
            ("usr/lib/x86_64-linux-gnu/libc.so.6", "18840a43bdeaf17ca5ff5d8f05c1faf72eba59697d0f272594fd35aa6d3a8e8a", "usr/lib/x86_64-linux-gnu/libc.so.6"),
            ("usr/lib/x86_64-linux-gnu/libm.so.6", "9741a2484ff6349e54c4ad74eae707c59f8e3e8b1cc690154b0100bb04dc0bf4", "usr/lib/x86_64-linux-gnu/libm.so.6"),
        ],
    },
    Archive {
        name: "libgcc-s1",
        version: "14.2.0-4ubuntu2~24.04.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/gcc-14/libgcc-s1_14.2.0-4ubuntu2~24.04.2_amd64.deb",
        sha256: "7f73898296df2842701361260233d9938c7d3b4a8bbdf358db315ad7f156f193",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libgcc_s.so.1", "96c052980c61f341ed58c5286b8c4f14d798ddfd83bd72a2e80a4a8262b0a76f", "usr/lib/x86_64-linux-gnu/libgcc_s.so.1"),
        ],
    },
    Archive {
        name: "libgmp10",
        version: "2:6.3.0+dfsg-2ubuntu6",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/g/gmp/libgmp10_6.3.0+dfsg-2ubuntu6_amd64.deb",
        sha256: "649a5ee5f74f0aa1e1b9c4f169eabbae56a79aa5aac51ef733eb9e18700bd8fc",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libgmp.so.10", "9961d507fe570fd8abf58f58a79b4944bf4e64ff44c3b2dea6db4a7f39533c67", "usr/lib/x86_64-linux-gnu/libgmp.so.10.5.0"),
        ],
    },
    Archive {
        name: "libjq1",
        version: "1.7.1-3ubuntu0.24.04.4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/j/jq/libjq1_1.7.1-3ubuntu0.24.04.4_amd64.deb",
        sha256: "12ac7f0f3e8bc0a284c4be21d6f7f1e69e06f998e1988119a7c03262ae561be6",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libjq.so.1", "1d776b7a6d64cdbe08845df06deb47fa5f2059c5824d435edc10c421dc061916", "usr/lib/x86_64-linux-gnu/libjq.so.1.0.4"),
        ],
    },
    Archive {
        name: "libonig5",
        version: "6.9.9-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/libo/libonig/libonig5_6.9.9-1build1_amd64.deb",
        sha256: "605f42287d2bcb6c84f5a02377c7cd777090c5e857259a4030a571989f19dde2",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libonig.so.5", "373f89146c922f948c69197f80a9b321a2689666de1b70ca3cee09e6f765fa42", "usr/lib/x86_64-linux-gnu/libonig.so.5.4.0"),
        ],
    },
    Archive {
        name: "libpcre2-8-0",
        version: "10.42-4ubuntu2.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/p/pcre2/libpcre2-8-0_10.42-4ubuntu2.2_amd64.deb",
        sha256: "f41da7cb7e979d6b037ea92650c72ec8ec532ec3c93aa8d5b997207de56695ea",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libpcre2-8.so.0", "6075a70c30fd7216b9214ae50f2def0ce835092b034088ed9bd64c6a376c740f", "usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.11.2"),
        ],
    },
    Archive {
        name: "libselinux1",
        version: "3.5-2ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/libs/libselinux/libselinux1_3.5-2ubuntu2_amd64.deb",
        sha256: "c0fe6dfac61d458f3e65c4a2bf6a920030a97d2429e33d0b405a8c4a63ef2864",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libselinux.so.1", "169a47096736cdeb5714fa040c30ef80426e439f02a3f4e4137733cbaae1fec5", "usr/lib/x86_64-linux-gnu/libselinux.so.1"),
        ],
    },
    Archive {
        name: "libssl3t64",
        version: "3.0.13-0ubuntu3.18",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3.18_amd64.deb",
        sha256: "c2c941886904b537c1ce781eb0f6a4ff212c57daa699a1c721863693422049b9",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libcrypto.so.3", "2785b623b3867b92d9c996b65b475a2e7ea048fd62155b80db5fbc1ead88b05e", "usr/lib/x86_64-linux-gnu/libcrypto.so.3"),
        ],
    },
    Archive {
        name: "libtinfo6",
        version: "6.4+20240113-1ubuntu2.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/n/ncurses/libtinfo6_6.4+20240113-1ubuntu2.2_amd64.deb",
        sha256: "b67a6df2bdab61d273eabebd208bb6a3fb12618a390a067e1ee305a409ff03d9",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libtinfo.so.6", "e6089d7bb95eee5b545f3770dd69095b0bca47d26701cad145af429561d16306", "usr/lib/x86_64-linux-gnu/libtinfo.so.6.4"),
        ],
    },
    Archive {
        name: "mawk",
        version: "1.3.4.20240123-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/m/mawk/mawk_1.3.4.20240123-1build1_amd64.deb",
        sha256: "dc7f7f4dad4b48f6012ea65de3198d8376604afef39f06d65ec6167740e203c9",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/awk", "3850bf893d3f4f8ec462c8b59d6d66fdbbe8ddc0715b3d404d9cc574526b781c", "usr/bin/mawk"),
            ("usr/bin/mawk", "3850bf893d3f4f8ec462c8b59d6d66fdbbe8ddc0715b3d404d9cc574526b781c", "usr/bin/mawk"),
        ],
    },
    Archive {
        name: "patch",
        version: "2.7.6-7ubuntu0.24.04.2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/p/patch/patch_2.7.6-7ubuntu0.24.04.2_amd64.deb",
        sha256: "a8741fed962a5999e88e93d41710c750efbca63ff2f47ee5e032bbbd8d526cf9",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/patch", "fddc0deb3d3ddc0ab68670b10b1da2d32ff36d1218a214595ddb7f5a33a2ab86", "usr/bin/patch"),
        ],
    },
    Archive {
        name: "ripgrep",
        version: "14.1.0-1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/universe/r/rust-ripgrep/ripgrep_14.1.0-1_amd64.deb",
        sha256: "c5ae63c7bee915b1cfc9f0bd07c55b4ce7f2bcd1133cba4da56719aac26101a4",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/rg", "be2fbcdd985161603bfa268c7647eec670b9e94374f0e972da708d7de670a8fb", "usr/bin/rg"),
        ],
    },
    Archive {
        name: "sed",
        version: "4.9-2ubuntu0.24.04.1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/s/sed/sed_4.9-2ubuntu0.24.04.1_amd64.deb",
        sha256: "5406c0950df2653be3d4acaf9f169c51d30cf4a617b63423e64d2853b0d72b5c",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/sed", "23f70dd6496d75419823039e1cebf95a2fd0508c6dfec72ac2352f7e08391dd5", "usr/bin/sed"),
        ],
    },
    Archive {
        name: "tar",
        version: "1.35+dfsg-3ubuntu0.5",
        from: "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/pool/main/t/tar/tar_1.35+dfsg-3ubuntu0.5_amd64.deb",
        sha256: "179af9f65a1823b510bd298b4007b7948b339c939e5e2bd48c1d441051c4d8ef",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/tar", "c5040264a2663f3e0fe0963c4518d54e6292f1a84a7279144ac00ed1079d9df5", "usr/bin/tar"),
        ],
    },
];
