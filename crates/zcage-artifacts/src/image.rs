//! **A proof file:** every change needs the proof owner's approval (SEC-GOV-004).
//!
//! What the root image `preview-1` is made of: packages of Ubuntu 24.04 as it was released
//! in April 2024, **without later updates**. The date in the addresses is that of the
//! snapshot.
//!
//! It has data only, like `list.rs`, which names the rest. Each line of
//! a package is a file of the image: its path there, its SHA-256 and its path in the
//! package. Where the two paths differ, others have a link, and the image has a copy.

use crate::Archive;

pub const PREVIEW_1_FOLDERS: &[&str] = &["dev", "in", "proc", "sys", "tmp"];

pub const PREVIEW_1_ARM64: &[Archive] = &[
    Archive {
        name: "bash",
        version: "5.2.21-2ubuntu4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/b/bash/bash_5.2.21-2ubuntu4_arm64.deb",
        sha256: "1cb8aa182b8124a5304b5d5cf24300e295c9f6ff22a2565fcecae686c0492f09",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/bash", "af955ef55333c8fc9c5aa50df91ad1a629d9a79a9afa125cd5e9629585f78015", "usr/bin/bash"),
        ],
    },
    Archive {
        name: "coreutils",
        version: "9.4-3ubuntu6",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/c/coreutils/coreutils_9.4-3ubuntu6_arm64.deb",
        sha256: "6a49cb31be2c0d5403da0c675a5b3af9e7b2461b2d4c6a0e243f1627bed9cc81",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/base64", "18001f0edd51bb2d4125c1841771639603c5f116d4d71b92ecf3ef676f0bab14", "usr/bin/base64"),
            ("usr/bin/basename", "385052662d7d365d8b47810670d4bc0af0f48c0f5564786a5bc1b819be2dcb06", "usr/bin/basename"),
            ("usr/bin/cat", "26b759d8838d10b0ad5bd0142f004f8b1ae94b32664834f9fa0cc4f21bc815b7", "usr/bin/cat"),
            ("usr/bin/chmod", "8b93b575ba20149573f8e64ed7c3e43e44de44b439dbebf9df87997ec1b4a719", "usr/bin/chmod"),
            ("usr/bin/comm", "be157842ee112705b22fff823f5781c82b5ec9a9319c6bbb3c24731366f7ee34", "usr/bin/comm"),
            ("usr/bin/cp", "1b9b90064637c58fda2b6bb3940ae67d6eac6bea94c21a694f341feca8f24f49", "usr/bin/cp"),
            ("usr/bin/csplit", "1d5a63cb7e3ddc0cc9fd7deaabe3e5ad3a864dd7ad844a09bcde67526ff0830c", "usr/bin/csplit"),
            ("usr/bin/cut", "fbe5ce94e6b3ec092182e30954c1f25e3c938d8aaf50537d30d9ef41fd47b8ad", "usr/bin/cut"),
            ("usr/bin/date", "db2758b407abf39d6efda276347d2e6203799952ba43b842c2e7d18e35700875", "usr/bin/date"),
            ("usr/bin/dd", "c7a3838b96202c5f5a76afccad2c396e709b2a5c1962600334ce1b6f80ff73cc", "usr/bin/dd"),
            ("usr/bin/df", "c0ee177035ace333e433a158c244336c663284aafa434e1254a1b37868ceac75", "usr/bin/df"),
            ("usr/bin/dirname", "9506bcf988e064657688589bea0f2c32fa766bf6041c049f5b8c8b877cd8ec37", "usr/bin/dirname"),
            ("usr/bin/du", "c4a6aa099b1aa7a3a642e4f03730b73b74afe2b51756c4deea5919b2e7ed509b", "usr/bin/du"),
            ("usr/bin/echo", "7a0fe70cb4aff15bf90afc94b5c4a0be602d0890900cdd856becf12b96e973b8", "usr/bin/echo"),
            ("usr/bin/env", "e0cf7e677aa546fad67b1579ca1cabb9364caebf7988a59018d0a4e8376cefe7", "usr/bin/env"),
            ("usr/bin/expr", "58e31084826705d13758bd5f19bd23a626e58fac8274d00bb23d2b756c210795", "usr/bin/expr"),
            ("usr/bin/false", "6628dc629bbef484407447cb464dc217ccaadf3625dfe1be652f7c51aedd867c", "usr/bin/false"),
            ("usr/bin/fold", "28a0cf3aa5730222c6246d9d55ff62cbc1e3d7b4086bfc6f2d6c9550eb6fa544", "usr/bin/fold"),
            ("usr/bin/head", "abdec3f987a13f4c04133d742656381f10d2be1989d369b16d0def330cf8b7cb", "usr/bin/head"),
            ("usr/bin/id", "af1cb469d4a017e28359248cf8ae16a08b3fe013c54b243210ef5b9f74158a51", "usr/bin/id"),
            ("usr/bin/join", "9f42a4d45f11571f01ca0c7d607ff81315d23c7788e7129dc6312dca0d44787c", "usr/bin/join"),
            ("usr/bin/ln", "c1f69a9d24daaa70c560413a47324b49ee79728fee1c703938590a26ad8a5e58", "usr/bin/ln"),
            ("usr/bin/ls", "7e104be971478cbf9406c8c718659473122ea8e39723f0aba27e3b28825b8274", "usr/bin/ls"),
            ("usr/bin/md5sum", "4d95c1f611e29f1f0cb35a45a65aa9e6644d0e2bff92cb524fa9dc649450463b", "usr/bin/md5sum"),
            ("usr/bin/mkdir", "abce017cc2ad649b9e8407eefdb3d6219d3cc7e9a35d47f6eea86e41ea0af43c", "usr/bin/mkdir"),
            ("usr/bin/mktemp", "c27ef5801c7f79253f4c03f7c42cd1c4e664c4c79f4d99fbe32b60e02585c35d", "usr/bin/mktemp"),
            ("usr/bin/mv", "1ba802f8ef74870f12d8a59460a37c68ffa742e0c0c21d847d7d580e8941f01f", "usr/bin/mv"),
            ("usr/bin/nice", "2a7ce400bfa01bba0f9dbce8cecdd68e68651d64cce9b1bbdac23dc81a74ca5b", "usr/bin/nice"),
            ("usr/bin/nl", "e2cefb8f373f6e68f6694fffa746f5cac227da482c4f16d8c30eba3c43a16fd8", "usr/bin/nl"),
            ("usr/bin/nproc", "bcd3571d91663ee5a7018be0e2ed739e712c4524507d32df5e8914f89e659e0f", "usr/bin/nproc"),
            ("usr/bin/od", "dc1dfe595e965a52c5ba7f417fe6795083e416201a65dce9843c8b8356b7f9fe", "usr/bin/od"),
            ("usr/bin/paste", "f1fb51628380714631e262ae587ab50915750092776cfce97f3533a07b7569d8", "usr/bin/paste"),
            ("usr/bin/printenv", "46773a0b8fbee27a09e6cf535dac177f5fe3da01ac60b21d5314a358774cdc70", "usr/bin/printenv"),
            ("usr/bin/printf", "aa576cbbaac205d89dde12f59e52e3eba8dc092017d66aef38c89ff3855389fc", "usr/bin/printf"),
            ("usr/bin/pwd", "ae2b3b1d78bfea9cb4ffdcb0531dd5da26b7df32784c4a3fc7d486254491315c", "usr/bin/pwd"),
            ("usr/bin/readlink", "0b3c9b95118dbb6c31848729f708607cdc696631a2a9cb33fe65164b1c169f38", "usr/bin/readlink"),
            ("usr/bin/realpath", "68ee4a42816035c780283d28c0c1b5be9fb2a3e10c6bd1a9f8ee5e87159d4567", "usr/bin/realpath"),
            ("usr/bin/rm", "4ae6774eca121005b8e6187616ba675f9af7abdda20818e3df55c1539711e241", "usr/bin/rm"),
            ("usr/bin/rmdir", "94f260dfef324400252e456882e723600a3a09a3baf1c79c608dfa3e1664e4ad", "usr/bin/rmdir"),
            ("usr/bin/seq", "6c4a0e31873b5738d70a9bd4785a32a4698791c470ed47bfbd8383438957a26f", "usr/bin/seq"),
            ("usr/bin/sha256sum", "ffb52ec22da029403b8e2a2ee4e07bc4f111f1ec3c6d8fac2f2b5788891dd825", "usr/bin/sha256sum"),
            ("usr/bin/sleep", "1ae5e306bce2eca707ff5cd25ede118b24a80ca85cd85a6eb7d658d81abd3dfa", "usr/bin/sleep"),
            ("usr/bin/sort", "498a613c3b46d4cde3823730bc2858fa36ec916d7f9c5c9471c2cd8ccfb2c560", "usr/bin/sort"),
            ("usr/bin/split", "370fb09e14129a8ecb5833ae02f56df7e0e1b8feaada4029161d109feb025181", "usr/bin/split"),
            ("usr/bin/stat", "3edb4ce3aff580faae2e28181621f98c7ca1ecc3901426288583e4c88bacb807", "usr/bin/stat"),
            ("usr/bin/sync", "d66160b9c6185170779322aa37f4133309ec8b65874736e825b7d34c5347b085", "usr/bin/sync"),
            ("usr/bin/tac", "023ca407fffa32a7b7407279aa2066d2f5518e39bb0f3fa5f6171ff69afe4087", "usr/bin/tac"),
            ("usr/bin/tail", "9d3b4c4c9f60e389062e77b22493316123b92ff19327d30437e5e4583933a738", "usr/bin/tail"),
            ("usr/bin/tee", "b436767b713dbc7d2213aa77d49710709de6e944fea451674d9f6c96912d6d51", "usr/bin/tee"),
            ("usr/bin/test", "29dfe60e7c5287d0349362ef26c0f6dd7b217abeab953e8247530ddef3ae6de0", "usr/bin/test"),
            ("usr/bin/timeout", "7976e8e48857e7ca08fde1695e867935ad43f6949f205a286fa27ffd1ee25c90", "usr/bin/timeout"),
            ("usr/bin/touch", "a95219a95160120ffe2f418bb4302280da98184d0e08b4e02c1b2459de7efa69", "usr/bin/touch"),
            ("usr/bin/tr", "0af0ba9ebed6f3e93d4ba44f897831687e4595545a084d8af74eddbca31ea178", "usr/bin/tr"),
            ("usr/bin/true", "bf7c7360f1d567ad9dfeee7a8749c601c351a46fd60bb6e735aa65883435590c", "usr/bin/true"),
            ("usr/bin/truncate", "e042d5c51c40ef8b66dc73a46be64ecde250f6760356f8fd120a7904a44dc36a", "usr/bin/truncate"),
            ("usr/bin/uname", "76f61a0c1f44f040454835d45424d0ae740eaf1515709bbfc9b1fc4de6a8ec41", "usr/bin/uname"),
            ("usr/bin/uniq", "f59e76cb8ca911f21b0178ebf7461edf18bc742ae8a42b1f3a4543feb77b6c46", "usr/bin/uniq"),
            ("usr/bin/wc", "31914bd93c191e2d6d81d3aac3ce4cfec21d83679708babc760c42d20e7c4f94", "usr/bin/wc"),
            ("usr/bin/yes", "445bd81373a1da0f91dc96dc6b4b8a5fccce3a5293229ea2c87561f1bea58245", "usr/bin/yes"),
        ],
    },
    Archive {
        name: "dash",
        version: "0.5.12-6ubuntu5",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/d/dash/dash_0.5.12-6ubuntu5_arm64.deb",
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
        version: "1:3.10-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/d/diffutils/diffutils_3.10-1build1_arm64.deb",
        sha256: "701c359987d41f5ed649e1c93850af242ead4b861ea5f3da5ed097dfd5916270",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/cmp", "e7a3863a965c20d9b4beaad4736ff4406108bb88ba2d09a122c931ca246a0db4", "usr/bin/cmp"),
            ("usr/bin/diff", "8a4e71dc45f025517c4df4bb4ff97e671754dbe6eb365f71cfbb57c6aad3cf20", "usr/bin/diff"),
        ],
    },
    Archive {
        name: "findutils",
        version: "4.9.0-5build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/f/findutils/findutils_4.9.0-5build1_arm64.deb",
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
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/grep/grep_3.11-4build1_arm64.deb",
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
        version: "1.12-1ubuntu3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/gzip/gzip_1.12-1ubuntu3_arm64.deb",
        sha256: "f5e58ece5f9bbe6b90c6692d08ade8af050b6673e112b5ae29c8b415cecf3ffc",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/gunzip", "55c2f67ca4c3cca0ebac659f0075461dd671ec4937ecd6c71123bb49ed322ebd", "usr/bin/gunzip"),
            ("usr/bin/gzip", "1a00ba97fa8878c4e9a6e728eca3c6765ca8a31f33f55726f3571d5fb95601da", "usr/bin/gzip"),
            ("usr/bin/zcat", "f0b4d86b6a10064b7f2f41a452ab5437f61d4f17d8b1ab3488f3f345519f4f8d", "usr/bin/zcat"),
        ],
    },
    Archive {
        name: "jq",
        version: "1.7.1-3build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/j/jq/jq_1.7.1-3build1_arm64.deb",
        sha256: "5d41870b5e22674b0919078c101894cbc1b29a9dfb4d0b234d41b9effc9f8ce0",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/jq", "1db60a59f97766b3df3c13959a442f9849d658b80628a3124004443b596ab826", "usr/bin/jq"),
        ],
    },
    Archive {
        name: "less",
        version: "590-2ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/l/less/less_590-2ubuntu2_arm64.deb",
        sha256: "e3952081e47f611e911484d5ed1e620cafbc89a22219f54af6307bb46338d6f3",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/less", "4ab78cc0057835eca638e7b4dbe9af753652e1064889b05d735070242c62d752", "usr/bin/less"),
        ],
    },
    Archive {
        name: "libacl1",
        version: "2.3.2-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/a/acl/libacl1_2.3.2-1build1_arm64.deb",
        sha256: "9085ce0c1a9ff8da0ffdbfa3aaf34c2f7504c46ba17198d3a6b9c968398ce495",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libacl.so.1", "a666c735fee97b39a6cc03c3beeae1773f6a80794b8d07a7f94f495433ef40f6", "usr/lib/aarch64-linux-gnu/libacl.so.1.1.2302"),
        ],
    },
    Archive {
        name: "libattr1",
        version: "1:2.5.2-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/a/attr/libattr1_2.5.2-1build1_arm64.deb",
        sha256: "a1258f17a222fef2125baec48cef37946cdcbf51a92ce02cfbc51088ec680d3d",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libattr.so.1", "dd776b7d7e606a840fd9c79f1c0ffd7fdd4776727138eb046b357d47eeccbb79", "usr/lib/aarch64-linux-gnu/libattr.so.1.1.2502"),
        ],
    },
    Archive {
        name: "libc6",
        version: "2.39-0ubuntu8",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/glibc/libc6_2.39-0ubuntu8_arm64.deb",
        sha256: "04d7cb73e608b41713b63ef915577f7f5d75e95b1b33174e82e05687fdb6cfaf",
        #[rustfmt::skip]
        files: &[
            ("lib/ld-linux-aarch64.so.1", "bd29514c1b45cc29b152011dd7c504e00dce240c19e4dd120196053873af9180", "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"),
            ("usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "bd29514c1b45cc29b152011dd7c504e00dce240c19e4dd120196053873af9180", "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"),
            ("usr/lib/aarch64-linux-gnu/libc.so.6", "9afdc5d81e698fae93da3d7f244c248ea9850c88002c4041314d46d6f42eba33", "usr/lib/aarch64-linux-gnu/libc.so.6"),
            ("usr/lib/aarch64-linux-gnu/libm.so.6", "73339d71a889a70ac3f2b882b1fdd463ecf7896226bf12d1319edc63948c47fd", "usr/lib/aarch64-linux-gnu/libm.so.6"),
        ],
    },
    Archive {
        name: "libgcc-s1",
        version: "14-20240412-0ubuntu1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/gcc-14/libgcc-s1_14-20240412-0ubuntu1_arm64.deb",
        sha256: "bb1c262f2ac9aeb357d3344a06f22f1057306694f6200896775a03ecced08b13",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libgcc_s.so.1", "2a417ca4e1da148b874d510c5356c2652eb934dd761a138454aefbeb61539fa2", "usr/lib/aarch64-linux-gnu/libgcc_s.so.1"),
        ],
    },
    Archive {
        name: "libgmp10",
        version: "2:6.3.0+dfsg-2ubuntu6",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/gmp/libgmp10_6.3.0+dfsg-2ubuntu6_arm64.deb",
        sha256: "8b09803a6318428836ed522f8891edb2a7cf3197433d6aa1bbdedcd07d4124db",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libgmp.so.10", "00f2c07fa3d2cea34ad9ad77ed5d203d247b3dae231874a67341264d6553a789", "usr/lib/aarch64-linux-gnu/libgmp.so.10.5.0"),
        ],
    },
    Archive {
        name: "libjq1",
        version: "1.7.1-3build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/j/jq/libjq1_1.7.1-3build1_arm64.deb",
        sha256: "95d05fa2db72a77721f571e7f89a4a3144927a844e87395c67de1cf54217b248",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libjq.so.1", "422e58d01a7ad7efd84535ca6499f70b040b92f04ca0ce2c80a0743df9eab761", "usr/lib/aarch64-linux-gnu/libjq.so.1.0.4"),
        ],
    },
    Archive {
        name: "libonig5",
        version: "6.9.9-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/libo/libonig/libonig5_6.9.9-1build1_arm64.deb",
        sha256: "12044a8919f3aae339652bfcd8b424245d6606a6124ae3ce08682485c12b124f",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libonig.so.5", "f30e3f30287be9fa0ecd115787c37a2f766c4352eab51b5db805f3d4b1cba0b4", "usr/lib/aarch64-linux-gnu/libonig.so.5.4.0"),
        ],
    },
    Archive {
        name: "libpcre2-8-0",
        version: "10.42-4ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/p/pcre2/libpcre2-8-0_10.42-4ubuntu2_arm64.deb",
        sha256: "9ebb6ce8788d75beeb127ee13ebd28746511cf6f2d0499cab5f8f031858152ee",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libpcre2-8.so.0", "10539d8fd15b2ed45309a7a58db3da8c5b6d286cbd06f390609312dccef4eec6", "usr/lib/aarch64-linux-gnu/libpcre2-8.so.0.11.2"),
        ],
    },
    Archive {
        name: "libselinux1",
        version: "3.5-2ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/libs/libselinux/libselinux1_3.5-2ubuntu2_arm64.deb",
        sha256: "07a4937bc8eb5a30373a6dcbd54f72761981d4dc342cd62b2e5fb5efe7f0b9b7",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libselinux.so.1", "dc82279772bfeba6b1a9f325c22bfec9e35559bfccd253b110da0469663e2b84", "usr/lib/aarch64-linux-gnu/libselinux.so.1"),
        ],
    },
    Archive {
        name: "libssl3t64",
        version: "3.0.13-0ubuntu3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3_arm64.deb",
        sha256: "d2207f12435060893997880a34d7ed91d14e163862d5d1394d51918d0723d7e0",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libcrypto.so.3", "136996fb4f53b67b36aafb93a37721bc2965fb95ae02cc8477d5fc0374c56156", "usr/lib/aarch64-linux-gnu/libcrypto.so.3"),
        ],
    },
    Archive {
        name: "libtinfo6",
        version: "6.4+20240113-1ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/n/ncurses/libtinfo6_6.4+20240113-1ubuntu2_arm64.deb",
        sha256: "e8d06277be81d0f6e7d49ce796a477a9fc88e755bf3048e0afe44fc14a310b72",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/aarch64-linux-gnu/libtinfo.so.6", "7bbaee1535d845b4baf8323e75f25cb58d3bcab18bd1bc5b231932a17bc029e8", "usr/lib/aarch64-linux-gnu/libtinfo.so.6.4"),
        ],
    },
    Archive {
        name: "mawk",
        version: "1.3.4.20240123-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/m/mawk/mawk_1.3.4.20240123-1build1_arm64.deb",
        sha256: "a6fa75e49de6327ccdbf664e905cde229df77116a966c310e81c778eba756dca",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/awk", "38a07fb3962f22f50f09ed60bb7cc945053f25cd48519b974e597c4ee7a97a0c", "usr/bin/mawk"),
            ("usr/bin/mawk", "38a07fb3962f22f50f09ed60bb7cc945053f25cd48519b974e597c4ee7a97a0c", "usr/bin/mawk"),
        ],
    },
    Archive {
        name: "patch",
        version: "2.7.6-7build3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/p/patch/patch_2.7.6-7build3_arm64.deb",
        sha256: "29c96f8e8cd1f6470c7a13cfd76d4127a977d849f83d616648369fd87c0a6907",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/patch", "1b04b2a8dffbcfa9d75d17eb386a73f271415142d4e48baab2acfc10b1cca8f5", "usr/bin/patch"),
        ],
    },
    Archive {
        name: "ripgrep",
        version: "14.1.0-1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/universe/r/rust-ripgrep/ripgrep_14.1.0-1_arm64.deb",
        sha256: "71fe8a5667bc87d2bca175a3426c6ec518e0679cc821d23ae7056de7096f04de",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/rg", "51407f46525cf368f99011044fae7aa00912dce6467731f97bb7cf423e2bd702", "usr/bin/rg"),
        ],
    },
    Archive {
        name: "sed",
        version: "4.9-2build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/s/sed/sed_4.9-2build1_arm64.deb",
        sha256: "fdcaa3eaaaa511ec87d7847622aa4036d56f17f251c48b4113b515f589a0b121",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/sed", "875bbfa64ca563363629ce4aa4778e937e48ffc668562a798159095dcaf365be", "usr/bin/sed"),
        ],
    },
    Archive {
        name: "tar",
        version: "1.35+dfsg-3build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/t/tar/tar_1.35+dfsg-3build1_arm64.deb",
        sha256: "2df76253d79fd27b8e10b4b1426e2a229c1f374406a80607878eb66bdc1edcf6",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/tar", "867ff0dfd2d702cfebcff6a64eee5835c928fe359b9deced92e442211362d16d", "usr/bin/tar"),
        ],
    },
];

pub const PREVIEW_1_X86_64: &[Archive] = &[
    Archive {
        name: "bash",
        version: "5.2.21-2ubuntu4",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/b/bash/bash_5.2.21-2ubuntu4_amd64.deb",
        sha256: "73de311a21e094e29ac01527d2b52226cc87fde0a5b57032902251b426d92c66",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/bash", "bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1", "usr/bin/bash"),
        ],
    },
    Archive {
        name: "coreutils",
        version: "9.4-3ubuntu6",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/c/coreutils/coreutils_9.4-3ubuntu6_amd64.deb",
        sha256: "0d19c3e94f04ff1aafde46701fe1783da0a068a4904adc3794c30140f1aaeb8f",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/base64", "40e5639fa360b47ffb5f512c0644280dc6f7fdb7a3141e1df11bab4bb4253d60", "usr/bin/base64"),
            ("usr/bin/basename", "13ee3a2036d5ebaf1dcc940f563bd9fbaaf79f8f4a4d94821a52a7191bf22e95", "usr/bin/basename"),
            ("usr/bin/cat", "dda0961715677dff3cd560e1933379c0eca73c0b6e19fef2737492ebc1de1700", "usr/bin/cat"),
            ("usr/bin/chmod", "f162501708c719c786ddceb78c2cc3b48dc2e33683114da199223c978bd62324", "usr/bin/chmod"),
            ("usr/bin/comm", "d95aaaff03f2bb1fb9e475c975af6f6845a5bfae5332fb3e80443fcc63f41e27", "usr/bin/comm"),
            ("usr/bin/cp", "2e17fe58f9bd77232d9565a503fb43f20bdc2206a3c6bf0d841071a1da6efd35", "usr/bin/cp"),
            ("usr/bin/csplit", "30a51333821c76e840ceae0f3165cde483db933672a8b3643aa3b20a0ff2a357", "usr/bin/csplit"),
            ("usr/bin/cut", "e7b6384461bc020f30bbfa21e932eaaeccc282f73b77b6721f451d442231d202", "usr/bin/cut"),
            ("usr/bin/date", "570f4d0df87a59cb75490671d7b3eac88671ad72bbc194540c713d2fa2be573b", "usr/bin/date"),
            ("usr/bin/dd", "51f8ce55882af86c5c9ffd9f1b1ecafec4549e94c6deef6c28e74229dcdc7fb2", "usr/bin/dd"),
            ("usr/bin/df", "c6328e689687f3469cda78a836d99e30f9fede268146f23398ee07cef7034e84", "usr/bin/df"),
            ("usr/bin/dirname", "a4971d130c32ab627ced7aae414fe32304159b31df2c86ace516eef795e91a14", "usr/bin/dirname"),
            ("usr/bin/du", "ea80a98104973f74439085c07941b62eb583089b2be5f784aa01db3ef0ac3d0b", "usr/bin/du"),
            ("usr/bin/echo", "75775b3c920d5c6686814bfb4c270e4d186c1155fb9136c9400581f9ef535835", "usr/bin/echo"),
            ("usr/bin/env", "1490a663e7312c4347987b2e12d7d73950ed1e9a322449daf8e4836660396e31", "usr/bin/env"),
            ("usr/bin/expr", "a872f57f9836f87abf697f26f6e86e574618c143d3a5e9d6383e9c682b7a89b0", "usr/bin/expr"),
            ("usr/bin/false", "3dde3116642bc3649c61165127edcb9939767b3014e4d01ebfc2dc190143dc59", "usr/bin/false"),
            ("usr/bin/fold", "7557f6e2aa10136909626c825d3c6145b3c43d1bfcc769d49721d540bda35dd2", "usr/bin/fold"),
            ("usr/bin/head", "f3e0bed1ad6f878e8f5518d4ed757357c6856f33bd553cb443003dc2f496723c", "usr/bin/head"),
            ("usr/bin/id", "5a5817d18b918a366ef4c07e2806e0aeb3d9b144ff90c036f0a4a94f347a96fc", "usr/bin/id"),
            ("usr/bin/join", "befed6b9e0e641e5b9b3e109f5bb522bdd23e5cdf973df5671cb0ab1cfbe368c", "usr/bin/join"),
            ("usr/bin/ln", "4a69330163565546dcea5c08c930291ee2576ef532832ddb99df450a385113ad", "usr/bin/ln"),
            ("usr/bin/ls", "1bea8094b78a3910345d80af3d182390fda07ae5788352651eb7773505dc39af", "usr/bin/ls"),
            ("usr/bin/md5sum", "1b1a21e57e2edb7fa0cb4c9e3d24e9867cbd2edbb92f48682a1cab5abeb6d968", "usr/bin/md5sum"),
            ("usr/bin/mkdir", "27f01f0f33fe6cee575f8f4f570b0695ba6f3eb33359b282c5a1152174f31e76", "usr/bin/mkdir"),
            ("usr/bin/mktemp", "f580f6b40b1c1c8f515fa45ac794ea784fea5370d17888339c1cd9b7213d5589", "usr/bin/mktemp"),
            ("usr/bin/mv", "cbb3b945526115f913573c5f2bccf3e1b51c51aace3ba95c18fc30128d9b282d", "usr/bin/mv"),
            ("usr/bin/nice", "9ef32a9cb2b468870f49924828fa0a14267a0f24c3bfa840ef9ace1d069704d4", "usr/bin/nice"),
            ("usr/bin/nl", "7f6e4e69129a713aa1c05eb729e9e9145a5d5582167670830ed4678d324d8c72", "usr/bin/nl"),
            ("usr/bin/nproc", "a9ee7e5218271aa7d500256441ae7f2114243e0e8d915cc06bdef39d4fab9ebf", "usr/bin/nproc"),
            ("usr/bin/od", "6f6799b93cc2b79d8ead3175c8500e4d193f3f273198c87d436d9a28afb2f2e0", "usr/bin/od"),
            ("usr/bin/paste", "1f9187ee6958e01ba629d8449154c26cec74cd6976876ee04bb94e45ad4df8e0", "usr/bin/paste"),
            ("usr/bin/printenv", "ee8786619f1dddc92d5fc830788b2e4b2cf853b69c1cbfbb0e52cdefe9cf964d", "usr/bin/printenv"),
            ("usr/bin/printf", "02d94798fa136959ce5b997b1c1345e22ad6ac39cffdceb5ab030eb5b8659cde", "usr/bin/printf"),
            ("usr/bin/pwd", "7a72ec63d0e2552e6113c67f068368fa65c9cad6fbd03258a36b6835a34cb879", "usr/bin/pwd"),
            ("usr/bin/readlink", "50ed90349234d4db9575c4945f20467666387695a4abf619f14066d097700891", "usr/bin/readlink"),
            ("usr/bin/realpath", "7150f0dbd25ec38d112360119d31a3abb6d60f6c1b4fb3a59f627bc7922aec89", "usr/bin/realpath"),
            ("usr/bin/rm", "8e3faaa5eb4a2a4d0e2788fe442bcac6d604be5a0c5a9f09d08f06e3a3fcf570", "usr/bin/rm"),
            ("usr/bin/rmdir", "9a9a290bebc3a7bf96d5a8923a8ed03b89bc3534196ede2bb6d7ece5b40eb618", "usr/bin/rmdir"),
            ("usr/bin/seq", "8bebfe3b1aaa672679bb40c173b7d101fc690a65462ab349e622a2b198bc6e73", "usr/bin/seq"),
            ("usr/bin/sha256sum", "f293048f656688883ee919eb3f4b12926aaa13362de0eb6e3b5716b915b18b35", "usr/bin/sha256sum"),
            ("usr/bin/sleep", "4a193eb6f25eecf27bad523cb8a53ec4d40775eb498f44760b19bfc421cc90aa", "usr/bin/sleep"),
            ("usr/bin/sort", "ee2d0669d4033ef13a5f0141b77799aec696da3df7f6464dfd0c67601f91f077", "usr/bin/sort"),
            ("usr/bin/split", "0689b44064c892b5cb11f710c8fd86c79308965511afe630feec883bcb7b3e88", "usr/bin/split"),
            ("usr/bin/stat", "708bae43fa1b9ca0c507e026566dc151852e935db3fa9e292ac4a5f3e42f76cc", "usr/bin/stat"),
            ("usr/bin/sync", "287be64fc27d5ce609eb8407d9e44c44c8a808a4b615b8369f4ca14d9d4c19d4", "usr/bin/sync"),
            ("usr/bin/tac", "5763f0f6e69b5e415d4106fb78123040f2f7b014c76f1693c34b82d2bed444b9", "usr/bin/tac"),
            ("usr/bin/tail", "80f08f3d456c221b584dfecd607025b7883047f586761bb2e1d04738b7513d39", "usr/bin/tail"),
            ("usr/bin/tee", "b881898ddde6c9be9ddb2ad315ce7ac78e08889da2326f46e341e06b22fc47e5", "usr/bin/tee"),
            ("usr/bin/test", "52b0ca5cef7e104ad5e0a8a29bd1522c205cc8404e46e153e5afc54605857c4d", "usr/bin/test"),
            ("usr/bin/timeout", "2ee918a5358c0388719e710134bc32cffb934f4bd2a8fb9beb86ef4d6ec8bd8a", "usr/bin/timeout"),
            ("usr/bin/touch", "8b0047b0de380f0bac3855400263214e33fbc2995b5637e9104a9de3f738ec82", "usr/bin/touch"),
            ("usr/bin/tr", "c9922d03a2125b71d4a0dc6045c4a26681006383227c060ef37e6072c45d7aef", "usr/bin/tr"),
            ("usr/bin/true", "7e419b0d95e2ae12993878ad13ad4b911ce5464c15cde7a6adce2fca7ee22706", "usr/bin/true"),
            ("usr/bin/truncate", "bd25263079cc31ac333b9d827d74a6e9a4d1fa9fcc3ca620a0a6f3879e07671c", "usr/bin/truncate"),
            ("usr/bin/uname", "ca548e23cdccdf65e6d15b9f181f94a51d817edb60e83cd7013fab0e2a18568f", "usr/bin/uname"),
            ("usr/bin/uniq", "1d8440219175d7cbb52ec537b8085333824dc388dc4d92a98adaddbc0f9e5cbd", "usr/bin/uniq"),
            ("usr/bin/wc", "4c90e928fc25f2a67074b79b591b5ad8390be143927c7acd004f1c691ae914ef", "usr/bin/wc"),
            ("usr/bin/yes", "5c4d18e5f2da4cfe822814a36865626198544088ff07033c870abbb11c53961c", "usr/bin/yes"),
        ],
    },
    Archive {
        name: "dash",
        version: "0.5.12-6ubuntu5",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/d/dash/dash_0.5.12-6ubuntu5_amd64.deb",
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
        version: "1:3.10-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/d/diffutils/diffutils_3.10-1build1_amd64.deb",
        sha256: "f9b8ff6528114ba4c6a9ec94570c838a266f9f196969ae08f310725fa830d958",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/cmp", "e10750ef3db9bd3595d3cbb1e25bcfd6a964dc6aa0ba9561034067913ee1cc04", "usr/bin/cmp"),
            ("usr/bin/diff", "4d57f4cdb814475fb6fee307ef007fcb2fbc0f03d73a129356dcec4484b2a1fa", "usr/bin/diff"),
        ],
    },
    Archive {
        name: "findutils",
        version: "4.9.0-5build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/f/findutils/findutils_4.9.0-5build1_amd64.deb",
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
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/grep/grep_3.11-4build1_amd64.deb",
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
        version: "1.12-1ubuntu3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/gzip/gzip_1.12-1ubuntu3_amd64.deb",
        sha256: "d38bb6657d6bd909422ec862c268fb44256eb50df27a8229ceb525cdfafe92a4",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/gunzip", "55c2f67ca4c3cca0ebac659f0075461dd671ec4937ecd6c71123bb49ed322ebd", "usr/bin/gunzip"),
            ("usr/bin/gzip", "99873309b1f3197f3b4e6014c9c32b0c3ed75a3c66eeaaf42833be3941d28b17", "usr/bin/gzip"),
            ("usr/bin/zcat", "f0b4d86b6a10064b7f2f41a452ab5437f61d4f17d8b1ab3488f3f345519f4f8d", "usr/bin/zcat"),
        ],
    },
    Archive {
        name: "jq",
        version: "1.7.1-3build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/j/jq/jq_1.7.1-3build1_amd64.deb",
        sha256: "36276dcac711c742776377001886f5a72293391446b5d5e7646541336f2234aa",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/jq", "ffad3f8668bf0c05aa08fec41626c1d2da42d2b009cd9b0ff96a9a9f0f8a9722", "usr/bin/jq"),
        ],
    },
    Archive {
        name: "less",
        version: "590-2ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/l/less/less_590-2ubuntu2_amd64.deb",
        sha256: "e8560662fbf944dd4a4348faa0d8b4652fbc24939e6fe4ac06c0bdf946f9f935",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/less", "364042200011d42a6e2468f4380ecb7fc9fa98424d723c061511d2ed4d06912d", "usr/bin/less"),
        ],
    },
    Archive {
        name: "libacl1",
        version: "2.3.2-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/a/acl/libacl1_2.3.2-1build1_amd64.deb",
        sha256: "892dd9edaded972367e19713e5b0a3144409d9ef6613da5b7734a56f8e8f582b",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libacl.so.1", "ba442836b16175d51fd1497753e4dafb42d29d2e7d47f0ec6fe7ce97a68ad647", "usr/lib/x86_64-linux-gnu/libacl.so.1.1.2302"),
        ],
    },
    Archive {
        name: "libattr1",
        version: "1:2.5.2-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/a/attr/libattr1_2.5.2-1build1_amd64.deb",
        sha256: "204e45dde86d1cf762114bd91fdab9d820de08e3da8216c7b25382924a96aa9f",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libattr.so.1", "7df9f6f2b25c7a08d22d1aeedaf8df1a37b46f62d7078c6817aa7b159262c543", "usr/lib/x86_64-linux-gnu/libattr.so.1.1.2502"),
        ],
    },
    Archive {
        name: "libc6",
        version: "2.39-0ubuntu8",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/glibc/libc6_2.39-0ubuntu8_amd64.deb",
        sha256: "af36c7ac770770fe3d3c10e85d6bc538e76e57570ba7db7d397fb9f654783ef3",
        #[rustfmt::skip]
        files: &[
            ("lib64/ld-linux-x86-64.so.2", "1d7133d7b9f94465978b2ae8d21ca3751c8dfaaecaa2d462aeaf1ec50e5c3a90", "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
            ("usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "1d7133d7b9f94465978b2ae8d21ca3751c8dfaaecaa2d462aeaf1ec50e5c3a90", "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
            ("usr/lib/x86_64-linux-gnu/libc.so.6", "269ffadc51484e5e2cbcb9100a5e1cd78a72493c0e3e7b0611a5a4778718d8e9", "usr/lib/x86_64-linux-gnu/libc.so.6"),
            ("usr/lib/x86_64-linux-gnu/libm.so.6", "4e7324196b5d12cc5040d71b17fefb9891d103611f5e66debc7225d1884b0505", "usr/lib/x86_64-linux-gnu/libm.so.6"),
        ],
    },
    Archive {
        name: "libgcc-s1",
        version: "14-20240412-0ubuntu1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/gcc-14/libgcc-s1_14-20240412-0ubuntu1_amd64.deb",
        sha256: "a39efdcaa2245f026dc3254ce14fcff255fc430a17064632b6ba7c5da974a912",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libgcc_s.so.1", "4f502dd464a54d841973a22d6f2585ec548c1950507ab1c89e3efae4f542b2cd", "usr/lib/x86_64-linux-gnu/libgcc_s.so.1"),
        ],
    },
    Archive {
        name: "libgmp10",
        version: "2:6.3.0+dfsg-2ubuntu6",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/g/gmp/libgmp10_6.3.0+dfsg-2ubuntu6_amd64.deb",
        sha256: "649a5ee5f74f0aa1e1b9c4f169eabbae56a79aa5aac51ef733eb9e18700bd8fc",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libgmp.so.10", "9961d507fe570fd8abf58f58a79b4944bf4e64ff44c3b2dea6db4a7f39533c67", "usr/lib/x86_64-linux-gnu/libgmp.so.10.5.0"),
        ],
    },
    Archive {
        name: "libjq1",
        version: "1.7.1-3build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/j/jq/libjq1_1.7.1-3build1_amd64.deb",
        sha256: "aaecde9f29e7485de2e6bb12f1d322b6da7bee5a63914c40b599bce517ef3938",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libjq.so.1", "e0b545b22f50074dfb613679da31ef2e084c4fce095ef8ec63a8307fda050fd1", "usr/lib/x86_64-linux-gnu/libjq.so.1.0.4"),
        ],
    },
    Archive {
        name: "libonig5",
        version: "6.9.9-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/libo/libonig/libonig5_6.9.9-1build1_amd64.deb",
        sha256: "605f42287d2bcb6c84f5a02377c7cd777090c5e857259a4030a571989f19dde2",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libonig.so.5", "373f89146c922f948c69197f80a9b321a2689666de1b70ca3cee09e6f765fa42", "usr/lib/x86_64-linux-gnu/libonig.so.5.4.0"),
        ],
    },
    Archive {
        name: "libpcre2-8-0",
        version: "10.42-4ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/p/pcre2/libpcre2-8-0_10.42-4ubuntu2_amd64.deb",
        sha256: "bb38c38adb4ef548f2851b5cf7f70bbdbcb27d582c17550aa053edb9e4098d84",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libpcre2-8.so.0", "9fb501baf5ceec1ff4c9abb0473492ab4a66893203b932e28dfaa5c73c05e191", "usr/lib/x86_64-linux-gnu/libpcre2-8.so.0.11.2"),
        ],
    },
    Archive {
        name: "libselinux1",
        version: "3.5-2ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/libs/libselinux/libselinux1_3.5-2ubuntu2_amd64.deb",
        sha256: "c0fe6dfac61d458f3e65c4a2bf6a920030a97d2429e33d0b405a8c4a63ef2864",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libselinux.so.1", "169a47096736cdeb5714fa040c30ef80426e439f02a3f4e4137733cbaae1fec5", "usr/lib/x86_64-linux-gnu/libselinux.so.1"),
        ],
    },
    Archive {
        name: "libssl3t64",
        version: "3.0.13-0ubuntu3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3_amd64.deb",
        sha256: "6cde53feabd28f26586a4db2ffb9fc84e7b0598aee15b33bee907b6392a92d24",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libcrypto.so.3", "fd24b7719b3ba32a747604634f05eb672b44fbb1975ff8c5dc139c6834ffcab2", "usr/lib/x86_64-linux-gnu/libcrypto.so.3"),
        ],
    },
    Archive {
        name: "libtinfo6",
        version: "6.4+20240113-1ubuntu2",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/n/ncurses/libtinfo6_6.4+20240113-1ubuntu2_amd64.deb",
        sha256: "53e1e1753729d04cf65b05e6e58abe06e2bb76cc07eff0e1b2a638a638ca209b",
        #[rustfmt::skip]
        files: &[
            ("usr/lib/x86_64-linux-gnu/libtinfo.so.6", "61f693cd7f8e55ad3ab518b20a00c01adb46ef829cf90773c97615a73f99e09b", "usr/lib/x86_64-linux-gnu/libtinfo.so.6.4"),
        ],
    },
    Archive {
        name: "mawk",
        version: "1.3.4.20240123-1build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/m/mawk/mawk_1.3.4.20240123-1build1_amd64.deb",
        sha256: "dc7f7f4dad4b48f6012ea65de3198d8376604afef39f06d65ec6167740e203c9",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/awk", "3850bf893d3f4f8ec462c8b59d6d66fdbbe8ddc0715b3d404d9cc574526b781c", "usr/bin/mawk"),
            ("usr/bin/mawk", "3850bf893d3f4f8ec462c8b59d6d66fdbbe8ddc0715b3d404d9cc574526b781c", "usr/bin/mawk"),
        ],
    },
    Archive {
        name: "patch",
        version: "2.7.6-7build3",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/p/patch/patch_2.7.6-7build3_amd64.deb",
        sha256: "fb7d78ed25c2788a607802270f3c28ac5ed6857bfb6cce9f73ad2cafac9159b3",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/patch", "a7ae8b838a75711c06f86a2a8293dcad85a20b564670a120717e704c436e6f3a", "usr/bin/patch"),
        ],
    },
    Archive {
        name: "ripgrep",
        version: "14.1.0-1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/universe/r/rust-ripgrep/ripgrep_14.1.0-1_amd64.deb",
        sha256: "c5ae63c7bee915b1cfc9f0bd07c55b4ce7f2bcd1133cba4da56719aac26101a4",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/rg", "be2fbcdd985161603bfa268c7647eec670b9e94374f0e972da708d7de670a8fb", "usr/bin/rg"),
        ],
    },
    Archive {
        name: "sed",
        version: "4.9-2build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/s/sed/sed_4.9-2build1_amd64.deb",
        sha256: "a09b856849cf36190f8cd39da33486b14bcaf81b592530b2f3236da17daaad2f",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/sed", "db67d4895f868617bfd19786247ebda7c2f50f4cb3857a987f732a2c267a799e", "usr/bin/sed"),
        ],
    },
    Archive {
        name: "tar",
        version: "1.35+dfsg-3build1",
        from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/main/t/tar/tar_1.35+dfsg-3build1_amd64.deb",
        sha256: "015b65ef176021c1846ec8b6152167d5d266c1949ec30ee3367e95fa2b2ead27",
        #[rustfmt::skip]
        files: &[
            ("usr/bin/tar", "6453fce2cf2dde32b86557bb44f533afb3b5171b59b8d21cc797b9b20d9c7b06", "usr/bin/tar"),
        ],
    },
];
