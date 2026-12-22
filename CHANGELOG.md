# Changelog

## [3.0.4](https://github.com/jr200-labs/keymint/compare/v3.0.3...v3.0.4) (2026-12-22)


### Bug Fixes

* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.161 ([#207](https://github.com/jr200-labs/keymint/issues/207)) ([0a3d1b1](https://github.com/jr200-labs/keymint/commit/0a3d1b16fbec62de4b1242709861b692e14b3093))

## [3.0.3](https://github.com/jr200-labs/keymint/compare/v3.0.2...v3.0.3) (2026-12-22)


### Bug Fixes

* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.159 ([#206](https://github.com/jr200-labs/keymint/issues/206)) ([c13681d](https://github.com/jr200-labs/keymint/commit/c13681d40a6f2b953f7d491ffcdcff442fcb56c4))
* **deps:** update dependency rules_rust to v0.76.2 ([#192](https://github.com/jr200-labs/keymint/issues/192)) ([bbb8858](https://github.com/jr200-labs/keymint/commit/bbb8858fdc022b4c33deca6ea4904926a13f1b25))

## [3.0.2](https://github.com/jr200-labs/keymint/compare/v3.0.1...v3.0.2) (2026-12-22)


### Bug Fixes

* translate repository Variables scopes for GitHub token requests ([#201](https://github.com/jr200-labs/keymint/issues/201)) ([29a43c5](https://github.com/jr200-labs/keymint/commit/29a43c5bab26017e5b717404d98600215dba4cda))

## [3.0.1](https://github.com/jr200-labs/keymint/compare/v3.0.0...v3.0.1) (2026-12-22)


### Bug Fixes

* recognize GitHub repository Actions Variables in registry checks ([#199](https://github.com/jr200-labs/keymint/issues/199)) ([00c2eaf](https://github.com/jr200-labs/keymint/commit/00c2eaffa175336d5244f68b943271c261bba063))

## [3.0.0](https://github.com/jr200-labs/keymint/compare/v2.2.0...v3.0.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* require post-quantum age identities for registry records ([#198](https://github.com/jr200-labs/keymint/issues/198))
* neutral approval header and atomic registry key rotation ([#195](https://github.com/jr200-labs/keymint/issues/195))

### Features

* neutral approval header and atomic registry key rotation ([#195](https://github.com/jr200-labs/keymint/issues/195)) ([adb327e](https://github.com/jr200-labs/keymint/commit/adb327ee4d6f192d8cf7658204c21c845c746669))
* require post-quantum age identities for registry records ([#198](https://github.com/jr200-labs/keymint/issues/198)) ([2d49afc](https://github.com/jr200-labs/keymint/commit/2d49afcf74abcfb02a58acd9e80c10ef90b11c09))


### Bug Fixes

* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.155 ([#191](https://github.com/jr200-labs/keymint/issues/191)) ([2aec7c7](https://github.com/jr200-labs/keymint/commit/2aec7c72f64e02a8826be85cf6e29b63f38f1f26))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.158 ([#197](https://github.com/jr200-labs/keymint/issues/197)) ([af56743](https://github.com/jr200-labs/keymint/commit/af56743aabe8b05b327512b6546eae1289fad8cb))
* **deps:** update rust dependencies ([#193](https://github.com/jr200-labs/keymint/issues/193)) ([a7f1e5f](https://github.com/jr200-labs/keymint/commit/a7f1e5f9be46f7629a47581b7b5df9455814fe83))

## [2.2.0](https://github.com/jr200-labs/keymint/compare/v2.1.2...v2.2.0) (2026-12-21)


### Features

* register encrypted GitHub App credentials with scoped workload access ([#194](https://github.com/jr200-labs/keymint/issues/194)) ([f2bb1e9](https://github.com/jr200-labs/keymint/commit/f2bb1e9940925a458033bb57263e7bc5e16b36a0))


### Bug Fixes

* **build:** refresh the Bzlmod lockfile for rules_rust 0.76.0 ([#188](https://github.com/jr200-labs/keymint/issues/188)) ([8933f20](https://github.com/jr200-labs/keymint/commit/8933f20c0f8b098c21c2585aa91534d1dc0a3f9e))
* **deps:** update dependency bazel to v9.4.0 ([#186](https://github.com/jr200-labs/keymint/issues/186)) ([b94e68f](https://github.com/jr200-labs/keymint/commit/b94e68f92e8ac49b140ea914141d416c8a59ef55))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.152 ([#189](https://github.com/jr200-labs/keymint/issues/189)) ([b8892da](https://github.com/jr200-labs/keymint/commit/b8892da60a2293037ce6e95297b9d974fe321564))
* **deps:** update github-actions ([#190](https://github.com/jr200-labs/keymint/issues/190)) ([7bd9ce9](https://github.com/jr200-labs/keymint/commit/7bd9ce9d6de18087d64cd389413d3dc6cf77aebb))
* **deps:** update peter-evans/create-pull-request action to v8.1.4 ([#184](https://github.com/jr200-labs/keymint/issues/184)) ([6506931](https://github.com/jr200-labs/keymint/commit/6506931ad7560e1698f5ed15e3824226ccf62c5d))
* **deps:** update rust dependencies ([#185](https://github.com/jr200-labs/keymint/issues/185)) ([c4f6731](https://github.com/jr200-labs/keymint/commit/c4f6731385f165c3894773da5c3b5107a3534ebc))

## [2.1.2](https://github.com/jr200-labs/keymint/compare/v2.1.1...v2.1.2) (2026-12-09)


### Build System

* compile the Keymint release image with Bazel ([#177](https://github.com/jr200-labs/keymint/issues/177)) ([4f0071f](https://github.com/jr200-labs/keymint/commit/4f0071f9c8d2d9c8b64a63ddd4b2c917a5954e59))

## [2.1.1](https://github.com/jr200-labs/keymint/compare/v2.1.0...v2.1.1) (2026-12-09)


### Bug Fixes

* restore Keymint JWT signing ([#175](https://github.com/jr200-labs/keymint/issues/175)) ([cf8b06f](https://github.com/jr200-labs/keymint/commit/cf8b06fdc3f1f707e493831e3ba00c1f29f3db6b))

## [2.1.0](https://github.com/jr200-labs/keymint/compare/v2.0.1...v2.1.0) (2026-12-09)


### Features

* **deps:** update rust crate jsonwebtoken to v12 ([#165](https://github.com/jr200-labs/keymint/issues/165)) ([f628ae5](https://github.com/jr200-labs/keymint/commit/f628ae5659f4850d5431afd38263690df2b5e83f))


### Bug Fixes

* **deps:** complete Keymint reqwest 0.13 upgrade ([#173](https://github.com/jr200-labs/keymint/issues/173)) ([8892f38](https://github.com/jr200-labs/keymint/commit/8892f380fe35d1fd0c58302ae7912eba8a2d974f))
* **deps:** repair Keymint dependency updates ([#172](https://github.com/jr200-labs/keymint/issues/172)) ([a32b337](https://github.com/jr200-labs/keymint/commit/a32b3376153d894d7e852bba65c2c34b027d9b15))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.107 ([#166](https://github.com/jr200-labs/keymint/issues/166)) ([10988a8](https://github.com/jr200-labs/keymint/commit/10988a8b6de13be9412b2c05b0024401824dc242))


### Build System

* **bazel:** build and test Keymint in CI ([#170](https://github.com/jr200-labs/keymint/issues/170)) ([071a40f](https://github.com/jr200-labs/keymint/commit/071a40fbbd08d04425dcab455973c13d5a27891e))
* disable Rust debug info in development and tests ([#167](https://github.com/jr200-labs/keymint/issues/167)) ([65bd68f](https://github.com/jr200-labs/keymint/commit/65bd68f003e4abf616873cc14c542217943a2a46))
* move Keymint Rust images to slim Bookworm ([#174](https://github.com/jr200-labs/keymint/issues/174)) ([343bab6](https://github.com/jr200-labs/keymint/commit/343bab6823c0bdada6d180137336c0a0edda94ca))

## [2.0.1](https://github.com/jr200-labs/keymint/compare/v2.0.0...v2.0.1) (2026-11-28)


### Bug Fixes

* accept null scopes in emergency session requests ([#162](https://github.com/jr200-labs/keymint/issues/162)) ([ab24c58](https://github.com/jr200-labs/keymint/commit/ab24c5862e0d3cb5865239d6489fae607fdf8e61))

## [2.0.0](https://github.com/jr200-labs/keymint/compare/v1.14.1...v2.0.0) (2026-11-28)


### ⚠ BREAKING CHANGES

* Keymint now builds with Cargo. The Go source, module, and build tooling have been removed.

### Features

* migrate Keymint to Rust ([#159](https://github.com/jr200-labs/keymint/issues/159)) ([9a38a97](https://github.com/jr200-labs/keymint/commit/9a38a9705a346c45cf31b6cc34fb980597e779eb))


### Bug Fixes

* **deps:** update github-actions ([#156](https://github.com/jr200-labs/keymint/issues/156)) ([def0fc7](https://github.com/jr200-labs/keymint/commit/def0fc772b717df3b9a77e6a8a56ff341f8b5d8e))
* **deps:** update github-actions ([#158](https://github.com/jr200-labs/keymint/issues/158)) ([41cc2c1](https://github.com/jr200-labs/keymint/commit/41cc2c143887a30ec03bd21f1fa7e621c8292b9f))
* **release:** synchronize the generated release config ([#160](https://github.com/jr200-labs/keymint/issues/160)) ([911e084](https://github.com/jr200-labs/keymint/commit/911e08427a14e79e7122471c7bb0624229386fe1))

## [1.14.1](https://github.com/jr200-labs/keymint/compare/v1.14.0...v1.14.1) (2026-11-27)


### Bug Fixes

* harden keymint emergency credential handling ([#154](https://github.com/jr200-labs/keymint/issues/154)) ([45153b1](https://github.com/jr200-labs/keymint/commit/45153b1b23e8a0c8146fe4807b569081f3d0100a))

## [1.14.0](https://github.com/jr200-labs/keymint/compare/v1.13.2...v1.14.0) (2026-11-26)


### Features

* add broker scope policies and operator tooling ([#151](https://github.com/jr200-labs/keymint/issues/151)) ([97df146](https://github.com/jr200-labs/keymint/commit/97df146dc4e7b73194cbbb3c54546340da34feeb))
* **telegram:** instrument owner enrollment and relay calls ([#148](https://github.com/jr200-labs/keymint/issues/148)) ([d119b09](https://github.com/jr200-labs/keymint/commit/d119b09757f9fb5dfec43824bad93ae196f98efd))


### Bug Fixes

* address follow-up credential broker review findings ([#150](https://github.com/jr200-labs/keymint/issues/150)) ([6874930](https://github.com/jr200-labs/keymint/commit/6874930ac0f3f50a4b52acfb5fd86d2b5cdac3d1))
* harden emergency credential recovery and shutdown ([#152](https://github.com/jr200-labs/keymint/issues/152)) ([0a8d35d](https://github.com/jr200-labs/keymint/commit/0a8d35de271b00306f17253cc7724393a6549680))

## [1.13.2](https://github.com/jr200-labs/keymint/compare/v1.13.1...v1.13.2) (2026-11-26)


### Bug Fixes

* address emergency credential review findings ([#146](https://github.com/jr200-labs/keymint/issues/146)) ([e79d2d3](https://github.com/jr200-labs/keymint/commit/e79d2d32b56c0e88d05ae14bb868605671bbb0ce))
* **deps:** update github-actions ([#145](https://github.com/jr200-labs/keymint/issues/145)) ([f26dd4d](https://github.com/jr200-labs/keymint/commit/f26dd4d58d188a3afce80ba2d21a97a7406ec2df))

## [1.13.1](https://github.com/jr200-labs/keymint/compare/v1.13.0...v1.13.1) (2026-11-26)


### Bug Fixes

* **telegram:** render QR codes for padded login tokens ([#143](https://github.com/jr200-labs/keymint/issues/143)) ([b6bd746](https://github.com/jr200-labs/keymint/commit/b6bd746fff7963d799cd69be15eb4e538cafc388))

## [1.13.0](https://github.com/jr200-labs/keymint/compare/v1.12.0...v1.13.0) (2026-11-25)


### Features

* **telegram:** broker owner enrollment and relay key custody ([#141](https://github.com/jr200-labs/keymint/issues/141)) ([acc3322](https://github.com/jr200-labs/keymint/commit/acc332203ca397e6fb9c0b45d7e421a871806b11))


### Bug Fixes

* **deps:** update github-actions ([#139](https://github.com/jr200-labs/keymint/issues/139)) ([0b4d358](https://github.com/jr200-labs/keymint/commit/0b4d3589b1a10e58c8c06f96f792121144d16b94))
* **deps:** update module modernc.org/sqlite to v1.63.0 ([#140](https://github.com/jr200-labs/keymint/issues/140)) ([f7ede48](https://github.com/jr200-labs/keymint/commit/f7ede4803e2620aa6ec77a819daba89fed60766d))

## [1.12.0](https://github.com/jr200-labs/keymint/compare/v1.11.0...v1.12.0) (2026-11-22)


### Features

* **approval:** honor owner-selected REST duration ([#137](https://github.com/jr200-labs/keymint/issues/137)) ([c76a1be](https://github.com/jr200-labs/keymint/commit/c76a1be8fabb54f644ab5b2b67e063dfc989529b))


### Bug Fixes

* **deps:** update github-actions ([#136](https://github.com/jr200-labs/keymint/issues/136)) ([868f57e](https://github.com/jr200-labs/keymint/commit/868f57eed500cdc86094659c4cf30113e71dd578))

## [1.11.0](https://github.com/jr200-labs/keymint/compare/v1.10.1...v1.11.0) (2026-11-21)


### Features

* **approval:** display bounded runtime request reviews ([#134](https://github.com/jr200-labs/keymint/issues/134)) ([e12d8ea](https://github.com/jr200-labs/keymint/commit/e12d8ea55a82c4fda4fae833a465b7a0552bfe09))

## [1.10.1](https://github.com/jr200-labs/keymint/compare/v1.10.0...v1.10.1) (2026-11-21)


### Bug Fixes

* accept 90-minute GitHub emergency profiles ([#132](https://github.com/jr200-labs/keymint/issues/132)) ([5ba73ca](https://github.com/jr200-labs/keymint/commit/5ba73caad7afd1f868be0221f4a226c23cf5b972))

## [1.10.0](https://github.com/jr200-labs/keymint/compare/v1.9.0...v1.10.0) (2026-11-21)


### Features

* add one-use emergency approvals ([#130](https://github.com/jr200-labs/keymint/issues/130)) ([509682b](https://github.com/jr200-labs/keymint/commit/509682bb630c92e9eaf29c88817be6e8c52a69ca))


### Bug Fixes

* **deps:** update actions/create-github-app-token action to v3.3.0 ([#125](https://github.com/jr200-labs/keymint/issues/125)) ([f72b4bd](https://github.com/jr200-labs/keymint/commit/f72b4bddcf51018ccd4b2e7ecb71cb59f8a188f2))
* **deps:** update actions/create-github-app-token action to v3.3.0 ([#128](https://github.com/jr200-labs/keymint/issues/128)) ([f05c107](https://github.com/jr200-labs/keymint/commit/f05c107510c3e858595afa7ca684e7776a956635))
* **deps:** update all non-major dependencies ([#129](https://github.com/jr200-labs/keymint/issues/129)) ([106195f](https://github.com/jr200-labs/keymint/commit/106195f5c391bc15f547856c3bd20788b52b5829))
* **deps:** update github-actions ([#131](https://github.com/jr200-labs/keymint/issues/131)) ([87b2ce7](https://github.com/jr200-labs/keymint/commit/87b2ce7d1ce2348d522fc1ea88ad4b67001c3028))
* **deps:** update module modernc.org/sqlite to v1.61.1 ([#126](https://github.com/jr200-labs/keymint/issues/126)) ([4d0b013](https://github.com/jr200-labs/keymint/commit/4d0b013792303edd151e2386ece7fb7edacca14d))

## [1.9.0](https://github.com/jr200-labs/keymint/compare/v1.8.1...v1.9.0) (2026-10-30)


### Features

* support broker-verified organization secret destinations ([#122](https://github.com/jr200-labs/keymint/issues/122)) ([09a7bdb](https://github.com/jr200-labs/keymint/commit/09a7bdb300e9a9ef213818406753e82e2e19e46f))

## [1.8.1](https://github.com/jr200-labs/keymint/compare/v1.8.0...v1.8.1) (2026-10-29)


### Bug Fixes

* **deps:** update actions/create-github-app-token action to v3.3.0 ([#117](https://github.com/jr200-labs/keymint/issues/117)) ([f9dfe99](https://github.com/jr200-labs/keymint/commit/f9dfe99ca9d43430b9e1cad4c4598dd56078b2d3))
* harden credential lifecycle and complete broker observability ([#118](https://github.com/jr200-labs/keymint/issues/118)) ([754599d](https://github.com/jr200-labs/keymint/commit/754599d071a83e4e0a4239edb6b56abde75efd93))

## [1.8.0](https://github.com/jr200-labs/keymint/compare/v1.7.2...v1.8.0) (2026-10-25)


### Features

* support restricted OAuth emergency sessions ([#115](https://github.com/jr200-labs/keymint/issues/115)) ([a843662](https://github.com/jr200-labs/keymint/commit/a843662b1fb5e708fcc7b9a6d02128a6ae396a03))


### Bug Fixes

* **deps:** update actions/create-github-app-token action to v3.3.0 ([#114](https://github.com/jr200-labs/keymint/issues/114)) ([6dc6a80](https://github.com/jr200-labs/keymint/commit/6dc6a800de8e31e7492ab8a778dc6b0c4a761eba))

## [1.7.2](https://github.com/jr200-labs/keymint/compare/v1.7.1...v1.7.2) (2026-10-24)


### Bug Fixes

* **deps:** update actions/create-github-app-token action to v3.3.0 ([#109](https://github.com/jr200-labs/keymint/issues/109)) ([765ec63](https://github.com/jr200-labs/keymint/commit/765ec63d82b935f426b281823ca0747b0ec7db74))
* **deps:** update actions/create-github-app-token action to v3.3.0 ([#113](https://github.com/jr200-labs/keymint/issues/113)) ([28ab4a2](https://github.com/jr200-labs/keymint/commit/28ab4a2442706ee893a6cbf489919859d170622e))
* **deps:** update all non-major dependencies ([#110](https://github.com/jr200-labs/keymint/issues/110)) ([2387dbc](https://github.com/jr200-labs/keymint/commit/2387dbc20d13f2787421c89cffebf51458caaf74))

## [1.7.1](https://github.com/jr200-labs/keymint/compare/v1.7.0...v1.7.1) (2026-10-11)


### Bug Fixes

* **deps:** update all non-major dependencies ([#107](https://github.com/jr200-labs/keymint/issues/107)) ([894d6c4](https://github.com/jr200-labs/keymint/commit/894d6c4c225a372be8f1149b266e0cb3ff33ed8d))
* **deps:** update all non-major dependencies to v1.47.0 ([#105](https://github.com/jr200-labs/keymint/issues/105)) ([6cdb25f](https://github.com/jr200-labs/keymint/commit/6cdb25f344a1544dde2ab1816a2aa20e2b753226))
* expose actionable installation permission errors ([#108](https://github.com/jr200-labs/keymint/issues/108)) ([39415e3](https://github.com/jr200-labs/keymint/commit/39415e390ddeeffe549eca300d96ee626e078a06))

## [1.7.0](https://github.com/jr200-labs/keymint/compare/v1.6.0...v1.7.0) (2026-09-29)


### Features

* **secrets:** seal shared recoverable release keys ([#100](https://github.com/jr200-labs/keymint/issues/100)) ([f649f76](https://github.com/jr200-labs/keymint/commit/f649f7637d51733e421c63d26f5b7e63cd3bfa15))


### Bug Fixes

* **ci:** update shared release configuration ([#103](https://github.com/jr200-labs/keymint/issues/103)) ([6feaa3d](https://github.com/jr200-labs/keymint/commit/6feaa3d90cf960b5dbbbf2f3112f2b1c935c62cf))
* **deps:** update module modernc.org/sqlite to v1.60.0 ([#99](https://github.com/jr200-labs/keymint/issues/99)) ([1f5b54a](https://github.com/jr200-labs/keymint/commit/1f5b54a1fa7a2045f24583edb7e5a44abf6843b5))
* **deps:** update module modernc.org/sqlite to v1.60.1 ([#101](https://github.com/jr200-labs/keymint/issues/101)) ([b725005](https://github.com/jr200-labs/keymint/commit/b72500596d9d36f1339f44dbaf753988ed3c6fc2))

## [1.6.0](https://github.com/jr200-labs/keymint/compare/v1.5.1...v1.6.0) (2026-09-20)


### Features

* **tokens:** support repository-scoped installation tokens ([#98](https://github.com/jr200-labs/keymint/issues/98)) ([648409e](https://github.com/jr200-labs/keymint/commit/648409eedef755db5383df29d36b2e2d228cd175))


### Bug Fixes

* **deps:** update all non-major dependencies ([#95](https://github.com/jr200-labs/keymint/issues/95)) ([49a69a3](https://github.com/jr200-labs/keymint/commit/49a69a39af806d4f425ab9db43fcf29e301f6a9d))
* **emergency:** generate Kubernetes-safe secret names ([#96](https://github.com/jr200-labs/keymint/issues/96)) ([79d4cea](https://github.com/jr200-labs/keymint/commit/79d4cead6f6391a07031119cd680ac9ddd2df69f))

## [1.5.1](https://github.com/jr200-labs/keymint/compare/v1.5.0...v1.5.1) (2026-09-10)


### Bug Fixes

* allow emergency long polls to complete ([#91](https://github.com/jr200-labs/keymint/issues/91)) ([3ab3ce5](https://github.com/jr200-labs/keymint/commit/3ab3ce510524abe02004083561d7f9805eadca44))
* **deps:** update all non-major dependencies ([#90](https://github.com/jr200-labs/keymint/issues/90)) ([85b39ec](https://github.com/jr200-labs/keymint/commit/85b39ec86f616d9e4d34b3bccc789f01e3c2ad12))
* **deps:** update module github.com/go-webauthn/webauthn to v0.18.1 ([#93](https://github.com/jr200-labs/keymint/issues/93)) ([512cda0](https://github.com/jr200-labs/keymint/commit/512cda01abab431934b498737bae68be94a44c3d))

## [1.5.0](https://github.com/jr200-labs/keymint/compare/v1.4.3...v1.5.0) (2026-09-05)


### Features

* **emergency:** publish durable lifecycle events ([#85](https://github.com/jr200-labs/keymint/issues/85)) ([8e1aeaa](https://github.com/jr200-labs/keymint/commit/8e1aeaa961f25ff25d36cc773a0a33204b6815ea))


### Bug Fixes

* **deps:** update all non-major dependencies ([#83](https://github.com/jr200-labs/keymint/issues/83)) ([c8eea73](https://github.com/jr200-labs/keymint/commit/c8eea73eca9e6ffd487fda3dba682623c017eac1))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.39 ([#84](https://github.com/jr200-labs/keymint/issues/84)) ([a0b022c](https://github.com/jr200-labs/keymint/commit/a0b022cfb67746dd36bbbab6f8402946105b4d05))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.45 ([#87](https://github.com/jr200-labs/keymint/issues/87)) ([a432350](https://github.com/jr200-labs/keymint/commit/a4323505bff3d33af000c0dd74e370388050224a))
* **deps:** update go module directive to v1.27.1 ([#88](https://github.com/jr200-labs/keymint/issues/88)) ([46d4044](https://github.com/jr200-labs/keymint/commit/46d404417ee23854dfaf5de7168892d4327424d6))
* restore configurable Go builder version ([#81](https://github.com/jr200-labs/keymint/issues/81)) ([f58201d](https://github.com/jr200-labs/keymint/commit/f58201d7451598b937ea84c0efdbe2c740efead7))

## [1.4.3](https://github.com/jr200-labs/keymint/compare/v1.4.2...v1.4.3) (2026-08-25)


### Bug Fixes

* build Keymint with Go 1.27 ([#79](https://github.com/jr200-labs/keymint/issues/79)) ([ce80c73](https://github.com/jr200-labs/keymint/commit/ce80c736c13aec7a6a0d1bed6e38eadacac93f51))

## [1.4.2](https://github.com/jr200-labs/keymint/compare/v1.4.1...v1.4.2) (2026-08-24)


### Bug Fixes

* use API server audience for emergency tokens ([#77](https://github.com/jr200-labs/keymint/issues/77)) ([01b62bd](https://github.com/jr200-labs/keymint/commit/01b62bded0c4621e6d27e0b2d9554c19f28a18d8))

## [1.4.1](https://github.com/jr200-labs/keymint/compare/v1.4.0...v1.4.1) (2026-08-24)


### Bug Fixes

* **deps:** update go module directive to v1.27.0 ([#74](https://github.com/jr200-labs/keymint/issues/74)) ([e48c1f0](https://github.com/jr200-labs/keymint/commit/e48c1f0cee6e1b01ea98c5bf10f232d9b165cd21))
* refresh Kubernetes issuer token ([#75](https://github.com/jr200-labs/keymint/issues/75)) ([ae22555](https://github.com/jr200-labs/keymint/commit/ae22555fd3ee0d026f041ce9710e523c18098909))

## [1.4.0](https://github.com/jr200-labs/keymint/compare/v1.3.0...v1.4.0) (2026-08-18)


### Features

* support pluggable emergency authentication ([#72](https://github.com/jr200-labs/keymint/issues/72)) ([c847e07](https://github.com/jr200-labs/keymint/commit/c847e0725f64473e77bae406b279a02784414dee))

## [1.3.0](https://github.com/jr200-labs/keymint/compare/v1.2.1...v1.3.0) (2026-08-18)


### Features

* broker emergency credential sessions ([#70](https://github.com/jr200-labs/keymint/issues/70)) ([0b9f798](https://github.com/jr200-labs/keymint/commit/0b9f798aa504908c4e7eb3f6eb3827fb4f9d2286))


### Bug Fixes

* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.36 ([#65](https://github.com/jr200-labs/keymint/issues/65)) ([9fceea3](https://github.com/jr200-labs/keymint/commit/9fceea37ada07a7d825636d58b493cd931470eba))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.37 ([#67](https://github.com/jr200-labs/keymint/issues/67)) ([8253522](https://github.com/jr200-labs/keymint/commit/8253522d1cf36ef7a15c236b8a947c1b0400a3f5))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.38 ([#69](https://github.com/jr200-labs/keymint/issues/69)) ([710bb7b](https://github.com/jr200-labs/keymint/commit/710bb7b10484bf169f4dd68ca98936c34891885b))
* **deps:** update go module directive to v1.26.6 ([#68](https://github.com/jr200-labs/keymint/issues/68)) ([b065cfb](https://github.com/jr200-labs/keymint/commit/b065cfb91709bbd3bfde08cd95c2ce65de536a32))

## [1.2.1](https://github.com/jr200-labs/keymint/compare/v1.2.0...v1.2.1) (2026-07-27)


### Bug Fixes

* **deps:** update all non-major dependencies ([#58](https://github.com/jr200-labs/keymint/issues/58)) ([0b33196](https://github.com/jr200-labs/keymint/commit/0b331964098d5d902397123468daf09b028287af))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.19 ([#52](https://github.com/jr200-labs/keymint/issues/52)) ([b7222fc](https://github.com/jr200-labs/keymint/commit/b7222fc64e5c7146e2d664675bed526069d497dc))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.20 ([#53](https://github.com/jr200-labs/keymint/issues/53)) ([6d3ec5c](https://github.com/jr200-labs/keymint/commit/6d3ec5c67e108e03444712c12f22b04efc2711ec))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.21 ([#54](https://github.com/jr200-labs/keymint/issues/54)) ([4ce21ff](https://github.com/jr200-labs/keymint/commit/4ce21ffe6577e9c62dd30ac8be9c232035d22ea3))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.23 ([#55](https://github.com/jr200-labs/keymint/issues/55)) ([3daf81a](https://github.com/jr200-labs/keymint/commit/3daf81ae0f9ea777fe4787a993b95cdb99dca916))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.27 ([#56](https://github.com/jr200-labs/keymint/issues/56)) ([a96f642](https://github.com/jr200-labs/keymint/commit/a96f642499786a64d62873dc5577cda90ad5c6de))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.29 ([#57](https://github.com/jr200-labs/keymint/issues/57)) ([aee4344](https://github.com/jr200-labs/keymint/commit/aee4344e73288110e3b6e864487df047e8854376))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.30 ([#59](https://github.com/jr200-labs/keymint/issues/59)) ([1f85ee2](https://github.com/jr200-labs/keymint/commit/1f85ee204fced62a71a466532eee3a02b430563c))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.31 ([#60](https://github.com/jr200-labs/keymint/issues/60)) ([270f905](https://github.com/jr200-labs/keymint/commit/270f905b994a65ccbf0d30eaa5f42a740a74b4a3))
* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.35 ([#62](https://github.com/jr200-labs/keymint/issues/62)) ([b35e5d9](https://github.com/jr200-labs/keymint/commit/b35e5d970932e5aa333bf239bcfd5a2354ef099c))
* **deps:** update module github.com/prometheus/client_golang to v1.24.0 ([#61](https://github.com/jr200-labs/keymint/issues/61)) ([a9e6e50](https://github.com/jr200-labs/keymint/commit/a9e6e50caa725d3b8bd21412e46cf55708f7a02e))
* **deps:** update module github.com/prometheus/client_golang to v1.24.1 ([#63](https://github.com/jr200-labs/keymint/issues/63)) ([d87f2af](https://github.com/jr200-labs/keymint/commit/d87f2afb37fdaff3bc56c74871f6177a9fbf7c5b))
* **deps:** update shared workflow ref ([#46](https://github.com/jr200-labs/keymint/issues/46)) ([d24395e](https://github.com/jr200-labs/keymint/commit/d24395efb069b6309932aa83a1bd3d232bc7539b))
* **deps:** update shared workflow ref ([#48](https://github.com/jr200-labs/keymint/issues/48)) ([7a682c0](https://github.com/jr200-labs/keymint/commit/7a682c0aefcb5419f72846887cb157579fc14096))
* **deps:** update shared workflow ref ([#49](https://github.com/jr200-labs/keymint/issues/49)) ([fb07f87](https://github.com/jr200-labs/keymint/commit/fb07f871e20923aa747c7353ff07e8f4a00f820e))
* **deps:** update shared workflow ref ([#50](https://github.com/jr200-labs/keymint/issues/50)) ([fbdb3b0](https://github.com/jr200-labs/keymint/commit/fbdb3b0cdd4f080b6e6de584a01a063b263a0e78))
* **deps:** update shared workflow ref ([#51](https://github.com/jr200-labs/keymint/issues/51)) ([a35f0d2](https://github.com/jr200-labs/keymint/commit/a35f0d270f85b05e8d03ee8e6e4e3795babd92a8))

## [1.2.0](https://github.com/jr200-labs/keymint/compare/v1.1.3...v1.2.0) (2026-06-19)


### Features

* **deps:** update github-actions to v7 ([#45](https://github.com/jr200-labs/keymint/issues/45)) ([3292169](https://github.com/jr200-labs/keymint/commit/3292169db8d51ef6c636d1c9f24a164fb5ef1a64))


### Bug Fixes

* **deps:** update all non-major dependencies to shared-v0.1.9 ([#43](https://github.com/jr200-labs/keymint/issues/43)) ([b5e97db](https://github.com/jr200-labs/keymint/commit/b5e97dbd50826acdd1e03f56886ff08e48b65650))

## [1.1.3](https://github.com/jr200-labs/keymint/compare/v1.1.2...v1.1.3) (2026-06-08)


### Bug Fixes

* **deps:** update all non-major dependencies ([#41](https://github.com/jr200-labs/keymint/issues/41)) ([e684e49](https://github.com/jr200-labs/keymint/commit/e684e493b9caa5e417a8aa541d6340aebda939db))

## [1.1.2](https://github.com/jr200-labs/keymint/compare/v1.1.1...v1.1.2) (2026-06-06)


### Bug Fixes

* **deps:** update all non-major dependencies to v1.26.4 ([#40](https://github.com/jr200-labs/keymint/issues/40)) ([c29eac3](https://github.com/jr200-labs/keymint/commit/c29eac36e888a3e6f51f2b46c0dc7b4ff76d082c))
* **deps:** update all non-major dependencies to v1.44.0 ([#37](https://github.com/jr200-labs/keymint/issues/37)) ([c0d0861](https://github.com/jr200-labs/keymint/commit/c0d0861d588350fcd1feeb38bf6ecb96db43bab1))

## [1.1.1](https://github.com/jr200-labs/keymint/compare/v1.1.0...v1.1.1) (2026-05-14)


### Bug Fixes

* **deps:** update actions/create-github-app-token action to v3.2.0 ([#35](https://github.com/jr200-labs/keymint/issues/35)) ([2857693](https://github.com/jr200-labs/keymint/commit/28576931e5bfe7332c3b733124ce3fe13dd330ba))

## [1.1.0](https://github.com/jr200-labs/keymint/compare/v1.0.2...v1.1.0) (2026-05-08)


### Features

* **deps:** update actions/checkout action to v6 ([#29](https://github.com/jr200-labs/keymint/issues/29)) ([cf24cdd](https://github.com/jr200-labs/keymint/commit/cf24cdd04c095b24f7470157e61f5e9b2a052934))


### Bug Fixes

* **deps:** update go module directive to v1.26.3 ([#33](https://github.com/jr200-labs/keymint/issues/33)) ([8f3a5f9](https://github.com/jr200-labs/keymint/commit/8f3a5f9c7edb60bd6c88b4550a61c22a0d1a4920))
* **deps:** update module github.com/fsnotify/fsnotify to v1.10.1 ([#32](https://github.com/jr200-labs/keymint/issues/32)) ([65819db](https://github.com/jr200-labs/keymint/commit/65819db52890e887853fa25c8df53aafeffd080c))
* **deps:** update module go.uber.org/zap to v1.28.0 ([#27](https://github.com/jr200-labs/keymint/issues/27)) ([12eada6](https://github.com/jr200-labs/keymint/commit/12eada6b8fb9878bf35844a69e620238cfb62527))

## [1.0.2](https://github.com/jr200-labs/keymint/compare/v1.0.1...v1.0.2) (2026-04-26)


### Bug Fixes

* **ci:** set release-type simple in release-please config ([#25](https://github.com/jr200-labs/keymint/issues/25)) ([38acae6](https://github.com/jr200-labs/keymint/commit/38acae63a0c072d127e4cb1a3e12bbbce9e86656))
* **deps:** update all non-major dependencies ([#22](https://github.com/jr200-labs/keymint/issues/22)) ([f333616](https://github.com/jr200-labs/keymint/commit/f3336165fd1b326f1b0232897b060297ccd4372f))
* **deps:** update module github.com/sony/gobreaker to v2 ([#23](https://github.com/jr200-labs/keymint/issues/23)) ([f04dea1](https://github.com/jr200-labs/keymint/commit/f04dea1952bbfc9c0938da64b6a55df820f44b83))

## [1.0.1](https://github.com/jr200-labs/keymint/compare/v1.0.0...v1.0.1) (2026-04-25)


### Bug Fixes

* **ci:** top-level permissions + correct secret name (build + renovate) ([#19](https://github.com/jr200-labs/keymint/issues/19)) ([cb5b1d9](https://github.com/jr200-labs/keymint/commit/cb5b1d96e6f4c9fa56c2eacbc2c908e82471efc6))

## 1.0.0 (2026-04-25)


### Features

* **config:** add config + sops packages and config-driven mint cli ([93a3d26](https://github.com/jr200-labs/keymint/commit/93a3d26ac6a1560763af629ce4bdd02b89961664))
* **config:** add config + sops packages and config-driven mint cli ([91855fe](https://github.com/jr200-labs/keymint/commit/91855fe1cd72d5cabfe948673ba4a851a0c60a95))
* **credhelper:** implement git credential helper protocol ([#5](https://github.com/jr200-labs/keymint/issues/5)) ([ba48a97](https://github.com/jr200-labs/keymint/commit/ba48a97497fb0e2f203acab38afd64c47ae55bce))
* **mint:** add jwt signing and installation token exchange ([aeba4c2](https://github.com/jr200-labs/keymint/commit/aeba4c2c0c8841d9083fe5722e5e4d3424f54a34))
* **mint:** JWT signing + installation token exchange ([ce7e59a](https://github.com/jr200-labs/keymint/commit/ce7e59aa57e1dc5a9f3b4653350cdc8f61acef59))
* negative tokenreview cache, split livez/readyz, debounced reload ([#14](https://github.com/jr200-labs/keymint/issues/14)) ([c111b74](https://github.com/jr200-labs/keymint/commit/c111b74bdc74e302aee086fe438eaf89b59f035e))
* **observability:** prometheus metrics + opentelemetry tracing ([#8](https://github.com/jr200-labs/keymint/issues/8)) ([272bc5a](https://github.com/jr200-labs/keymint/commit/272bc5a7970756555868320214c2caf52ca7578d))
* operational hardening + project-data scrub ([#7](https://github.com/jr200-labs/keymint/issues/7)) ([f3dd78b](https://github.com/jr200-labs/keymint/commit/f3dd78beac97c533fb7b930516f80ce5bf29dfce))
* scaffold repository skeleton ([82e28ff](https://github.com/jr200-labs/keymint/commit/82e28ff8ef825047c472251d09c850dce217ce98))
* scaffold repository skeleton ([481906f](https://github.com/jr200-labs/keymint/commit/481906f152f55d14f3f8ad86b6d7f20d76bf7200))
* **server:** http service mode with kubernetes tokenreview ([#6](https://github.com/jr200-labs/keymint/issues/6)) ([2494d89](https://github.com/jr200-labs/keymint/commit/2494d8957d68ca62ef6eabf51b6aae2a048d008a))
* token audit fingerprint + ed25519 private key support ([#17](https://github.com/jr200-labs/keymint/issues/17)) ([97073f6](https://github.com/jr200-labs/keymint/commit/97073f6d58705165823f336928e45a1147a7fa04))
* tokenreview cache + hot config reload + github breaker/observability ([#12](https://github.com/jr200-labs/keymint/issues/12)) ([be54cde](https://github.com/jr200-labs/keymint/commit/be54cde65c4a947c8231bc1fd0cd67251e51eb6d))


### Bug Fixes

* address five critical security and availability flaws ([#9](https://github.com/jr200-labs/keymint/issues/9)) ([b07b065](https://github.com/jr200-labs/keymint/commit/b07b0657536e11b36d10af528113fdcee7c5dd53))
* address ten resilience and performance flaws ([#10](https://github.com/jr200-labs/keymint/issues/10)) ([a09d9b9](https://github.com/jr200-labs/keymint/commit/a09d9b92baa729f06157993b0c6d1ea91faa5ccd))
* breaker / cardinality / singleflight context bugs ([#11](https://github.com/jr200-labs/keymint/issues/11)) ([c3a342b](https://github.com/jr200-labs/keymint/commit/c3a342b2a9159e7c845f8a86fbfa36b98d678a22))
* limiter init race / pem-rotation token leak / refresh stampede ([#15](https://github.com/jr200-labs/keymint/issues/15)) ([fd1eab7](https://github.com/jr200-labs/keymint/commit/fd1eab726227758194e1ebcba500bc7a2d385c72))
* per-endpoint isolation, lock-free limiter, bounded caches, RFC bearer ([#18](https://github.com/jr200-labs/keymint/issues/18)) ([3905502](https://github.com/jr200-labs/keymint/commit/39055026d81978174ecd7d20b72fc96980d5bd5c))
* proxy-aware client ip / stale-but-valid token / k8s-safe watcher ([#13](https://github.com/jr200-labs/keymint/issues/13)) ([ed8b9d0](https://github.com/jr200-labs/keymint/commit/ed8b9d040c0d4eeea756e046bd697f5d3e6ba812))
* tri-state tokenreview / non-evicting limiter / fsnotify pem gen ([#16](https://github.com/jr200-labs/keymint/issues/16)) ([93f3336](https://github.com/jr200-labs/keymint/commit/93f33366a2b869661d9ed52b854f10d2ebde87f8))
* use cmd.Println to satisfy errcheck linter ([a1105d2](https://github.com/jr200-labs/keymint/commit/a1105d267966ec4cdd8d41fafd7332127a274aaf))
