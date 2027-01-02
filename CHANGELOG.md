## [0.1.215](https://github.com/act-security-labs/iam-lens/compare/v0.1.214...v0.1.215) (2027-01-02)

## [0.1.214](https://github.com/act-security-labs/iam-lens/compare/v0.1.213...v0.1.214) (2026-12-26)

## [0.1.213](https://github.com/act-security-labs/iam-lens/compare/v0.1.212...v0.1.213) (2026-12-24)

## [0.1.212](https://github.com/act-security-labs/iam-lens/compare/v0.1.211...v0.1.212) (2026-12-19)

## [0.1.211](https://github.com/act-security-labs/iam-lens/compare/v0.1.210...v0.1.211) (2026-12-14)


### Features

* **whoCan:** let a principal scope include the service principals a resource policy names ([#274](https://github.com/act-security-labs/iam-lens/issues/274)) ([405089b](https://github.com/act-security-labs/iam-lens/commit/405089b14fbee456e178bd78cd02474cd7605c2e))

## [0.1.210](https://github.com/act-security-labs/iam-lens/compare/v0.1.209...v0.1.210) (2026-12-12)

## [0.1.209](https://github.com/act-security-labs/iam-lens/compare/v0.1.208...v0.1.209) (2026-12-05)

## [0.1.208](https://github.com/act-security-labs/iam-lens/compare/v0.1.207...v0.1.208) (2026-11-30)


### Bug Fixes

* **whoCan:** keep resource-policy-named principals when a principal scope includes their account ([#270](https://github.com/act-security-labs/iam-lens/issues/270)) ([8106184](https://github.com/act-security-labs/iam-lens/commit/8106184303f071a7364fe72d2851248f346c8b7d))

## [0.1.207](https://github.com/act-security-labs/iam-lens/compare/v0.1.206...v0.1.207) (2026-11-28)

## [0.1.206](https://github.com/act-security-labs/iam-lens/compare/v0.1.205...v0.1.206) (2026-11-26)


### Bug Fixes

* share identical condition and grant values across whoCan allowed results ([#267](https://github.com/act-security-labs/iam-lens/issues/267)) ([1f95010](https://github.com/act-security-labs/iam-lens/commit/1f95010d25530e09fd64eba3c7a921c1ec264ebe))

## [0.1.205](https://github.com/act-security-labs/iam-lens/compare/v0.1.204...v0.1.205) (2026-11-21)

## [0.1.204](https://github.com/act-security-labs/iam-lens/compare/v0.1.203...v0.1.204) (2026-11-15)


### Bug Fixes

* allow wildcard-only OAI simulations ([#260](https://github.com/act-security-labs/iam-lens/issues/260)) ([2dbd9eb](https://github.com/act-security-labs/iam-lens/commit/2dbd9ebec056687b0ff8054f7058cf9b2d194ec6))

## [0.1.203](https://github.com/act-security-labs/iam-lens/compare/v0.1.202...v0.1.203) (2026-11-14)

## [0.1.202](https://github.com/act-security-labs/iam-lens/compare/v0.1.201...v0.1.202) (2026-11-13)


### Features

* model CloudFront origin access identity requests ([#257](https://github.com/act-security-labs/iam-lens/issues/257)) ([3cf7392](https://github.com/act-security-labs/iam-lens/commit/3cf73928609b40827c716095b16dd6ed164baa29))

## [0.1.201](https://github.com/act-security-labs/iam-lens/compare/v0.1.200...v0.1.201) (2026-11-13)


### Bug Fixes

* preserve correlated condition alternatives ([#256](https://github.com/act-security-labs/iam-lens/issues/256)) ([9d10568](https://github.com/act-security-labs/iam-lens/commit/9d10568d48b78073dfd84036f9d7c5435261d895))

## [0.1.200](https://github.com/act-security-labs/iam-lens/compare/v0.1.199...v0.1.200) (2026-11-12)


### Bug Fixes

* preserve durable execution tag uncertainty ([#255](https://github.com/act-security-labs/iam-lens/issues/255)) ([701a359](https://github.com/act-security-labs/iam-lens/commit/701a359f85bc3bc0494389477156fe12987685b1))

## [0.1.199](https://github.com/act-security-labs/iam-lens/compare/v0.1.198...v0.1.199) (2026-11-12)


### Bug Fixes

* use parent function tags for qualified Lambda resources ([#254](https://github.com/act-security-labs/iam-lens/issues/254)) ([f2eb2ee](https://github.com/act-security-labs/iam-lens/commit/f2eb2ee0ad7a0945abbc070952987848a0080614))

## [0.1.198](https://github.com/act-security-labs/iam-lens/compare/v0.1.197...v0.1.198) (2026-11-11)


### Features

* support caller-supplied resource tags ([#253](https://github.com/act-security-labs/iam-lens/issues/253)) ([c57590c](https://github.com/act-security-labs/iam-lens/commit/c57590c01d5e100f3d0f071a75d86618a8892287))

## [0.1.197](https://github.com/act-security-labs/iam-lens/compare/v0.1.196...v0.1.197) (2026-11-09)


### Bug Fixes

* stagger dependency update schedule ([#252](https://github.com/act-security-labs/iam-lens/issues/252)) ([0a9bb08](https://github.com/act-security-labs/iam-lens/commit/0a9bb080dbaa65a3842985cade6f3877559f86af))

## [0.1.196](https://github.com/act-security-labs/iam-lens/compare/v0.1.195...v0.1.196) (2026-11-09)


### Features

* return undefined from getManagedPolicy and getOrgPolicy when no document is stored ([#249](https://github.com/act-security-labs/iam-lens/issues/249)) ([0fc7bef](https://github.com/act-security-labs/iam-lens/commit/0fc7bef721e5f3a7e0bd6331d1235a5d62a887dc))

## [0.1.195](https://github.com/act-security-labs/iam-lens/compare/v0.1.194...v0.1.195) (2026-11-08)


### Bug Fixes

* model S3 resource account in discovery ([#251](https://github.com/act-security-labs/iam-lens/issues/251)) ([4369d73](https://github.com/act-security-labs/iam-lens/commit/4369d73e5fffa8f8724dd43fab5aa3a051cd1754))

## [0.1.194](https://github.com/act-security-labs/iam-lens/compare/v0.1.193...v0.1.194) (2026-11-08)

## [0.1.193](https://github.com/act-security-labs/iam-lens/compare/v0.1.192...v0.1.193) (2026-11-04)


### Bug Fixes

* preserve empty principal index ranges ([#248](https://github.com/act-security-labs/iam-lens/issues/248)) ([88a15b7](https://github.com/act-security-labs/iam-lens/commit/88a15b76e09f90e02dd5d75ad56a8797cbdacbb5))

## [0.1.192](https://github.com/act-security-labs/iam-lens/compare/v0.1.191...v0.1.192) (2026-11-04)


### Bug Fixes

* handle BitSet range boundary decoding ([#247](https://github.com/act-security-labs/iam-lens/issues/247)) ([971c7c0](https://github.com/act-security-labs/iam-lens/commit/971c7c03b8ee783b8d3c71fccff7ae8e57f0372b))

## [0.1.191](https://github.com/act-security-labs/iam-lens/compare/v0.1.190...v0.1.191) (2026-11-04)


### Bug Fixes

* default null S3 security metadata ([#246](https://github.com/act-security-labs/iam-lens/issues/246)) ([2d50363](https://github.com/act-security-labs/iam-lens/commit/2d50363c852ed02e1e413ca083c3ef68a9e1be1f))

## [0.1.190](https://github.com/act-security-labs/iam-lens/compare/v0.1.189...v0.1.190) (2026-11-04)


### Bug Fixes

* handle null bucket region metadata ([#245](https://github.com/act-security-labs/iam-lens/issues/245)) ([cb56335](https://github.com/act-security-labs/iam-lens/commit/cb5633556d6052d0d8f400640742645a4bc609db))

## [0.1.189](https://github.com/act-security-labs/iam-lens/compare/v0.1.188...v0.1.189) (2026-11-03)


### Bug Fixes

* derive requested region from resource context ([#244](https://github.com/act-security-labs/iam-lens/issues/244)) ([713233c](https://github.com/act-security-labs/iam-lens/commit/713233c799c558b96fc3d31d32ba187f5476ba90))

## [0.1.188](https://github.com/act-security-labs/iam-lens/compare/v0.1.187...v0.1.188) (2026-11-03)


### Bug Fixes

* align session tag value comparisons with IAM ([#243](https://github.com/act-security-labs/iam-lens/issues/243)) ([1919b33](https://github.com/act-security-labs/iam-lens/commit/1919b33d9726af7f98e45bbadfc183f7b7e567bf))

## [0.1.187](https://github.com/act-security-labs/iam-lens/compare/v0.1.186...v0.1.187) (2026-11-02)


### Features

* return mixed wildcard denial details ([#240](https://github.com/act-security-labs/iam-lens/issues/240)) ([15fa487](https://github.com/act-security-labs/iam-lens/commit/15fa48742fda51c030a6063162b5dfbf2c4e9696))

## [0.1.186](https://github.com/act-security-labs/iam-lens/compare/v0.1.185...v0.1.186) (2026-11-02)


### Bug Fixes

* support wildcard foundation model requests ([#242](https://github.com/act-security-labs/iam-lens/issues/242)) ([f3df4f2](https://github.com/act-security-labs/iam-lens/commit/f3df4f21d2bca4f93f761d9c97b6569191c3f32a))

## [0.1.185](https://github.com/act-security-labs/iam-lens/compare/v0.1.184...v0.1.185) (2026-11-02)


### Features

* standardize case-insensitive comparisons ([#241](https://github.com/act-security-labs/iam-lens/issues/241)) ([7923e7a](https://github.com/act-security-labs/iam-lens/commit/7923e7ae9aba8739734ff2c9ca46da6076a76f11))

## [0.1.184](https://github.com/act-security-labs/iam-lens/compare/v0.1.183...v0.1.184) (2026-11-01)


### Bug Fixes

* use shared foundation model ARN helper ([#239](https://github.com/act-security-labs/iam-lens/issues/239)) ([6d5b964](https://github.com/act-security-labs/iam-lens/commit/6d5b964d7054f94240c889fd1c9c0fe9f96c87e2))

## [0.1.183](https://github.com/act-security-labs/iam-lens/compare/v0.1.182...v0.1.183) (2026-10-31)

## [0.1.182](https://github.com/act-security-labs/iam-lens/compare/v0.1.181...v0.1.182) (2026-10-31)

## [0.1.181](https://github.com/act-security-labs/iam-lens/compare/v0.1.180...v0.1.181) (2026-10-29)


### Features

* support AWS-owned Bedrock foundation models ([#236](https://github.com/act-security-labs/iam-lens/issues/236)) ([54120dc](https://github.com/act-security-labs/iam-lens/commit/54120dc399e7d60f38f95182a989fef0f2749674))

## [0.1.180](https://github.com/act-security-labs/iam-lens/compare/v0.1.179...v0.1.180) (2026-10-28)


### Features

* skip blocked anonymous requests ([#235](https://github.com/act-security-labs/iam-lens/issues/235)) ([c3c184d](https://github.com/act-security-labs/iam-lens/commit/c3c184d7aa10313f55487e4ff83a1c30ea8d0fc7))

## [0.1.179](https://github.com/act-security-labs/iam-lens/compare/v0.1.178...v0.1.179) (2026-10-27)


### Bug Fixes

* centralize whoCan scenario wakeups ([#234](https://github.com/act-security-labs/iam-lens/issues/234)) ([ace7ae0](https://github.com/act-security-labs/iam-lens/commit/ace7ae04f502a201d00def11816853dd8a0cdfb0))

## [0.1.178](https://github.com/act-security-labs/iam-lens/compare/v0.1.177...v0.1.178) (2026-10-27)


### Bug Fixes

* model unsigned request context ([#233](https://github.com/act-security-labs/iam-lens/issues/233)) ([8290310](https://github.com/act-security-labs/iam-lens/commit/82903109b6e41221f8409b725b4fcfa5c4eac16d))

## [0.1.177](https://github.com/act-security-labs/iam-lens/compare/v0.1.176...v0.1.177) (2026-10-27)


### Bug Fixes

* drain settled whoCan scenarios ([#232](https://github.com/act-security-labs/iam-lens/issues/232)) ([7d6709d](https://github.com/act-security-labs/iam-lens/commit/7d6709dcda24800c8547fa5cf1114e4a02b7c5ce))

## [0.1.176](https://github.com/act-security-labs/iam-lens/compare/v0.1.175...v0.1.176) (2026-10-26)


### Bug Fixes

* support updated bitset declarations ([#230](https://github.com/act-security-labs/iam-lens/issues/230)) ([fbb28b8](https://github.com/act-security-labs/iam-lens/commit/fbb28b805b6de8920e468bde87906f089b2eef23))

## [0.1.175](https://github.com/act-security-labs/iam-lens/compare/v0.1.174...v0.1.175) (2026-10-26)


### Bug Fixes

* fill service-prefixed resource tag keys ([#231](https://github.com/act-security-labs/iam-lens/issues/231)) ([7381776](https://github.com/act-security-labs/iam-lens/commit/73817769a13bde4212e2e96b33c451e901a7b9fd))

## [0.1.174](https://github.com/act-security-labs/iam-lens/compare/v0.1.173...v0.1.174) (2026-10-24)


### Features

* remove strict context key options ([#228](https://github.com/act-security-labs/iam-lens/issues/228)) ([953757e](https://github.com/act-security-labs/iam-lens/commit/953757e3e1349d894c5eed31e5e9c49292f8266a))

## [0.1.173](https://github.com/act-security-labs/iam-lens/compare/v0.1.172...v0.1.173) (2026-10-24)


### Bug Fixes

* support root principals ([#227](https://github.com/act-security-labs/iam-lens/issues/227)) ([fc0480c](https://github.com/act-security-labs/iam-lens/commit/fc0480cd6212377b94f5173545a7932315c99bf9))

## [0.1.172](https://github.com/act-security-labs/iam-lens/compare/v0.1.171...v0.1.172) (2026-10-23)


### Bug Fixes

* run PR checks safely for fork contributions ([#226](https://github.com/act-security-labs/iam-lens/issues/226)) ([33325fb](https://github.com/act-security-labs/iam-lens/commit/33325fbc3772bcae065e7f608fc5fc7fa147ed92))

## [0.1.171](https://github.com/act-security-labs/iam-lens/compare/v0.1.170...v0.1.171) (2026-10-15)


### Features

* include anonymous access in whoCan results ([#223](https://github.com/act-security-labs/iam-lens/issues/223)) ([7db08a0](https://github.com/act-security-labs/iam-lens/commit/7db08a05c1acc3b051b62f477d1da43608ebca5e))

## [0.1.170](https://github.com/act-security-labs/iam-lens/compare/v0.1.169...v0.1.170) (2026-10-14)


### Features

* add simulate context key constraints ([#222](https://github.com/act-security-labs/iam-lens/issues/222)) ([5d01cff](https://github.com/act-security-labs/iam-lens/commit/5d01cffe81fd1f1a1bdc2952bd6a0f8709dec036))

## [0.1.169](https://github.com/act-security-labs/iam-lens/compare/v0.1.168...v0.1.169) (2026-10-13)


### Features

* add virtual resource simulation ([#221](https://github.com/act-security-labs/iam-lens/issues/221)) ([77584da](https://github.com/act-security-labs/iam-lens/commit/77584da24989125d0d2cdd449683dd2f6813f659))

## [0.1.168](https://github.com/act-security-labs/iam-lens/compare/v0.1.167...v0.1.168) (2026-10-09)


### Features

* add anonymous principal context keys ([#220](https://github.com/act-security-labs/iam-lens/issues/220)) ([f974583](https://github.com/act-security-labs/iam-lens/commit/f974583974ee68a37c081053e2e128ec9b9dcc48))

## [0.1.167](https://github.com/act-security-labs/iam-lens/compare/v0.1.166...v0.1.167) (2026-10-09)


### Features

* model role session tag mutability ([#218](https://github.com/act-security-labs/iam-lens/issues/218)) ([89b46cf](https://github.com/act-security-labs/iam-lens/commit/89b46cf25b49607108caf2224e38839d9e4c1152))

## [0.1.166](https://github.com/act-security-labs/iam-lens/compare/v0.1.165...v0.1.166) (2026-10-07)


### Features

* simulate virtual principals ([#217](https://github.com/act-security-labs/iam-lens/issues/217)) ([e67ae08](https://github.com/act-security-labs/iam-lens/commit/e67ae0813c2989ae873a6e89610f73a02bd828be))

## [0.1.165](https://github.com/act-security-labs/iam-lens/compare/v0.1.164...v0.1.165) (2026-10-06)


### Bug Fixes

* skip RCPs for service-linked role assumptions ([#215](https://github.com/act-security-labs/iam-lens/issues/215)) ([970947d](https://github.com/act-security-labs/iam-lens/commit/970947d34a268f050752007879590a82fbfe2dad))

## [0.1.164](https://github.com/act-security-labs/iam-lens/compare/v0.1.163...v0.1.164) (2026-10-05)


### Features

* add external simulation variants ([36d2acc](https://github.com/act-security-labs/iam-lens/commit/36d2acc28785a849490ffeef8fde5fb005f71644))

## [0.1.163](https://github.com/act-security-labs/iam-lens/compare/v0.1.162...v0.1.163) (2026-10-02)

## [0.1.162](https://github.com/act-security-labs/iam-lens/compare/v0.1.161...v0.1.162) (2026-10-02)


### Features

* exclude RCPs for AWS-managed KMS requests ([0657914](https://github.com/act-security-labs/iam-lens/commit/06579145bffbaf3825f294407034ed65e31f1c52))
* ignore local plan documents ([c92b6a2](https://github.com/act-security-labs/iam-lens/commit/c92b6a2d45542289b22f634863a74bc0fc81f118))
* ignore local plan documents ([fa86a0b](https://github.com/act-security-labs/iam-lens/commit/fa86a0be93530ffbbf8b1668f5a49642613b6d6d))

## [0.1.161](https://github.com/act-security-labs/iam-lens/compare/v0.1.160...v0.1.161) (2026-10-02)


### Features

* make caller simulation context authoritative ([c5195bc](https://github.com/act-security-labs/iam-lens/commit/c5195bc196401600fe8be927e9c9c239397ec6f9))

## [0.1.160](https://github.com/act-security-labs/iam-lens/compare/v0.1.159...v0.1.160) (2026-09-19)


### Bug Fixes

* use updated dependency updater action ([9731510](https://github.com/act-security-labs/iam-lens/commit/9731510af1df7f679f8a846820fed6a3a1110e0a))

## [0.1.159](https://github.com/act-security-labs/iam-lens/compare/v0.1.158...v0.1.159) (2026-09-17)


### Bug Fixes

* preserve KMS service principal caller account grants ([7fb7bb1](https://github.com/act-security-labs/iam-lens/commit/7fb7bb12a41971b8d90e5507c8e82f47e1fd6cce))

## [0.1.158](https://github.com/act-security-labs/iam-lens/compare/v0.1.157...v0.1.158) (2026-09-01)

## [0.1.157](https://github.com/act-security-labs/iam-lens/compare/v0.1.156...v0.1.157) (2026-09-01)


### Bug Fixes

* Improve dependencies ([d475719](https://github.com/act-security-labs/iam-lens/commit/d475719a033ec13467488f68d10c34d1ce501707))
* Remove extra @actsecurity/log entry in package-lock.json ([befc4e3](https://github.com/act-security-labs/iam-lens/commit/befc4e370e948d5aa2e16cd16dacad463ad62a5d))


### Features

* Move to actsecurity ([c594290](https://github.com/act-security-labs/iam-lens/commit/c59429030e534d65a458e73718d18ac07da13a12))

## [0.1.156](https://github.com/cloud-copilot/iam-lens/compare/v0.1.155...v0.1.156) (2026-08-29)

## [0.1.155](https://github.com/cloud-copilot/iam-lens/compare/v0.1.154...v0.1.155) (2026-08-22)

## [0.1.154](https://github.com/cloud-copilot/iam-lens/compare/v0.1.153...v0.1.154) (2026-08-15)

## [0.1.153](https://github.com/cloud-copilot/iam-lens/compare/v0.1.152...v0.1.153) (2026-08-08)

## [0.1.152](https://github.com/cloud-copilot/iam-lens/compare/v0.1.151...v0.1.152) (2026-08-05)


### Bug Fixes

* use iam-utils resource type matching ([9ef9f95](https://github.com/cloud-copilot/iam-lens/commit/9ef9f952d1ed2b3884e69e4d8b53c5626b1537ed))

## [0.1.151](https://github.com/cloud-copilot/iam-lens/compare/v0.1.150...v0.1.151) (2026-08-04)


### Features

* expose allowed conditions in whoCan results ([849d9fb](https://github.com/cloud-copilot/iam-lens/commit/849d9fb7c5a2a36feac9e48fedb379e526b018b7))

## [0.1.150](https://github.com/cloud-copilot/iam-lens/compare/v0.1.149...v0.1.150) (2026-08-01)

## [0.1.149](https://github.com/cloud-copilot/iam-lens/compare/v0.1.148...v0.1.149) (2026-07-29)


### Features

* require latest iam-simulate ([bceaf32](https://github.com/cloud-copilot/iam-lens/commit/bceaf323da45937c8c4c9b4c083f7270416e5931))

## [0.1.148](https://github.com/cloud-copilot/iam-lens/compare/v0.1.147...v0.1.148) (2026-07-22)

## [0.1.147](https://github.com/cloud-copilot/iam-lens/compare/v0.1.146...v0.1.147) (2026-07-22)


### Bug Fixes

* resolve assumed-role principal tags in simulate ([841b152](https://github.com/cloud-copilot/iam-lens/commit/841b1527079d08208cfdf9790862617b864c8250))

## [0.1.146](https://github.com/cloud-copilot/iam-lens/compare/v0.1.145...v0.1.146) (2026-07-21)


### Features

* integrate S3 BPA settings into simulations ([c9a1241](https://github.com/cloud-copilot/iam-lens/commit/c9a1241bdc5560da530b648643a6ecae039c993d))

## [0.1.145](https://github.com/cloud-copilot/iam-lens/compare/v0.1.144...v0.1.145) (2026-07-18)

## [0.1.144](https://github.com/cloud-copilot/iam-lens/compare/v0.1.143...v0.1.144) (2026-07-11)


### Bug Fixes

* handle source arn for service principal discovery ([f75213d](https://github.com/cloud-copilot/iam-lens/commit/f75213db9521b1bb6b3b84f081d8148b37cc4671))

## [0.1.143](https://github.com/cloud-copilot/iam-lens/compare/v0.1.142...v0.1.143) (2026-07-11)

## [0.1.142](https://github.com/cloud-copilot/iam-lens/compare/v0.1.141...v0.1.142) (2026-07-04)

## [0.1.141](https://github.com/cloud-copilot/iam-lens/compare/v0.1.140...v0.1.141) (2026-07-01)


### Bug Fixes

* preserve explicit resources when implicit resources are provided ([aa250b7](https://github.com/cloud-copilot/iam-lens/commit/aa250b74292c96b5f6a4956dc817c041c075b739))

## [0.1.140](https://github.com/cloud-copilot/iam-lens/compare/v0.1.139...v0.1.140) (2026-07-01)


### Bug Fixes

* Allow parsing trust policies in PermissionSets ([f994f14](https://github.com/cloud-copilot/iam-lens/commit/f994f14d9eaa083a828e8e29aac8d38a9c3e7d7a))

## [0.1.139](https://github.com/cloud-copilot/iam-lens/compare/v0.1.138...v0.1.139) (2026-07-01)


### Bug Fixes

* deduplicate resolved session principals in whoCan ([06c6d09](https://github.com/cloud-copilot/iam-lens/commit/06c6d09abf11c585e8d61b85be3f4d864f37026f))

## [0.1.138](https://github.com/cloud-copilot/iam-lens/compare/v0.1.137...v0.1.138) (2026-06-28)


### Features

* add principal-aware permission sets ([00ae50f](https://github.com/cloud-copilot/iam-lens/commit/00ae50f718546b6f7b100ba320c64125f8757646))

## [0.1.137](https://github.com/cloud-copilot/iam-lens/compare/v0.1.136...v0.1.137) (2026-06-27)

## [0.1.136](https://github.com/cloud-copilot/iam-lens/compare/v0.1.135...v0.1.136) (2026-06-27)


### Bug Fixes

* formatting ([6e6d556](https://github.com/cloud-copilot/iam-lens/commit/6e6d556e397370b62a6c68176ca6e7f05cdab8c7))
* update dependency action reference ([9e1ca74](https://github.com/cloud-copilot/iam-lens/commit/9e1ca742e73f37f1b796bbf15d219880ddcddedf))

## [0.1.135](https://github.com/cloud-copilot/iam-lens/compare/v0.1.134...v0.1.135) (2026-06-23)


### Bug Fixes

* resolve pathless assumed role sessions ([ae385a9](https://github.com/cloud-copilot/iam-lens/commit/ae385a90045c5103f459c5af5bc7dadc803abfd2))

## [0.1.134](https://github.com/cloud-copilot/iam-lens/compare/v0.1.133...v0.1.134) (2026-06-22)


### Bug Fixes

* update iam-simulate discovery constraints ([1f2a039](https://github.com/cloud-copilot/iam-lens/commit/1f2a03997d9263935196817494e33de87fd09415))

## [0.1.133](https://github.com/cloud-copilot/iam-lens/compare/v0.1.132...v0.1.133) (2026-06-20)

## [0.1.132](https://github.com/cloud-copilot/iam-lens/compare/v0.1.131...v0.1.132) (2026-06-18)


### Bug Fixes

* map principal arn sessions to roles ([4636396](https://github.com/cloud-copilot/iam-lens/commit/4636396611fc9eb60a2578e4d0ff098c741c818f))

## [0.1.131](https://github.com/cloud-copilot/iam-lens/compare/v0.1.130...v0.1.131) (2026-06-18)


### Bug Fixes

* handle wildcard-account principal arn scope ([8a6ab73](https://github.com/cloud-copilot/iam-lens/commit/8a6ab73652a720a8dbd0772bd7eb95838bea7a67))

## [0.1.130](https://github.com/cloud-copilot/iam-lens/compare/v0.1.129...v0.1.130) (2026-06-15)

## [0.1.129](https://github.com/cloud-copilot/iam-lens/compare/v0.1.128...v0.1.129) (2026-06-13)

## [0.1.128](https://github.com/cloud-copilot/iam-lens/compare/v0.1.127...v0.1.128) (2026-06-06)

## [0.1.127](https://github.com/cloud-copilot/iam-lens/compare/v0.1.126...v0.1.127) (2026-05-30)

## [0.1.126](https://github.com/cloud-copilot/iam-lens/compare/v0.1.125...v0.1.126) (2026-05-23)

## [0.1.125](https://github.com/cloud-copilot/iam-lens/compare/v0.1.124...v0.1.125) (2026-05-16)

## [0.1.124](https://github.com/cloud-copilot/iam-lens/compare/v0.1.123...v0.1.124) (2026-05-12)


### Bug Fixes

* verify whoCan question mark resource patterns ([bf268b7](https://github.com/cloud-copilot/iam-lens/commit/bf268b7e47a8f292594a239f097d10fbf1172208))

## [0.1.123](https://github.com/cloud-copilot/iam-lens/compare/v0.1.122...v0.1.123) (2026-05-12)

## [0.1.122](https://github.com/cloud-copilot/iam-lens/compare/v0.1.121...v0.1.122) (2026-05-10)

## [0.1.121](https://github.com/cloud-copilot/iam-lens/compare/v0.1.120...v0.1.121) (2026-05-10)

## [0.1.120](https://github.com/cloud-copilot/iam-lens/compare/v0.1.119...v0.1.120) (2026-05-03)

## [0.1.119](https://github.com/cloud-copilot/iam-lens/compare/v0.1.118...v0.1.119) (2026-04-29)


### Features

* Export Permission and PermissionSet functionality ([4ed27dd](https://github.com/cloud-copilot/iam-lens/commit/4ed27dd37467b21a9e231e1fe2670688e294c5ba))

## [0.1.118](https://github.com/cloud-copilot/iam-lens/compare/v0.1.117...v0.1.118) (2026-04-26)

## [0.1.117](https://github.com/cloud-copilot/iam-lens/compare/v0.1.116...v0.1.117) (2026-04-24)


### Features

* Integration tests for new iam-simulate behavior for resource policies without a principal ([c143955](https://github.com/cloud-copilot/iam-lens/commit/c14395532b160e09b267442c93dd810c4570fe45))

## [0.1.116](https://github.com/cloud-copilot/iam-lens/compare/v0.1.115...v0.1.116) (2026-04-22)


### Features

* whoCan now validates policies only once at load time ([f221edb](https://github.com/cloud-copilot/iam-lens/commit/f221edb385baff9c9a1dee00ccb4b94797258ce2))

## [0.1.115](https://github.com/cloud-copilot/iam-lens/compare/v0.1.114...v0.1.115) (2026-04-20)


### Features

* Improve performance for KMS and STS in the same account. Add tests to detect performance scoping regressions ([2901bf4](https://github.com/cloud-copilot/iam-lens/commit/2901bf42f27205169cecfa875748a5f5b2575f11))

## [0.1.114](https://github.com/cloud-copilot/iam-lens/compare/v0.1.113...v0.1.114) (2026-04-17)

## [0.1.113](https://github.com/cloud-copilot/iam-lens/compare/v0.1.112...v0.1.113) (2026-04-16)


### Features

* Improved performance for whoCan on roles and keys ([e0aadfc](https://github.com/cloud-copilot/iam-lens/commit/e0aadfc8b4d22a1d2e0881c70d3bfbdfbb845ace))

## [0.1.112](https://github.com/cloud-copilot/iam-lens/compare/v0.1.111...v0.1.112) (2026-04-15)


### Bug Fixes

* who-can now correctly finds session ARNs in resource policies and returns the underlying role in the results ([f07affa](https://github.com/cloud-copilot/iam-lens/commit/f07affa86033ee49c8d3738f2f49d2a7f4504fa2))

## [0.1.111](https://github.com/cloud-copilot/iam-lens/compare/v0.1.110...v0.1.111) (2026-04-14)


### Features

* Allow customization of worker bootstrap ([856b6db](https://github.com/cloud-copilot/iam-lens/commit/856b6db7176b885e3a42143e07efed4e7e2f8539))

## [0.1.110](https://github.com/cloud-copilot/iam-lens/compare/v0.1.109...v0.1.110) (2026-04-11)

## [0.1.109](https://github.com/cloud-copilot/iam-lens/compare/v0.1.108...v0.1.109) (2026-04-07)


### Features

* Performance improvements ([7ce733e](https://github.com/cloud-copilot/iam-lens/commit/7ce733ed084b1b638bccd52951865ebfe5ee0b21))

## [0.1.108](https://github.com/cloud-copilot/iam-lens/compare/v0.1.107...v0.1.108) (2026-04-04)

## [0.1.107](https://github.com/cloud-copilot/iam-lens/compare/v0.1.106...v0.1.107) (2026-03-30)

## [0.1.106](https://github.com/cloud-copilot/iam-lens/compare/v0.1.105...v0.1.106) (2026-03-30)

## [0.1.105](https://github.com/cloud-copilot/iam-lens/compare/v0.1.104...v0.1.105) (2026-03-28)

## [0.1.104](https://github.com/cloud-copilot/iam-lens/compare/v0.1.103...v0.1.104) (2026-03-28)

## [0.1.103](https://github.com/cloud-copilot/iam-lens/compare/v0.1.102...v0.1.103) (2026-03-24)


### Bug Fixes

* Fix dynamic imports for custom collect clients ([a1aa5ff](https://github.com/cloud-copilot/iam-lens/commit/a1aa5ffa569a6f6d8605d3df48908c4cfa77ddc5))

## [0.1.102](https://github.com/cloud-copilot/iam-lens/compare/v0.1.101...v0.1.102) (2026-03-22)

## [0.1.101](https://github.com/cloud-copilot/iam-lens/compare/v0.1.100...v0.1.101) (2026-03-20)


### Features

* Allow a principal scope to be passed to whoCan ([1697ee2](https://github.com/cloud-copilot/iam-lens/commit/1697ee262d173cc241f3c169d38a60c29f92bd3a))

## [0.1.100](https://github.com/cloud-copilot/iam-lens/compare/v0.1.99...v0.1.100) (2026-03-20)


### Features

* Allow custom client wrappers for whoCan ([fbb7ba7](https://github.com/cloud-copilot/iam-lens/commit/fbb7ba7df002cae0f6704aba08d79eee6d149ff1))

## [0.1.99](https://github.com/cloud-copilot/iam-lens/compare/v0.1.98...v0.1.99) (2026-03-07)

## [0.1.98](https://github.com/cloud-copilot/iam-lens/compare/v0.1.97...v0.1.98) (2026-03-04)

## [0.1.97](https://github.com/cloud-copilot/iam-lens/compare/v0.1.96...v0.1.97) (2026-03-04)

## [0.1.96](https://github.com/cloud-copilot/iam-lens/compare/v0.1.95...v0.1.96) (2026-03-02)

## [0.1.95](https://github.com/cloud-copilot/iam-lens/compare/v0.1.94...v0.1.95) (2026-02-25)


### Features

* Allow overriding the folder that has worker scripts ([fa48413](https://github.com/cloud-copilot/iam-lens/commit/fa484138675e392b55bee571aa4732c1d3375413))

## [0.1.94](https://github.com/cloud-copilot/iam-lens/compare/v0.1.93...v0.1.94) (2026-02-25)

## [0.1.93](https://github.com/cloud-copilot/iam-lens/compare/v0.1.92...v0.1.93) (2026-02-25)


### Features

* Add resource type for single whoCan result ([cabda57](https://github.com/cloud-copilot/iam-lens/commit/cabda57c05aa9afff4640cad847995c859f98fa2))

## [0.1.92](https://github.com/cloud-copilot/iam-lens/compare/v0.1.91...v0.1.92) (2026-02-24)


### Bug Fixes

* type on test utility import ([3badc07](https://github.com/cloud-copilot/iam-lens/commit/3badc0732888d9711d6e85ea7af7984a76fd0863))

## [0.1.91](https://github.com/cloud-copilot/iam-lens/compare/v0.1.90...v0.1.91) (2026-02-24)


### Features

* Allow custom strict context keys on simulate and whoCan ([b091cbb](https://github.com/cloud-copilot/iam-lens/commit/b091cbba3d75dd89e1c658f79348858c4dfaa72b))

## [0.1.90](https://github.com/cloud-copilot/iam-lens/compare/v0.1.89...v0.1.90) (2026-02-24)


### Features

* Optional GrantDetails available in whoCan results ([85a5cff](https://github.com/cloud-copilot/iam-lens/commit/85a5cfffc28386d427bc64291991ca594accb9de))

## [0.1.89](https://github.com/cloud-copilot/iam-lens/compare/v0.1.88...v0.1.89) (2026-02-24)


### Features

* Include blockedBy set in callback for whoCan denyDetailsCallback ([b5a42d4](https://github.com/cloud-copilot/iam-lens/commit/b5a42d41e94e4eaaca0adcac0dc064830c9cf40a))

## [0.1.88](https://github.com/cloud-copilot/iam-lens/compare/v0.1.87...v0.1.88) (2026-02-23)

## [0.1.87](https://github.com/cloud-copilot/iam-lens/compare/v0.1.86...v0.1.87) (2026-02-23)

## [0.1.86](https://github.com/cloud-copilot/iam-lens/compare/v0.1.85...v0.1.86) (2026-02-22)

## [0.1.85](https://github.com/cloud-copilot/iam-lens/compare/v0.1.84...v0.1.85) (2026-02-21)

## [0.1.84](https://github.com/cloud-copilot/iam-lens/compare/v0.1.83...v0.1.84) (2026-02-20)


### Bug Fixes

* Post denied who-can simulations from workers to the main thread to ensure simulationCount is accurate ([1709009](https://github.com/cloud-copilot/iam-lens/commit/170900955bf374aa611194783820577322576baa))


### Features

* Run who-can with resource patterns ([801e92c](https://github.com/cloud-copilot/iam-lens/commit/801e92c40d6f24ce5ca6671ba45824d371f420c5))

## [0.1.83](https://github.com/cloud-copilot/iam-lens/compare/v0.1.82...v0.1.83) (2026-02-20)

## [0.1.82](https://github.com/cloud-copilot/iam-lens/compare/v0.1.81...v0.1.82) (2026-02-15)


### Bug Fixes

* Remove guarddog rule causing false positives ([99ce39b](https://github.com/cloud-copilot/iam-lens/commit/99ce39ba81d41a3512008ea63465fe9b7aec70f6))

## [0.1.81](https://github.com/cloud-copilot/iam-lens/compare/v0.1.80...v0.1.81) (2026-02-14)

## [0.1.80](https://github.com/cloud-copilot/iam-lens/compare/v0.1.79...v0.1.80) (2026-01-19)

## [0.1.79](https://github.com/cloud-copilot/iam-lens/compare/v0.1.78...v0.1.79) (2026-01-11)

## [0.1.78](https://github.com/cloud-copilot/iam-lens/compare/v0.1.77...v0.1.78) (2026-01-08)


### Features

* Add the ability to get deny details from whoCan ([8be2907](https://github.com/cloud-copilot/iam-lens/commit/8be2907c873f7479c603e849c9c518a6173087c7))

## [0.1.77](https://github.com/cloud-copilot/iam-lens/compare/v0.1.76...v0.1.77) (2026-01-03)


### Features

* Allow configuring the number of who-can worker threads. ([87fe61f](https://github.com/cloud-copilot/iam-lens/commit/87fe61f1717ed6a8721e30ac719b8fcdf067dca4))

## [0.1.76](https://github.com/cloud-copilot/iam-lens/compare/v0.1.75...v0.1.76) (2026-01-03)

## [0.1.75](https://github.com/cloud-copilot/iam-lens/compare/v0.1.74...v0.1.75) (2026-01-03)


### Features

* Add cross account S3 buckets to principal-can ([9cfbb86](https://github.com/cloud-copilot/iam-lens/commit/9cfbb86e96ae87dc916f22a68186617f1ca9ad9e))

## [0.1.74](https://github.com/cloud-copilot/iam-lens/compare/v0.1.73...v0.1.74) (2025-12-28)

## [0.1.73](https://github.com/cloud-copilot/iam-lens/compare/v0.1.72...v0.1.73) (2025-12-24)


### Features

* Support session policies in simulate ([ee7d95b](https://github.com/cloud-copilot/iam-lens/commit/ee7d95bd6b98998b22f6166a63c242927113ecf4))

## [0.1.72](https://github.com/cloud-copilot/iam-lens/compare/v0.1.71...v0.1.72) (2025-12-20)

## [0.1.71](https://github.com/cloud-copilot/iam-lens/compare/v0.1.70...v0.1.71) (2025-12-13)

## [0.1.70](https://github.com/cloud-copilot/iam-lens/compare/v0.1.69...v0.1.70) (2025-12-09)


### Bug Fixes

* Correctly set bucket tags for s3 objects ([dfde5bf](https://github.com/cloud-copilot/iam-lens/commit/dfde5bf96bd3cddfe68382ab3228fe0bbd654813))

## [0.1.69](https://github.com/cloud-copilot/iam-lens/compare/v0.1.68...v0.1.69) (2025-12-08)


### Features

* Add optional sorting of who-can results ([d2e381e](https://github.com/cloud-copilot/iam-lens/commit/d2e381eb7d6fea19bd293b71120fff1707d05a78))

## [0.1.68](https://github.com/cloud-copilot/iam-lens/compare/v0.1.67...v0.1.68) (2025-12-08)


### Features

* S3 ABAC support with optional overrides ([ec08fd7](https://github.com/cloud-copilot/iam-lens/commit/ec08fd752da0858d24add968c4b7d87e1b0761e3))

## [0.1.67](https://github.com/cloud-copilot/iam-lens/compare/v0.1.66...v0.1.67) (2025-12-06)

## [0.1.66](https://github.com/cloud-copilot/iam-lens/compare/v0.1.65...v0.1.66) (2025-11-30)


### Bug Fixes

* Fix principal-cans handling of Allow statements with Resource being combined with Deny statements that have NotResource ([70d8e53](https://github.com/cloud-copilot/iam-lens/commit/70d8e53903c6be7bd023d8bab91f3608e1cfe019))

## [0.1.65](https://github.com/cloud-copilot/iam-lens/compare/v0.1.64...v0.1.65) (2025-11-30)

## [0.1.64](https://github.com/cloud-copilot/iam-lens/compare/v0.1.63...v0.1.64) (2025-11-24)


### Bug Fixes

* Add permission boundary deny statements to principal-can ([a780070](https://github.com/cloud-copilot/iam-lens/commit/a780070203571e1a017eb3de37c7637743764b64))

## [0.1.63](https://github.com/cloud-copilot/iam-lens/compare/v0.1.62...v0.1.63) (2025-11-23)


### Bug Fixes

* Fix error in handling Allow Resource wildcard and Deny NotResource subset ([a48eb3f](https://github.com/cloud-copilot/iam-lens/commit/a48eb3f13834d2a6368d8be0e4d38e6b031e5a30))

## [0.1.62](https://github.com/cloud-copilot/iam-lens/compare/v0.1.61...v0.1.62) (2025-11-23)


### Features

* Add support and automatic population for aws:SourceVpcArn ([461745a](https://github.com/cloud-copilot/iam-lens/commit/461745a1642b91e80eab1afb97ecd865cfcdaf99))

## [0.1.61](https://github.com/cloud-copilot/iam-lens/compare/v0.1.60...v0.1.61) (2025-11-22)

## [0.1.60](https://github.com/cloud-copilot/iam-lens/compare/v0.1.59...v0.1.60) (2025-11-21)

## [0.1.59](https://github.com/cloud-copilot/iam-lens/compare/v0.1.58...v0.1.59) (2025-11-15)

## [0.1.58](https://github.com/cloud-copilot/iam-lens/compare/v0.1.57...v0.1.58) (2025-11-11)

## [0.1.57](https://github.com/cloud-copilot/iam-lens/compare/v0.1.56...v0.1.57) (2025-11-08)

## [0.1.56](https://github.com/cloud-copilot/iam-lens/compare/v0.1.55...v0.1.56) (2025-11-01)

## [0.1.55](https://github.com/cloud-copilot/iam-lens/compare/v0.1.54...v0.1.55) (2025-10-29)


### Features

* Smaller principal indexes ([412de8f](https://github.com/cloud-copilot/iam-lens/commit/412de8f44bb9063ceaae9539a40987240306e681))

## [0.1.54](https://github.com/cloud-copilot/iam-lens/compare/v0.1.53...v0.1.54) (2025-10-25)

## [0.1.53](https://github.com/cloud-copilot/iam-lens/compare/v0.1.52...v0.1.53) (2025-10-18)

## [0.1.52](https://github.com/cloud-copilot/iam-lens/compare/v0.1.51...v0.1.52) (2025-10-15)


### Bug Fixes

* Properly separate Deny statements with multiple conditions into multiple Allow statements ([ad3b269](https://github.com/cloud-copilot/iam-lens/commit/ad3b26972c49d1e4dbed220137cda4503eb92ef0))


### Features

* `principal-can`to incorporate trust policies in the same account. ([b47c298](https://github.com/cloud-copilot/iam-lens/commit/b47c298b799a654350ed5301266a69553e91d3f6))

## [0.1.51](https://github.com/cloud-copilot/iam-lens/compare/v0.1.50...v0.1.51) (2025-10-14)

## [0.1.50](https://github.com/cloud-copilot/iam-lens/compare/v0.1.49...v0.1.50) (2025-10-13)


### Features

* `principal-can` evaluate same account KMS key policies ([4a56373](https://github.com/cloud-copilot/iam-lens/commit/4a56373bb0c2fef9789aec517731d16b838074a0))

## [0.1.49](https://github.com/cloud-copilot/iam-lens/compare/v0.1.48...v0.1.49) (2025-10-11)

## [0.1.48](https://github.com/cloud-copilot/iam-lens/compare/v0.1.47...v0.1.48) (2025-10-11)

## [0.1.47](https://github.com/cloud-copilot/iam-lens/compare/v0.1.46...v0.1.47) (2025-10-07)

## [0.1.46](https://github.com/cloud-copilot/iam-lens/compare/v0.1.45...v0.1.46) (2025-10-05)

## [0.1.45](https://github.com/cloud-copilot/iam-lens/compare/v0.1.44...v0.1.45) (2025-10-05)


### Features

* Document principal-can. Add support for S3 bucket resource policies in the same account. ([f746027](https://github.com/cloud-copilot/iam-lens/commit/f7460271488267232da9eb8d295e0c87cd509a77))

## [0.1.44](https://github.com/cloud-copilot/iam-lens/compare/v0.1.43...v0.1.44) (2025-10-04)

## [0.1.43](https://github.com/cloud-copilot/iam-lens/compare/v0.1.42...v0.1.43) (2025-10-04)

## [0.1.42](https://github.com/cloud-copilot/iam-lens/compare/v0.1.41...v0.1.42) (2025-09-28)

## [0.1.41](https://github.com/cloud-copilot/iam-lens/compare/v0.1.40...v0.1.41) (2025-09-20)

## [0.1.40](https://github.com/cloud-copilot/iam-lens/compare/v0.1.39...v0.1.40) (2025-09-15)

## [0.1.39](https://github.com/cloud-copilot/iam-lens/compare/v0.1.38...v0.1.39) (2025-09-07)

## [0.1.38](https://github.com/cloud-copilot/iam-lens/compare/v0.1.37...v0.1.38) (2025-09-04)


### Features

* who-can performance improvements ([ed70dec](https://github.com/cloud-copilot/iam-lens/commit/ed70dec7557718abc1fef7c455fd5fcb332042e0))

## [0.1.37](https://github.com/cloud-copilot/iam-lens/compare/v0.1.36...v0.1.37) (2025-09-01)

## [0.1.36](https://github.com/cloud-copilot/iam-lens/compare/v0.1.35...v0.1.36) (2025-08-30)


### Features

* Automatically set aws:VpceAccount, aws:VpceOrgID, and aws:VpceOrgPaths for supported services when a VPC endpoint is specified. ([1d56a13](https://github.com/cloud-copilot/iam-lens/commit/1d56a136abbf6da372442fd543419d94640c81c5))

## [0.1.35](https://github.com/cloud-copilot/iam-lens/compare/v0.1.34...v0.1.35) (2025-08-25)


### Features

* Upgrade iam-data ([1039dac](https://github.com/cloud-copilot/iam-lens/commit/1039dac8899055d39296e2290c4f638807e92b50))

## [0.1.34](https://github.com/cloud-copilot/iam-lens/compare/v0.1.33...v0.1.34) (2025-08-22)


### Features

* Improve ux for custom context keys ([2cb9aa8](https://github.com/cloud-copilot/iam-lens/commit/2cb9aa872922f8192283db8b87964410a83b27a7))

## [0.1.33](https://github.com/cloud-copilot/iam-lens/compare/v0.1.32...v0.1.33) (2025-08-22)

## [0.1.32](https://github.com/cloud-copilot/iam-lens/compare/v0.1.31...v0.1.32) (2025-08-16)

## [0.1.31](https://github.com/cloud-copilot/iam-lens/compare/v0.1.30...v0.1.31) (2025-08-09)

## [0.1.30](https://github.com/cloud-copilot/iam-lens/compare/v0.1.29...v0.1.30) (2025-08-03)

## [0.1.29](https://github.com/cloud-copilot/iam-lens/compare/v0.1.28...v0.1.29) (2025-07-30)


### Bug Fixes

* Use S3 bucket policy when testing for S3 objects ([7b6ff2e](https://github.com/cloud-copilot/iam-lens/commit/7b6ff2ec1be0ffd99d8d1cb9d4c4d54d61cd12f3))

## [0.1.28](https://github.com/cloud-copilot/iam-lens/compare/v0.1.27...v0.1.28) (2025-07-26)

## [0.1.27](https://github.com/cloud-copilot/iam-lens/compare/v0.1.26...v0.1.27) (2025-07-23)


### Features

* Export functions with supporting interfaces and classes. ([3a30c0b](https://github.com/cloud-copilot/iam-lens/commit/3a30c0b472431e2f2dbf1241472de3bb45ce7f07))

## [0.1.26](https://github.com/cloud-copilot/iam-lens/compare/v0.1.25...v0.1.26) (2025-07-23)


### Features

* Improved performance for who-can. Improved handling of context keys. Ensure principal exists before running a simulate command. ([c4a5a87](https://github.com/cloud-copilot/iam-lens/commit/c4a5a87bc91570dc26a77c4dcf53b20127c95b8c))

## [0.1.25](https://github.com/cloud-copilot/iam-lens/compare/v0.1.24...v0.1.25) (2025-07-12)

## [0.1.24](https://github.com/cloud-copilot/iam-lens/compare/v0.1.23...v0.1.24) (2025-07-02)


### Features

* Add support for loading and evaluating vpc endpoint policies ([2169fc5](https://github.com/cloud-copilot/iam-lens/commit/2169fc5e4628f37087bb39e53520eb1d9bde2f3a))

## [0.1.23](https://github.com/cloud-copilot/iam-lens/compare/v0.1.22...v0.1.23) (2025-06-29)

## [0.1.22](https://github.com/cloud-copilot/iam-lens/compare/v0.1.21...v0.1.22) (2025-06-28)


### Features

* changing can-what to principal-can ([cd217f8](https://github.com/cloud-copilot/iam-lens/commit/cd217f8674fb405f5ac6a0782beb8193c17a3895))
* improve handling of tag keys in simulate ([5315d30](https://github.com/cloud-copilot/iam-lens/commit/5315d307bf6575961d864d9c97cee6bfb7086d08))
* Improve performance of who-can ([4d1ada6](https://github.com/cloud-copilot/iam-lens/commit/4d1ada64c34fc2a51abff8cab97f863922ac888f))
* improved caching of policies ([0b82808](https://github.com/cloud-copilot/iam-lens/commit/0b828085fdd75dfdaa656bb64ddb9f97cfad58d5))

## [0.1.21](https://github.com/cloud-copilot/iam-lens/compare/v0.1.20...v0.1.21) (2025-06-22)


### Bug Fixes

* Add missing parameter for simulate call ([f5e0f62](https://github.com/cloud-copilot/iam-lens/commit/f5e0f62d252e3faafc1f3099a597ffdff5fa3c46))


### Features

* Add access level to the output of who-can ([4bbaaf1](https://github.com/cloud-copilot/iam-lens/commit/4bbaaf1df3ef4a3cbcd9a72d1d991070da49f53e))
* Add condition reporting to who-can along with access level ([3811980](https://github.com/cloud-copilot/iam-lens/commit/3811980257c14da90324416fcff0551c4dcf990b))

## [0.1.20](https://github.com/cloud-copilot/iam-lens/compare/v0.1.19...v0.1.20) (2025-06-21)

## [0.1.19](https://github.com/cloud-copilot/iam-lens/compare/v0.1.18...v0.1.19) (2025-06-16)

## [0.1.18](https://github.com/cloud-copilot/iam-lens/compare/v0.1.17...v0.1.18) (2025-06-15)


### Bug Fixes

* Fix simulating actions with AWS managed policies ([31566a9](https://github.com/cloud-copilot/iam-lens/commit/31566a9a791d0fea7e1000d24ea0e5401309f732))

## [0.1.17](https://github.com/cloud-copilot/iam-lens/compare/v0.1.16...v0.1.17) (2025-06-14)

## [0.1.16](https://github.com/cloud-copilot/iam-lens/compare/v0.1.15...v0.1.16) (2025-06-13)

## [0.1.15](https://github.com/cloud-copilot/iam-lens/compare/v0.1.14...v0.1.15) (2025-06-13)


### Bug Fixes

* Properly get account id for AWS managed policies ([72603b0](https://github.com/cloud-copilot/iam-lens/commit/72603b03efe9d069abbe2513bb7af2169c9002d6))

## [0.1.14](https://github.com/cloud-copilot/iam-lens/compare/v0.1.13...v0.1.14) (2025-06-13)

## [0.1.13](https://github.com/cloud-copilot/iam-lens/compare/v0.1.12...v0.1.13) (2025-06-12)


### Features

* Initial implementation of can-what ([eed7c3a](https://github.com/cloud-copilot/iam-lens/commit/eed7c3ac4cb1c84801a2f09d5692a3b469c32b24))

## [0.1.12](https://github.com/cloud-copilot/iam-lens/compare/v0.1.11...v0.1.12) (2025-06-11)

## [0.1.11](https://github.com/cloud-copilot/iam-lens/compare/v0.1.10...v0.1.11) (2025-06-07)

## [0.1.10](https://github.com/cloud-copilot/iam-lens/compare/v0.1.9...v0.1.10) (2025-06-02)

## [0.1.9](https://github.com/cloud-copilot/iam-lens/compare/v0.1.8...v0.1.9) (2025-06-01)

## [0.1.8](https://github.com/cloud-copilot/iam-lens/compare/v0.1.7...v0.1.8) (2025-06-01)


### Features

* Add caching of SCPs and RCPs for multiple simulations ([0b314a4](https://github.com/cloud-copilot/iam-lens/commit/0b314a4390015e58c92511b2652b8be98fd31fe8))

## [0.1.7](https://github.com/cloud-copilot/iam-lens/compare/v0.1.6...v0.1.7) (2025-05-27)


### Features

* Add version as a cli option ([e67e410](https://github.com/cloud-copilot/iam-lens/commit/e67e41009ad556e2a0c4bcd2a2392644ca2f02d8))
* Don't use role trust policies for iam actions. ([a0d663e](https://github.com/cloud-copilot/iam-lens/commit/a0d663ed27c12d3dc964ab9b22e3611da1c35e0f))

## [0.1.6](https://github.com/cloud-copilot/iam-lens/compare/v0.1.5...v0.1.6) (2025-05-27)


### Bug Fixes

* Fix path for importing role trust policies. ([92c58cb](https://github.com/cloud-copilot/iam-lens/commit/92c58cbc8fe9c6a645eefbcd279bce8d50c78d9e))


### Features

* Add check for trust policy for all STS assume role actions. ([f9cfe32](https://github.com/cloud-copilot/iam-lens/commit/f9cfe321d86acdebb103fd1853b074ce63024ca6))

## [0.1.5](https://github.com/cloud-copilot/iam-lens/compare/v0.1.4...v0.1.5) (2025-05-26)

## [0.1.4](https://github.com/cloud-copilot/iam-lens/compare/v0.1.3...v0.1.4) (2025-05-26)


### Features

* Simulate requests on the CLI ([4644814](https://github.com/cloud-copilot/iam-lens/commit/4644814d3295e31cd7247a0622fe75362f4ed30c))

## [0.1.3](https://github.com/cloud-copilot/iam-lens/compare/v0.1.2...v0.1.3) (2025-05-24)

## [0.1.2](https://github.com/cloud-copilot/iam-lens/compare/v0.1.1...v0.1.2) (2025-05-23)


### Features

* Add new functions to get policy information for resources and principals ([3a8989f](https://github.com/cloud-copilot/iam-lens/commit/3a8989f482c542f55a955f4128d413426e6f24d3))

## [0.1.1](https://github.com/cloud-copilot/iam-lens/compare/v0.1.0...v0.1.1) (2025-05-17)
