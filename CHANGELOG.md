# Changelog

## 0.5.0 (2026-12-17)

## What's Changed
* test: add aws kms emulator test by @ykld-work in https://github.com/openkcm/krypton/pull/311
* chore(deps): bump actions/setup-go from 7.0.0 to 7.1.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/304
* chore(deps): bump actions/create-github-app-token from 3.3.0 to 3.4.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/308
* feat: add deactivate key CLI command and integration tests by @jithinkunjachan in https://github.com/openkcm/krypton/pull/315
* feat: apply rotation job group by @fabenan-f in https://github.com/openkcm/krypton/pull/316
* feat: validate key labels against labels spec by @ykld-work in https://github.com/openkcm/krypton/pull/319
* chore(deps): update deps and go to 1.27.3 by @jithinkunjachan in https://github.com/openkcm/krypton/pull/322
* chore(deps): bump github.com/moby/moby/api from 1.56.1 to 1.57.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/314
* chore(deps): bump distroless/static-debian12 from `e8a4044` to `afa5c87` by @dependabot[bot] in https://github.com/openkcm/krypton/pull/321
* feat: add job group labels to key actions by @jithinkunjachan in https://github.com/openkcm/krypton/pull/324
* feat: add aws web identity to root key contract by @ykld-work in https://github.com/openkcm/krypton/pull/331
* feat: add destroy lifecyclestate by @jithinkunjachan in https://github.com/openkcm/krypton/pull/330
* feat: delete vault secret when key version transitions to destroyed by @jithinkunjachan in https://github.com/openkcm/krypton/pull/332
* feat: add rotate task handler by @fabenan-f in https://github.com/openkcm/krypton/pull/334
* feat: support aws web identity auth for aws kms by @ykld-work in https://github.com/openkcm/krypton/pull/333
* feat: add destroy task handler by @jithinkunjachan in https://github.com/openkcm/krypton/pull/337
* feat: add resealing on agent side by @fabenan-f in https://github.com/openkcm/krypton/pull/336
* feat: add rotate handler and cli by @fabenan-f in https://github.com/openkcm/krypton/pull/340
* feat: add list key versions handler and cli by @fabenan-f in https://github.com/openkcm/krypton/pull/341
* chore(deps): bump github.com/aws/aws-sdk-go-v2/service/sts from 1.53.1 to 1.56.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/329
* chore(deps): bump googleapis/release-please-action from 5.0.0 to 5.0.2 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/339
* chore(deps): bump github.com/aws/aws-sdk-go-v2/service/iam from 1.68.0 to 1.71.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/328
* chore(deps): bump github.com/aws/aws-sdk-go-v2/credentials from 1.21.4 to 1.21.11 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/326
* chore(deps): bump github.com/aws/aws-sdk-go-v2/service/kms from 1.63.1 to 1.64.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/345
* chore(deps): bump modernc.org/sqlite from 1.63.0 to 1.64.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/346
* chore(deps): bump google.golang.org/grpc from 1.85.0 to 1.86.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/344
* chore(deps): bump github.com/openkcm/orbital from 0.7.0 to 0.8.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/343
* fix: integration tests timeout by @fabenan-f in https://github.com/openkcm/krypton/pull/350
* chore(deps): bump github.com/moby/moby/api from 1.57.0 to 1.57.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/347


**Full Changelog**: https://github.com/openkcm/krypton/compare/v0.4.0...v0.5.0

## 0.4.0 (2026-11-24)

## What's Changed
* feat: implement test provider service by @fabenan-f in https://github.com/openkcm/krypton/pull/292
* fix: api-specs for aws kms auth by @fabenan-f in https://github.com/openkcm/krypton/pull/299
* feat: add test provider as binding option for root key by @fabenan-f in https://github.com/openkcm/krypton/pull/300
* feat: add kmip for agents by @jithinkunjachan in https://github.com/openkcm/krypton/pull/298
* feat: add yok cli by @fabenan-f in https://github.com/openkcm/krypton/pull/301
* feat: add activate integration test by @jithinkunjachan in https://github.com/openkcm/krypton/pull/302
* feat: reseal secrets by @fabenan-f in https://github.com/openkcm/krypton/pull/305
* feat: add suspend key CLI command and integration tests by @jithinkunjachan in https://github.com/openkcm/krypton/pull/303
* fix: remove incorrect revision-coupled FK by @fabenan-f in https://github.com/openkcm/krypton/pull/307
* chore(deps): bump golang.org/x/sys from 0.49.0 to 0.50.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/288
* chore(deps): bump github.com/testcontainers/testcontainers-go from 0.44.0 to 0.45.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/284
* chore(deps): bump github.com/testcontainers/testcontainers-go/modules/postgres from 0.44.0 to 0.45.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/285
* feat: add compromise key CLI command and integration tests by @jithinkunjachan in https://github.com/openkcm/krypton/pull/309
* feat: add aws kms sealer by @ykld-work in https://github.com/openkcm/krypton/pull/306

## New Contributors
* @ykld-work made their first contribution in https://github.com/openkcm/krypton/pull/306

**Full Changelog**: https://github.com/openkcm/krypton/compare/v0.3.0...v0.4.0

## 0.3.0 (2026-11-12)

## What's Changed
* feat: add a test provider for testing purposes by @fabenan-f in https://github.com/openkcm/krypton/pull/290
* fix: adds support for windows version of kr by @apatsap in https://github.com/openkcm/krypton/pull/293
* fix: db isolation to read committed by @jithinkunjachan in https://github.com/openkcm/krypton/pull/294
* fix(chart): update Dockerfile.krypton to use release image's entrypoint by @nnicora in https://github.com/openkcm/krypton/pull/295

## New Contributors
* @apatsap made their first contribution in https://github.com/openkcm/krypton/pull/293

**Full Changelog**: https://github.com/openkcm/krypton/compare/v0.2.0...v0.3.0

## 0.2.0 (2026-11-11)

## What's Changed
* chore(deps): bump github.com/moby/go-archive from 0.2.0 to 0.3.0 in the go_modules group across 1 directory by @dependabot[bot] in https://github.com/openkcm/krypton/pull/223
* feat: chain transaction steps by @fabenan-f in https://github.com/openkcm/krypton/pull/217
* feat: auth mtls config by @jithinkunjachan in https://github.com/openkcm/krypton/pull/225
* fix: remove sonar workflow (temporarily) by @fabenan-f in https://github.com/openkcm/krypton/pull/229
* chore(deps): bump google.golang.org/protobuf from 1.36.11 to 1.36.12 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/215
* chore(deps): bump github.com/testcontainers/testcontainers-go/modules/postgres from 0.43.0 to 0.44.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/212
* chore(deps): bump github.com/openkcm/orbital from 0.6.0 to 0.6.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/210
* chore(deps): bump modernc.org/sqlite from 1.55.0 to 1.56.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/209
* feat: enable no-dump for secure memory in agent and root by @jithinkunjachan in https://github.com/openkcm/krypton/pull/228
* chore(deps): bump google.golang.org/grpc from 1.83.0 to 1.83.1 in the go_modules group across 1 directory by @dependabot[bot] in https://github.com/openkcm/krypton/pull/226
* feat: resolve and include mTLS identity configs in agent registration by @jithinkunjachan in https://github.com/openkcm/krypton/pull/227
* chore: update go version to 1.27.1 by @NamanBalaji in https://github.com/openkcm/krypton/pull/216
* feat: add connection configs to agent registration by @jithinkunjachan in https://github.com/openkcm/krypton/pull/235
* feat: add action status info to cli by @fabenan-f in https://github.com/openkcm/krypton/pull/236
* feat: add per-RPC secure memory vault lifecycle handler by @jithinkunjachan in https://github.com/openkcm/krypton/pull/240
* feat: add orchestrator package an abstraction layer for orbital by @NamanBalaji in https://github.com/openkcm/krypton/pull/239
* feat: implement sealer gRPC service with secure memory vault tracking by @jithinkunjachan in https://github.com/openkcm/krypton/pull/238
* feat: root to agent upsert key rpc by @fabenan-f in https://github.com/openkcm/krypton/pull/243
* fix: add sql migrate node flag by @fabenan-f in https://github.com/openkcm/krypton/pull/244
* feat: add RPCManager for remote parent key provider seal/unseal over … by @jithinkunjachan in https://github.com/openkcm/krypton/pull/245
* feat: add agent tenant upsert gRPC service by @jithinkunjachan in https://github.com/openkcm/krypton/pull/246
* feat: announce key handlers by @fabenan-f in https://github.com/openkcm/krypton/pull/248
* feat: add announcekeyv2 handler with agent tenant auto-upsert by @jithinkunjachan in https://github.com/openkcm/krypton/pull/249
* feat: migrate announce-key workflow to the new orchestrator by @fabenan-f in https://github.com/openkcm/krypton/pull/250
* chore(deps): bump github.com/moby/moby/api from 1.55.0 to 1.56.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/234
* chore(deps): bump golang.org/x/sys from 0.47.0 to 0.48.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/237
* fix: replace announcekey pkg and delete reconciler pkg by @fabenan-f in https://github.com/openkcm/krypton/pull/252
* feat: separate tenant validation from upsert in announce-key handler by @jithinkunjachan in https://github.com/openkcm/krypton/pull/253
* feat: add integration announce tenant creation by @jithinkunjachan in https://github.com/openkcm/krypton/pull/254
* feat: implement action service by @fabenan-f in https://github.com/openkcm/krypton/pull/255
* chore(deps): bump golang.org/x/term from 0.45.0 to 0.46.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/241
* chore(deps): bump github.com/openbao/openbao/api/v2 from 2.6.0 to 2.7.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/242
* chore(deps): bump modernc.org/sqlite from 1.58.0 to 1.60.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/258
* refactor: replace inline gRPC dial in RPCManager with grpcconn.Registry by @jithinkunjachan in https://github.com/openkcm/krypton/pull/256
* fix: uniform key cli output by @fabenan-f in https://github.com/openkcm/krypton/pull/259
* chore(deps): bump google.golang.org/grpc from 1.83.2 to 1.84.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/257
* fix: extract sealer into its own pkg by @fabenan-f in https://github.com/openkcm/krypton/pull/268
* chore(deps): bump golang.org/x/term from 0.46.0 to 0.47.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/266
* chore(deps): bump github.com/moby/moby/api from 1.56.0 to 1.56.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/262
* chore(deps): bump modernc.org/sqlite from 1.60.0 to 1.60.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/260
* feat(store): filter GetDescendantKeys by LifeCycleState and Status by @jithinkunjachan in https://github.com/openkcm/krypton/pull/263
* feat: add api specs for sealer router by @fabenan-f in https://github.com/openkcm/krypton/pull/267
* feat: add cascading key tree activation with FilterKeyTree, UpdateKey by @jithinkunjachan in https://github.com/openkcm/krypton/pull/264
* chore(deps): bump github.com/openbao/openbao/api/v2 from 2.7.0 to 2.7.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/261
* fix: update the chart and add unit tests for it by @nnicora in https://github.com/openkcm/krypton/pull/269
* feat add cascading 3 by @jithinkunjachan in https://github.com/openkcm/krypton/pull/270
* feat: add api spec for root key service by @fabenan-f in https://github.com/openkcm/krypton/pull/273
* add: Activate key job Handler  by @jithinkunjachan in https://github.com/openkcm/krypton/pull/274
* feat: add SuspendKey gRPC endpoint with bottom-up cascading support by @jithinkunjachan in https://github.com/openkcm/krypton/pull/275
* ref: extract all handler to orchestrator by @jithinkunjachan in https://github.com/openkcm/krypton/pull/277
* feat: add root key service implementation by @fabenan-f in https://github.com/openkcm/krypton/pull/278
* chore(deps): bump google.golang.org/grpc from 1.84.0 to 1.85.0 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/276
* chore(deps): bump github.com/go-jose/go-jose/v4 from 4.1.5 to 4.1.6 in the go_modules group across 1 directory by @dependabot[bot] in https://github.com/openkcm/krypton/pull/279
* chore(deps): bump modernc.org/sqlite from 1.60.1 to 1.61.1 by @dependabot[bot] in https://github.com/openkcm/krypton/pull/280
* feat: add admin deactivate a key by @jithinkunjachan in https://github.com/openkcm/krypton/pull/281
* feature: add compromise keys handler by @jithinkunjachan in https://github.com/openkcm/krypton/pull/283
* fix: make vault terms more standardized by @fabenan-f in https://github.com/openkcm/krypton/pull/286
* feat: add task handlers by @jithinkunjachan in https://github.com/openkcm/krypton/pull/287


**Full Changelog**: https://github.com/openkcm/krypton/compare/v0.1.0...v0.2.0

## [0.1.0](https://github.com/openkcm/krypton/compare/v0.0.1...v0.1.0) (2026-08-28)


### Features

* add  CLI command to retrieve a single key by tenant and key ID  ([0eedebb](https://github.com/openkcm/krypton/commit/0eedebbb8c33078903f34f59a7cb4a30cccaaaf2))
* add activate-key CLI command and integration tests  ([3323f70](https://github.com/openkcm/krypton/commit/3323f70b559684ddbfc341fdb5ec65509c2dbdb5))
* add ActivateKey RPC implementation  ([277c068](https://github.com/openkcm/krypton/commit/277c068f12a40495c0971aa958c7406b3696991f))
* add AES-256 secret key generation with secure memory ([030bf94](https://github.com/openkcm/krypton/commit/030bf9437f48df5f7dc362405f8f7c2d715d9b08))
* add agent and root server ([1a9d552](https://github.com/openkcm/krypton/commit/1a9d552ddc4116c9b01ac280b26bfbfade05433f))
* add agent deregister endpoint with client  ([16097ae](https://github.com/openkcm/krypton/commit/16097ae3fbbfccdd851b3a0aa825db3780da90dc))
* add agent heartbeat endpoint with client  ([63a0945](https://github.com/openkcm/krypton/commit/63a094517341f1c324feb048e390f7b0b1d2d350))
* add announce key cli ([#163](https://github.com/openkcm/krypton/issues/163)) ([2b23b3e](https://github.com/openkcm/krypton/commit/2b23b3ef87d4c9f544b3b0b6c9808ab6655f0c51))
* add base key api and announce key req ([#132](https://github.com/openkcm/krypton/issues/132)) ([98cc0c6](https://github.com/openkcm/krypton/commit/98cc0c62e9120aff1d8c788c75ce270873ca1031))
* add CLI commands for fetching parent and descendant keys  ([ce8fbd2](https://github.com/openkcm/krypton/commit/ce8fbd242f0bf912cdeaa9d0c770dac875ce5b13))
* Add Code of Conduct link and EU funding logo to README ([0243616](https://github.com/openkcm/krypton/commit/024361646e3968456edfdd13e6abfe125c1e6cf2))
* add combined life cycle and processing state update for keys  ([c980c84](https://github.com/openkcm/krypton/commit/c980c84703c0550af1d9526f0ed9f5cd031e6c78))
* add cryptor package with encrypt/decrypt interfaces  ([1228259](https://github.com/openkcm/krypton/commit/1228259c9498fb2fdac824754b503e0e91d55c18))
* add cryptor spec to key binding ([543aa66](https://github.com/openkcm/krypton/commit/543aa6641790fb97d4182da0f9a2bbda05d05c3a)), closes [#161](https://github.com/openkcm/krypton/issues/161)
* add DestroyTenant and make vault destroy operations idempotent  ([581d870](https://github.com/openkcm/krypton/commit/581d870e490cddea4642f574b2f6882e17220229))
* add ExportSecret and using it in KMIP get handler ([#193](https://github.com/openkcm/krypton/issues/193)) ([048470f](https://github.com/openkcm/krypton/commit/048470f2275b0be932c355cdc6cb09e9150c0139))
* add get keys CLI command with filtering and pagination  ([dcc0b16](https://github.com/openkcm/krypton/commit/dcc0b165e25446334968d6d7ecc35047f1055495))
* add GetKeyChain and GetKeyTree store operations  ([0476df3](https://github.com/openkcm/krypton/commit/0476df3e01db589aa92e4c103bf21797140b2a63))
* add GetKeyChain gRPC endpoint to admin KeyService  ([53f299a](https://github.com/openkcm/krypton/commit/53f299a1c5d46580e92f9a7393363b6aaf2eeed9))
* add gRPC agent service with proto definition and tests  ([d6bc0bb](https://github.com/openkcm/krypton/commit/d6bc0bb78928eeae3aaf4f5518f30b1b27eb2533))
* add grpc endpoint for getting a keys descendants  ([0139c59](https://github.com/openkcm/krypton/commit/0139c594ff89cb6ead4241b1b1f7a1db22cad245))
* add identity package with URI-based entity model ([2b50521](https://github.com/openkcm/krypton/commit/2b50521e2b0b7f9427c8419b0e8aa624ec672edd)), closes [#138](https://github.com/openkcm/krypton/issues/138)
* add identity selector ([417353f](https://github.com/openkcm/krypton/commit/417353ffe693ed45b872ad04e096e4f8242720f0)), closes [#148](https://github.com/openkcm/krypton/issues/148)
* add implementation for base KMIP server ([#173](https://github.com/openkcm/krypton/issues/173)) ([d9e27b1](https://github.com/openkcm/krypton/commit/d9e27b1df60043805a96e4cd45837c26c122e6bf))
* add Import method to MemVault for inserting existing securemem Data  ([718f9bb](https://github.com/openkcm/krypton/commit/718f9bb1584c2b0b5923301c75fca494372acfd6))
* add integration test for agent registration lifecycle  ([1ab80a2](https://github.com/openkcm/krypton/commit/1ab80a2efbcc143b20e1c736d2f9ee9fd819ce10))
* add key lifecycle state and operation logic ([#94](https://github.com/openkcm/krypton/issues/94)) ([410959a](https://github.com/openkcm/krypton/commit/410959af7d6978da2c607330cf1cdfa05a30f401))
* add key processor ([9cb1ff3](https://github.com/openkcm/krypton/commit/9cb1ff3dbb6393b016e0e4a20375bb44a941806b)), closes [#168](https://github.com/openkcm/krypton/issues/168)
* add key processor manager ([2c35005](https://github.com/openkcm/krypton/commit/2c350051179031ceaa8b627c6a84516597f287ac)), closes [#177](https://github.com/openkcm/krypton/issues/177)
* add key version model ([aa59b0c](https://github.com/openkcm/krypton/commit/aa59b0ce159a44da2770ef2cb206212655f9a7ef)), closes [#179](https://github.com/openkcm/krypton/issues/179)
* add key version store and sql implementation ([794699f](https://github.com/openkcm/krypton/commit/794699fa3f52e83680cdebbf5af83aca2ed1ec2d)), closes [#180](https://github.com/openkcm/krypton/issues/180)
* add KeyHierarchy and KeySpec validation  ([a323b81](https://github.com/openkcm/krypton/commit/a323b819febb485d99250fcf0d8090d302a6ea82))
* add KMIP verification to activate-key integration tests  ([7174a57](https://github.com/openkcm/krypton/commit/7174a5701c8cd32f56351cb2a7e291100c3da388))
* add label configuration and validation for key specs  ([7f93649](https://github.com/openkcm/krypton/commit/7f936497a5d35ac355aacf668887f95aa8520bd9))
* add ListKeys RPC with cursor-based pagination and filtering  ([b880fc5](https://github.com/openkcm/krypton/commit/b880fc5e0ffaf6455803043870f60928f414df93))
* add ListKeys with cursor-based pagination and filtering  ([7475985](https://github.com/openkcm/krypton/commit/7475985fc8807797670af7e275a0fba59cca2e83))
* add mTLS authentication and refactor login into subcommands  ([ea14915](https://github.com/openkcm/krypton/commit/ea1491541ff473ee39cb55aaa8ecb28f87b80961))
* add mTLS client credentials to agent-root gRPC connection  ([b3a6c27](https://github.com/openkcm/krypton/commit/b3a6c27ff830fb9594703599895804150dd1984b))
* add OpenBao vault implementation  ([5680065](https://github.com/openkcm/krypton/commit/5680065c2b815cc3245a3b2995df14b001677ba4))
* add registry store for tracking agent registrations  ([0a509eb](https://github.com/openkcm/krypton/commit/0a509eb0eca623326e66b04165a3028cfec6f16e))
* add sealer config ([f4ee978](https://github.com/openkcm/krypton/commit/f4ee978e38048f60815fb094acbf4c844794063c)), closes [#192](https://github.com/openkcm/krypton/issues/192)
* add sealer interface ([730ef87](https://github.com/openkcm/krypton/commit/730ef8742fce70a1b2e58f16d15bd5e351564e07)), closes [#186](https://github.com/openkcm/krypton/issues/186)
* add secret and cryptor provider ([abd8af6](https://github.com/openkcm/krypton/commit/abd8af67fa8389b858a2cfe8e25683eb3d8a3655)), closes [#159](https://github.com/openkcm/krypton/issues/159)
* add secure memory vault with mmap and mprotect  ([d781c3b](https://github.com/openkcm/krypton/commit/d781c3b241be4c0f0c306e6ffef17dc791583769))
* add securemem handler and dump protection tests ([9419479](https://github.com/openkcm/krypton/commit/9419479e3f727368f19f5ca470f3f08cc941d0c8))
* add simple worker  ([f490e35](https://github.com/openkcm/krypton/commit/f490e350886715826d6d02d60f4b356e638c0000))
* add static secret cryptor  ([5f2012b](https://github.com/openkcm/krypton/commit/5f2012b3fd7bfdc7eae49643fe1a2176a5c1c065))
* add typed vault config parsing with polymorphic YAML unmarshalling  ([8222554](https://github.com/openkcm/krypton/commit/82225541c21e8315f678029420a13c8d6225f1d7))
* add UpdateRegistrationStatus to agent store ([8d8905d](https://github.com/openkcm/krypton/commit/8d8905d77884a4dbe13da03ecc7414f440a4f32b))
* add ValidateActivateKey to key validator  ([0f47fc4](https://github.com/openkcm/krypton/commit/0f47fc42f62842e06b2872d9c9f3b98be68ca2a8))
* add vault interface ([d1b15f3](https://github.com/openkcm/krypton/commit/d1b15f382cbe17c497652a1317fcbf2816ac5c2d)), closes [#150](https://github.com/openkcm/krypton/issues/150)
* add vault provider ([6ba165e](https://github.com/openkcm/krypton/commit/6ba165e144282e7e9feca76bce3937db7fa78c41)), closes [#160](https://github.com/openkcm/krypton/issues/160)
* added reconciler package with manager creation logic ([#131](https://github.com/openkcm/krypton/issues/131)) ([0a5b2fe](https://github.com/openkcm/krypton/commit/0a5b2feec1189b5a7e59a19c0a995cffbfe200f3))
* added topology struct and basic validations ([#89](https://github.com/openkcm/krypton/issues/89)) ([b677c53](https://github.com/openkcm/krypton/commit/b677c5351e84a97c9b62694f226223fb005dbd41))
* added transactions for the database store ([#213](https://github.com/openkcm/krypton/issues/213)) ([4a2cdff](https://github.com/openkcm/krypton/commit/4a2cdff4b49ceac5e1f15ee32ed6b879b75729e3))
* admin interface for create and get tenant ([7a99b39](https://github.com/openkcm/krypton/commit/7a99b3974c88b17e4bc1fff2def52119d7af551b)), closes [#77](https://github.com/openkcm/krypton/issues/77)
* agent registration and list and delete endpoint  ([8cbb61c](https://github.com/openkcm/krypton/commit/8cbb61c64dcfaba0c3a21330f5273631e4ab8cdf))
* change key version from string to int and add ORDER BY in Listkeyversion  ([2d56f15](https://github.com/openkcm/krypton/commit/2d56f154def575925a99f2d1dc0d38cc5995226f))
* CLI command + API for listing tenants ([ba0acc5](https://github.com/openkcm/krypton/commit/ba0acc54d5f5f429a150bde5bb940a5ecb58bb0b)), closes [#99](https://github.com/openkcm/krypton/issues/99)
* cli for creating and getting tenants ([d6959d0](https://github.com/openkcm/krypton/commit/d6959d029abe2ec25b577b6069b197d3aa90000b)), closes [#83](https://github.com/openkcm/krypton/issues/83)
* cli login ([9b027fa](https://github.com/openkcm/krypton/commit/9b027faf9cecdccc7bd34ccfd7d21fff149828f7)), closes [#75](https://github.com/openkcm/krypton/issues/75)
* CLI output select method ([6b7efba](https://github.com/openkcm/krypton/commit/6b7efba4d92b23137183d42023eab5adb2b06427)), closes [#110](https://github.com/openkcm/krypton/issues/110)
* **cli:** apply output package ([7a7e5fa](https://github.com/openkcm/krypton/commit/7a7e5fa9d4555918e407c4fe80438f5d306a1cc1)), closes [#95](https://github.com/openkcm/krypton/issues/95)
* **cli:** rendering output ([99a11ed](https://github.com/openkcm/krypton/commit/99a11ed659b6ba863b072a3e0e25aeed989f145e)), closes [#93](https://github.com/openkcm/krypton/issues/93)
* **cli:** store tenant selection in state file ([291fbd7](https://github.com/openkcm/krypton/commit/291fbd7b5c869ea177c72fc8572db9260835d373)), closes [#116](https://github.com/openkcm/krypton/issues/116)
* **cli:** terminal selector ([6ba7b35](https://github.com/openkcm/krypton/commit/6ba7b359ab99f28064937f07e2f642d252646d84)), closes [#113](https://github.com/openkcm/krypton/issues/113)
* consolidate agent communication to gRPC  ([2f89915](https://github.com/openkcm/krypton/commit/2f899152ea1e5b583805459f593583358308e508))
* implement AES-256-GCM encrypt/decrypt with secure memory  ([fc895f5](https://github.com/openkcm/krypton/commit/fc895f5b86d2405d7189fc116c699e766a5498c3))
* implement kmip get attributes endpoint ([#207](https://github.com/openkcm/krypton/issues/207)) ([2a388eb](https://github.com/openkcm/krypton/commit/2a388eb57cd892144db5be0e6952d90663b7792f))
* implemented announce key reconciliation ([#143](https://github.com/openkcm/krypton/issues/143)) ([45b4343](https://github.com/openkcm/krypton/commit/45b4343d3673d5f5dc05b79184f04332599f99d6))
* implemented config parsing for root and agent ([#101](https://github.com/openkcm/krypton/issues/101)) ([a11ea9f](https://github.com/openkcm/krypton/commit/a11ea9f6db5116d4dcdf735e013680389d9dd8e4))
* make ImportKey idempotent and fix securemem test cleanup  ([c71f12d](https://github.com/openkcm/krypton/commit/c71f12d5661c3b9488e41304bec0bc51cb084503))
* make key processor manager version aware ([20fc1fa](https://github.com/openkcm/krypton/commit/20fc1fa44917c5c2de7a26a50cb67c75c973d9d3)), closes [#184](https://github.com/openkcm/krypton/issues/184)
* modify helm chart ([7f7f1ee](https://github.com/openkcm/krypton/commit/7f7f1eee77aa78b6dc998c7785aaa441647b3277)), closes [#191](https://github.com/openkcm/krypton/issues/191)
* reworked announce key flow and validation ([#158](https://github.com/openkcm/krypton/issues/158)) ([65731f7](https://github.com/openkcm/krypton/commit/65731f7f4053481d85f14eee337ff9a90dda9fe3))
* securemem add cleanup for data  ([7dc1a7f](https://github.com/openkcm/krypton/commit/7dc1a7f227c305100a0184c76069755eb1aaa55a))
* securemem add MemVault for secure in-memory storage  ([aecff09](https://github.com/openkcm/krypton/commit/aecff09db4160527e6a23098f35cbdd7e7ca5a36))
* securemem redact sensitive data from logs and prints  ([2a32930](https://github.com/openkcm/krypton/commit/2a329307c9884a04b38728049e3e544dd8cf2855))
* **store:** add key version state transitions with optimistic locking  ([8d5a09d](https://github.com/openkcm/krypton/commit/8d5a09d29f62bda65fe003d4bd371ba695521661))


### Bug Fixes

* add revision to vault operations ([9e4e518](https://github.com/openkcm/krypton/commit/9e4e518a8a237e69c7b36978aacfa4b01fe11cea)), closes [#181](https://github.com/openkcm/krypton/issues/181)
* adjust the code to fit the core logic operations into the operations implementations ([#9](https://github.com/openkcm/krypton/issues/9)) ([642ed15](https://github.com/openkcm/krypton/commit/642ed1510bf07484dc3a3e7197a72292656f05e9))
* analysis.sh to cleanup tmp dir  ([3e89c40](https://github.com/openkcm/krypton/commit/3e89c4055f2c0d8e3362480cb84cb595b6afaa46))
* change postgres database creation in integration tests  ([bccca17](https://github.com/openkcm/krypton/commit/bccca17f75fde0345e221f80a37041e11fdbe9fa))
* decouple hierarchy from bindings in key processor manager ([8ef5581](https://github.com/openkcm/krypton/commit/8ef55811675c5d1139c48763eb13cc4f5ecc77fe)), closes [#204](https://github.com/openkcm/krypton/issues/204)
* **deps:** bump github.com/openkcm/common-sdk from 1.6.0 to 1.6.2 ([#5](https://github.com/openkcm/krypton/issues/5)) ([a2e10a7](https://github.com/openkcm/krypton/commit/a2e10a7cda495151f98ef0e09ecfcffe21a027bf))
* **deps:** bump github.com/openkcm/common-sdk from 1.6.2 to 1.8.0 ([#13](https://github.com/openkcm/krypton/issues/13)) ([9026ccf](https://github.com/openkcm/krypton/commit/9026ccfd8855fd0bb40955668b30ee3d72a73152))
* **deps:** bump github.com/openkcm/common-sdk from 1.8.0 to 1.11.0 ([#65](https://github.com/openkcm/krypton/issues/65)) ([5b3311c](https://github.com/openkcm/krypton/commit/5b3311cf7708a81db55dbb6d50964916549123c9))
* **deps:** bump github.com/spf13/cobra from 1.10.1 to 1.10.2 ([#14](https://github.com/openkcm/krypton/issues/14)) ([34b3c3c](https://github.com/openkcm/krypton/commit/34b3c3c4e18ab514ca2c7b9c70d58b16a9b98404))
* deregister agent before closing RPC server during shutdown  ([e9a91a8](https://github.com/openkcm/krypton/commit/e9a91a8ca2014ffd0824a90595ef8c8b3bb6fadb))
* escape sql LIKE/ILIKE wildcards ([a1a2931](https://github.com/openkcm/krypton/commit/a1a2931f6bea9b3ec8df12f8fc90349e4b15f987)), closes [#198](https://github.com/openkcm/krypton/issues/198)
* generalize the base of crypto as service ([#8](https://github.com/openkcm/krypton/issues/8)) ([afbc676](https://github.com/openkcm/krypton/commit/afbc6760764b3764e5d2b3bcdc2523c906188d3e))
* include delegation mechanism for edge behaviour ([#15](https://github.com/openkcm/krypton/issues/15)) ([9f8412d](https://github.com/openkcm/krypton/commit/9f8412d2db5ea07d53501c52ebbdc6c69012d981))
* include the initial kmip handling ([#7](https://github.com/openkcm/krypton/issues/7)) ([3278b52](https://github.com/openkcm/krypton/commit/3278b5286482bd0ae2943590996eedcf47268595))
* make the corrections after big renaming ([5f3b39f](https://github.com/openkcm/krypton/commit/5f3b39f5eae4b958bb2e859672e03a7b5fd909ca))
* move kmip handlers under the core package ([3acafb2](https://github.com/openkcm/krypton/commit/3acafb2818e9cfed77f25d2a0b5c61aa8c9e1b09))
* move operations package into the core ([f7caa94](https://github.com/openkcm/krypton/commit/f7caa94237c68fea28c0862f32338f57d0f8314e))
* prepare release github workflows ([#219](https://github.com/openkcm/krypton/issues/219)) ([4910a02](https://github.com/openkcm/krypton/commit/4910a02d442b91f5dc4e377d061bc1c57ca23c91))
* rearrange the source code ([#17](https://github.com/openkcm/krypton/issues/17)) ([b7aafef](https://github.com/openkcm/krypton/commit/b7aafefb69021ed1d645576f018fe81301a1a595))
* renamed some chart names ([bf46c50](https://github.com/openkcm/krypton/commit/bf46c508dd765c239e2f86ebf7124a14569b5391))
* renamed two folders ([9bb6654](https://github.com/openkcm/krypton/commit/9bb6654b82308f59d463fc43b3e5dd30d1d9bf63))
* renaming crypto to krypton ([24566a3](https://github.com/openkcm/krypton/commit/24566a3a1f1a46d1f0169cd5d6249acef67e8ca7))
* replace http/rest with grpc for admin API ([e3a8078](https://github.com/openkcm/krypton/commit/e3a80789b84479a862bb12409f3f1c21b2e9daab)), closes [#123](https://github.com/openkcm/krypton/issues/123)
* restart project from scratch ([be61af1](https://github.com/openkcm/krypton/commit/be61af19d4710daeb5b7ff2b8502519f569efe25)), closes [#72](https://github.com/openkcm/krypton/issues/72)
* some re-arrangements on core package ([d75854a](https://github.com/openkcm/krypton/commit/d75854abab962403c7e0c034d479334bace9263b))
* transform the crypto into a modular service ([#6](https://github.com/openkcm/krypton/issues/6)) ([caba78d](https://github.com/openkcm/krypton/commit/caba78d97af0178740fb058cd77d68d2ad7c2453))
* use kr http client in admin client ([8dcff4d](https://github.com/openkcm/krypton/commit/8dcff4d4de43b15d29f557f229196d9098c2bdd7)), closes [#103](https://github.com/openkcm/krypton/issues/103)
* use the status serve provided by the common sdk ([#21](https://github.com/openkcm/krypton/issues/21)) ([34c0bc3](https://github.com/openkcm/krypton/commit/34c0bc3693fa16a04a3b1c3b6772f498e7797bc4))
* worker for correct context cancel  ([a0c9ca4](https://github.com/openkcm/krypton/commit/a0c9ca43ac7a7339a0d1761797cf49d0da414bfa))

## [0.1.0](https://github.com/openkcm/krypton/compare/v0.0.1...v0.1.0) (2026-08-27)


### Features

* add  CLI command to retrieve a single key by tenant and key ID  ([0eedebb](https://github.com/openkcm/krypton/commit/0eedebbb8c33078903f34f59a7cb4a30cccaaaf2))
* add activate-key CLI command and integration tests  ([3323f70](https://github.com/openkcm/krypton/commit/3323f70b559684ddbfc341fdb5ec65509c2dbdb5))
* add ActivateKey RPC implementation  ([277c068](https://github.com/openkcm/krypton/commit/277c068f12a40495c0971aa958c7406b3696991f))
* add AES-256 secret key generation with secure memory ([030bf94](https://github.com/openkcm/krypton/commit/030bf9437f48df5f7dc362405f8f7c2d715d9b08))
* add agent and root server ([1a9d552](https://github.com/openkcm/krypton/commit/1a9d552ddc4116c9b01ac280b26bfbfade05433f))
* add agent deregister endpoint with client  ([16097ae](https://github.com/openkcm/krypton/commit/16097ae3fbbfccdd851b3a0aa825db3780da90dc))
* add agent heartbeat endpoint with client  ([63a0945](https://github.com/openkcm/krypton/commit/63a094517341f1c324feb048e390f7b0b1d2d350))
* add announce key cli ([#163](https://github.com/openkcm/krypton/issues/163)) ([2b23b3e](https://github.com/openkcm/krypton/commit/2b23b3ef87d4c9f544b3b0b6c9808ab6655f0c51))
* add base key api and announce key req ([#132](https://github.com/openkcm/krypton/issues/132)) ([98cc0c6](https://github.com/openkcm/krypton/commit/98cc0c62e9120aff1d8c788c75ce270873ca1031))
* add CLI commands for fetching parent and descendant keys  ([ce8fbd2](https://github.com/openkcm/krypton/commit/ce8fbd242f0bf912cdeaa9d0c770dac875ce5b13))
* Add Code of Conduct link and EU funding logo to README ([0243616](https://github.com/openkcm/krypton/commit/024361646e3968456edfdd13e6abfe125c1e6cf2))
* add combined life cycle and processing state update for keys  ([c980c84](https://github.com/openkcm/krypton/commit/c980c84703c0550af1d9526f0ed9f5cd031e6c78))
* add cryptor package with encrypt/decrypt interfaces  ([1228259](https://github.com/openkcm/krypton/commit/1228259c9498fb2fdac824754b503e0e91d55c18))
* add cryptor spec to key binding ([543aa66](https://github.com/openkcm/krypton/commit/543aa6641790fb97d4182da0f9a2bbda05d05c3a)), closes [#161](https://github.com/openkcm/krypton/issues/161)
* add DestroyTenant and make vault destroy operations idempotent  ([581d870](https://github.com/openkcm/krypton/commit/581d870e490cddea4642f574b2f6882e17220229))
* add ExportSecret and using it in KMIP get handler ([#193](https://github.com/openkcm/krypton/issues/193)) ([048470f](https://github.com/openkcm/krypton/commit/048470f2275b0be932c355cdc6cb09e9150c0139))
* add get keys CLI command with filtering and pagination  ([dcc0b16](https://github.com/openkcm/krypton/commit/dcc0b165e25446334968d6d7ecc35047f1055495))
* add GetKeyChain and GetKeyTree store operations  ([0476df3](https://github.com/openkcm/krypton/commit/0476df3e01db589aa92e4c103bf21797140b2a63))
* add GetKeyChain gRPC endpoint to admin KeyService  ([53f299a](https://github.com/openkcm/krypton/commit/53f299a1c5d46580e92f9a7393363b6aaf2eeed9))
* add gRPC agent service with proto definition and tests  ([d6bc0bb](https://github.com/openkcm/krypton/commit/d6bc0bb78928eeae3aaf4f5518f30b1b27eb2533))
* add grpc endpoint for getting a keys descendants  ([0139c59](https://github.com/openkcm/krypton/commit/0139c594ff89cb6ead4241b1b1f7a1db22cad245))
* add identity package with URI-based entity model ([2b50521](https://github.com/openkcm/krypton/commit/2b50521e2b0b7f9427c8419b0e8aa624ec672edd)), closes [#138](https://github.com/openkcm/krypton/issues/138)
* add identity selector ([417353f](https://github.com/openkcm/krypton/commit/417353ffe693ed45b872ad04e096e4f8242720f0)), closes [#148](https://github.com/openkcm/krypton/issues/148)
* add implementation for base KMIP server ([#173](https://github.com/openkcm/krypton/issues/173)) ([d9e27b1](https://github.com/openkcm/krypton/commit/d9e27b1df60043805a96e4cd45837c26c122e6bf))
* add Import method to MemVault for inserting existing securemem Data  ([718f9bb](https://github.com/openkcm/krypton/commit/718f9bb1584c2b0b5923301c75fca494372acfd6))
* add integration test for agent registration lifecycle  ([1ab80a2](https://github.com/openkcm/krypton/commit/1ab80a2efbcc143b20e1c736d2f9ee9fd819ce10))
* add key lifecycle state and operation logic ([#94](https://github.com/openkcm/krypton/issues/94)) ([410959a](https://github.com/openkcm/krypton/commit/410959af7d6978da2c607330cf1cdfa05a30f401))
* add key processor ([9cb1ff3](https://github.com/openkcm/krypton/commit/9cb1ff3dbb6393b016e0e4a20375bb44a941806b)), closes [#168](https://github.com/openkcm/krypton/issues/168)
* add key processor manager ([2c35005](https://github.com/openkcm/krypton/commit/2c350051179031ceaa8b627c6a84516597f287ac)), closes [#177](https://github.com/openkcm/krypton/issues/177)
* add key version model ([aa59b0c](https://github.com/openkcm/krypton/commit/aa59b0ce159a44da2770ef2cb206212655f9a7ef)), closes [#179](https://github.com/openkcm/krypton/issues/179)
* add key version store and sql implementation ([794699f](https://github.com/openkcm/krypton/commit/794699fa3f52e83680cdebbf5af83aca2ed1ec2d)), closes [#180](https://github.com/openkcm/krypton/issues/180)
* add KeyHierarchy and KeySpec validation  ([a323b81](https://github.com/openkcm/krypton/commit/a323b819febb485d99250fcf0d8090d302a6ea82))
* add KMIP verification to activate-key integration tests  ([7174a57](https://github.com/openkcm/krypton/commit/7174a5701c8cd32f56351cb2a7e291100c3da388))
* add label configuration and validation for key specs  ([7f93649](https://github.com/openkcm/krypton/commit/7f936497a5d35ac355aacf668887f95aa8520bd9))
* add ListKeys RPC with cursor-based pagination and filtering  ([b880fc5](https://github.com/openkcm/krypton/commit/b880fc5e0ffaf6455803043870f60928f414df93))
* add ListKeys with cursor-based pagination and filtering  ([7475985](https://github.com/openkcm/krypton/commit/7475985fc8807797670af7e275a0fba59cca2e83))
* add mTLS authentication and refactor login into subcommands  ([ea14915](https://github.com/openkcm/krypton/commit/ea1491541ff473ee39cb55aaa8ecb28f87b80961))
* add mTLS client credentials to agent-root gRPC connection  ([b3a6c27](https://github.com/openkcm/krypton/commit/b3a6c27ff830fb9594703599895804150dd1984b))
* add OpenBao vault implementation  ([5680065](https://github.com/openkcm/krypton/commit/5680065c2b815cc3245a3b2995df14b001677ba4))
* add registry store for tracking agent registrations  ([0a509eb](https://github.com/openkcm/krypton/commit/0a509eb0eca623326e66b04165a3028cfec6f16e))
* add sealer config ([f4ee978](https://github.com/openkcm/krypton/commit/f4ee978e38048f60815fb094acbf4c844794063c)), closes [#192](https://github.com/openkcm/krypton/issues/192)
* add sealer interface ([730ef87](https://github.com/openkcm/krypton/commit/730ef8742fce70a1b2e58f16d15bd5e351564e07)), closes [#186](https://github.com/openkcm/krypton/issues/186)
* add secret and cryptor provider ([abd8af6](https://github.com/openkcm/krypton/commit/abd8af67fa8389b858a2cfe8e25683eb3d8a3655)), closes [#159](https://github.com/openkcm/krypton/issues/159)
* add secure memory vault with mmap and mprotect  ([d781c3b](https://github.com/openkcm/krypton/commit/d781c3b241be4c0f0c306e6ffef17dc791583769))
* add securemem handler and dump protection tests ([9419479](https://github.com/openkcm/krypton/commit/9419479e3f727368f19f5ca470f3f08cc941d0c8))
* add simple worker  ([f490e35](https://github.com/openkcm/krypton/commit/f490e350886715826d6d02d60f4b356e638c0000))
* add static secret cryptor  ([5f2012b](https://github.com/openkcm/krypton/commit/5f2012b3fd7bfdc7eae49643fe1a2176a5c1c065))
* add typed vault config parsing with polymorphic YAML unmarshalling  ([8222554](https://github.com/openkcm/krypton/commit/82225541c21e8315f678029420a13c8d6225f1d7))
* add UpdateRegistrationStatus to agent store ([8d8905d](https://github.com/openkcm/krypton/commit/8d8905d77884a4dbe13da03ecc7414f440a4f32b))
* add ValidateActivateKey to key validator  ([0f47fc4](https://github.com/openkcm/krypton/commit/0f47fc42f62842e06b2872d9c9f3b98be68ca2a8))
* add vault interface ([d1b15f3](https://github.com/openkcm/krypton/commit/d1b15f382cbe17c497652a1317fcbf2816ac5c2d)), closes [#150](https://github.com/openkcm/krypton/issues/150)
* add vault provider ([6ba165e](https://github.com/openkcm/krypton/commit/6ba165e144282e7e9feca76bce3937db7fa78c41)), closes [#160](https://github.com/openkcm/krypton/issues/160)
* added reconciler package with manager creation logic ([#131](https://github.com/openkcm/krypton/issues/131)) ([0a5b2fe](https://github.com/openkcm/krypton/commit/0a5b2feec1189b5a7e59a19c0a995cffbfe200f3))
* added topology struct and basic validations ([#89](https://github.com/openkcm/krypton/issues/89)) ([b677c53](https://github.com/openkcm/krypton/commit/b677c5351e84a97c9b62694f226223fb005dbd41))
* added transactions for the database store ([#213](https://github.com/openkcm/krypton/issues/213)) ([4a2cdff](https://github.com/openkcm/krypton/commit/4a2cdff4b49ceac5e1f15ee32ed6b879b75729e3))
* admin interface for create and get tenant ([7a99b39](https://github.com/openkcm/krypton/commit/7a99b3974c88b17e4bc1fff2def52119d7af551b)), closes [#77](https://github.com/openkcm/krypton/issues/77)
* agent registration and list and delete endpoint  ([8cbb61c](https://github.com/openkcm/krypton/commit/8cbb61c64dcfaba0c3a21330f5273631e4ab8cdf))
* change key version from string to int and add ORDER BY in Listkeyversion  ([2d56f15](https://github.com/openkcm/krypton/commit/2d56f154def575925a99f2d1dc0d38cc5995226f))
* CLI command + API for listing tenants ([ba0acc5](https://github.com/openkcm/krypton/commit/ba0acc54d5f5f429a150bde5bb940a5ecb58bb0b)), closes [#99](https://github.com/openkcm/krypton/issues/99)
* cli for creating and getting tenants ([d6959d0](https://github.com/openkcm/krypton/commit/d6959d029abe2ec25b577b6069b197d3aa90000b)), closes [#83](https://github.com/openkcm/krypton/issues/83)
* cli login ([9b027fa](https://github.com/openkcm/krypton/commit/9b027faf9cecdccc7bd34ccfd7d21fff149828f7)), closes [#75](https://github.com/openkcm/krypton/issues/75)
* CLI output select method ([6b7efba](https://github.com/openkcm/krypton/commit/6b7efba4d92b23137183d42023eab5adb2b06427)), closes [#110](https://github.com/openkcm/krypton/issues/110)
* **cli:** apply output package ([7a7e5fa](https://github.com/openkcm/krypton/commit/7a7e5fa9d4555918e407c4fe80438f5d306a1cc1)), closes [#95](https://github.com/openkcm/krypton/issues/95)
* **cli:** rendering output ([99a11ed](https://github.com/openkcm/krypton/commit/99a11ed659b6ba863b072a3e0e25aeed989f145e)), closes [#93](https://github.com/openkcm/krypton/issues/93)
* **cli:** store tenant selection in state file ([291fbd7](https://github.com/openkcm/krypton/commit/291fbd7b5c869ea177c72fc8572db9260835d373)), closes [#116](https://github.com/openkcm/krypton/issues/116)
* **cli:** terminal selector ([6ba7b35](https://github.com/openkcm/krypton/commit/6ba7b359ab99f28064937f07e2f642d252646d84)), closes [#113](https://github.com/openkcm/krypton/issues/113)
* consolidate agent communication to gRPC  ([2f89915](https://github.com/openkcm/krypton/commit/2f899152ea1e5b583805459f593583358308e508))
* implement AES-256-GCM encrypt/decrypt with secure memory  ([fc895f5](https://github.com/openkcm/krypton/commit/fc895f5b86d2405d7189fc116c699e766a5498c3))
* implement kmip get attributes endpoint ([#207](https://github.com/openkcm/krypton/issues/207)) ([2a388eb](https://github.com/openkcm/krypton/commit/2a388eb57cd892144db5be0e6952d90663b7792f))
* implemented announce key reconciliation ([#143](https://github.com/openkcm/krypton/issues/143)) ([45b4343](https://github.com/openkcm/krypton/commit/45b4343d3673d5f5dc05b79184f04332599f99d6))
* implemented config parsing for root and agent ([#101](https://github.com/openkcm/krypton/issues/101)) ([a11ea9f](https://github.com/openkcm/krypton/commit/a11ea9f6db5116d4dcdf735e013680389d9dd8e4))
* make ImportKey idempotent and fix securemem test cleanup  ([c71f12d](https://github.com/openkcm/krypton/commit/c71f12d5661c3b9488e41304bec0bc51cb084503))
* make key processor manager version aware ([20fc1fa](https://github.com/openkcm/krypton/commit/20fc1fa44917c5c2de7a26a50cb67c75c973d9d3)), closes [#184](https://github.com/openkcm/krypton/issues/184)
* modify helm chart ([7f7f1ee](https://github.com/openkcm/krypton/commit/7f7f1eee77aa78b6dc998c7785aaa441647b3277)), closes [#191](https://github.com/openkcm/krypton/issues/191)
* reworked announce key flow and validation ([#158](https://github.com/openkcm/krypton/issues/158)) ([65731f7](https://github.com/openkcm/krypton/commit/65731f7f4053481d85f14eee337ff9a90dda9fe3))
* securemem add cleanup for data  ([7dc1a7f](https://github.com/openkcm/krypton/commit/7dc1a7f227c305100a0184c76069755eb1aaa55a))
* securemem add MemVault for secure in-memory storage  ([aecff09](https://github.com/openkcm/krypton/commit/aecff09db4160527e6a23098f35cbdd7e7ca5a36))
* securemem redact sensitive data from logs and prints  ([2a32930](https://github.com/openkcm/krypton/commit/2a329307c9884a04b38728049e3e544dd8cf2855))
* **store:** add key version state transitions with optimistic locking  ([8d5a09d](https://github.com/openkcm/krypton/commit/8d5a09d29f62bda65fe003d4bd371ba695521661))


### Bug Fixes

* add revision to vault operations ([9e4e518](https://github.com/openkcm/krypton/commit/9e4e518a8a237e69c7b36978aacfa4b01fe11cea)), closes [#181](https://github.com/openkcm/krypton/issues/181)
* adjust the code to fit the core logic operations into the operations implementations ([#9](https://github.com/openkcm/krypton/issues/9)) ([642ed15](https://github.com/openkcm/krypton/commit/642ed1510bf07484dc3a3e7197a72292656f05e9))
* analysis.sh to cleanup tmp dir  ([3e89c40](https://github.com/openkcm/krypton/commit/3e89c4055f2c0d8e3362480cb84cb595b6afaa46))
* decouple hierarchy from bindings in key processor manager ([8ef5581](https://github.com/openkcm/krypton/commit/8ef55811675c5d1139c48763eb13cc4f5ecc77fe)), closes [#204](https://github.com/openkcm/krypton/issues/204)
* **deps:** bump github.com/openkcm/common-sdk from 1.6.0 to 1.6.2 ([#5](https://github.com/openkcm/krypton/issues/5)) ([a2e10a7](https://github.com/openkcm/krypton/commit/a2e10a7cda495151f98ef0e09ecfcffe21a027bf))
* **deps:** bump github.com/openkcm/common-sdk from 1.6.2 to 1.8.0 ([#13](https://github.com/openkcm/krypton/issues/13)) ([9026ccf](https://github.com/openkcm/krypton/commit/9026ccfd8855fd0bb40955668b30ee3d72a73152))
* **deps:** bump github.com/openkcm/common-sdk from 1.8.0 to 1.11.0 ([#65](https://github.com/openkcm/krypton/issues/65)) ([5b3311c](https://github.com/openkcm/krypton/commit/5b3311cf7708a81db55dbb6d50964916549123c9))
* **deps:** bump github.com/spf13/cobra from 1.10.1 to 1.10.2 ([#14](https://github.com/openkcm/krypton/issues/14)) ([34b3c3c](https://github.com/openkcm/krypton/commit/34b3c3c4e18ab514ca2c7b9c70d58b16a9b98404))
* deregister agent before closing RPC server during shutdown  ([e9a91a8](https://github.com/openkcm/krypton/commit/e9a91a8ca2014ffd0824a90595ef8c8b3bb6fadb))
* escape sql LIKE/ILIKE wildcards ([a1a2931](https://github.com/openkcm/krypton/commit/a1a2931f6bea9b3ec8df12f8fc90349e4b15f987)), closes [#198](https://github.com/openkcm/krypton/issues/198)
* generalize the base of crypto as service ([#8](https://github.com/openkcm/krypton/issues/8)) ([afbc676](https://github.com/openkcm/krypton/commit/afbc6760764b3764e5d2b3bcdc2523c906188d3e))
* include delegation mechanism for edge behaviour ([#15](https://github.com/openkcm/krypton/issues/15)) ([9f8412d](https://github.com/openkcm/krypton/commit/9f8412d2db5ea07d53501c52ebbdc6c69012d981))
* include the initial kmip handling ([#7](https://github.com/openkcm/krypton/issues/7)) ([3278b52](https://github.com/openkcm/krypton/commit/3278b5286482bd0ae2943590996eedcf47268595))
* make the corrections after big renaming ([5f3b39f](https://github.com/openkcm/krypton/commit/5f3b39f5eae4b958bb2e859672e03a7b5fd909ca))
* move kmip handlers under the core package ([3acafb2](https://github.com/openkcm/krypton/commit/3acafb2818e9cfed77f25d2a0b5c61aa8c9e1b09))
* move operations package into the core ([f7caa94](https://github.com/openkcm/krypton/commit/f7caa94237c68fea28c0862f32338f57d0f8314e))
* prepare reelease github workflows ([f1c24c5](https://github.com/openkcm/krypton/commit/f1c24c5c7a4abae78d5179f07b603992e49fdb2f))
* prepare reelease github workflows ([8f3ed16](https://github.com/openkcm/krypton/commit/8f3ed162177a554489f16316f7601b784c3b429d))
* rearrange the source code ([#17](https://github.com/openkcm/krypton/issues/17)) ([b7aafef](https://github.com/openkcm/krypton/commit/b7aafefb69021ed1d645576f018fe81301a1a595))
* renamed some chart names ([bf46c50](https://github.com/openkcm/krypton/commit/bf46c508dd765c239e2f86ebf7124a14569b5391))
* renamed two folders ([9bb6654](https://github.com/openkcm/krypton/commit/9bb6654b82308f59d463fc43b3e5dd30d1d9bf63))
* renaming crypto to krypton ([24566a3](https://github.com/openkcm/krypton/commit/24566a3a1f1a46d1f0169cd5d6249acef67e8ca7))
* replace http/rest with grpc for admin API ([e3a8078](https://github.com/openkcm/krypton/commit/e3a80789b84479a862bb12409f3f1c21b2e9daab)), closes [#123](https://github.com/openkcm/krypton/issues/123)
* restart project from scratch ([be61af1](https://github.com/openkcm/krypton/commit/be61af19d4710daeb5b7ff2b8502519f569efe25)), closes [#72](https://github.com/openkcm/krypton/issues/72)
* some re-arrangements on core package ([d75854a](https://github.com/openkcm/krypton/commit/d75854abab962403c7e0c034d479334bace9263b))
* transform the crypto into a modular service ([#6](https://github.com/openkcm/krypton/issues/6)) ([caba78d](https://github.com/openkcm/krypton/commit/caba78d97af0178740fb058cd77d68d2ad7c2453))
* use kr http client in admin client ([8dcff4d](https://github.com/openkcm/krypton/commit/8dcff4d4de43b15d29f557f229196d9098c2bdd7)), closes [#103](https://github.com/openkcm/krypton/issues/103)
* use the status serve provided by the common sdk ([#21](https://github.com/openkcm/krypton/issues/21)) ([34c0bc3](https://github.com/openkcm/krypton/commit/34c0bc3693fa16a04a3b1c3b6772f498e7797bc4))
* worker for correct context cancel  ([a0c9ca4](https://github.com/openkcm/krypton/commit/a0c9ca43ac7a7339a0d1761797cf49d0da414bfa))

## 0.0.1 (2025-11-23)


### Bug Fixes

* rename some folders ([e2e8e36](https://github.com/openkcm/krypton/commit/e2e8e36a4f71181120cd9bd8abf1e7d1264c6f49))
* the base of krypton repo ([c4824ea](https://github.com/openkcm/krypton/commit/c4824eaef8ab5cc795720dd9bb1076ab70b46204))


### Miscellaneous Chores

* reset version to 0.0.1 ([34d142c](https://github.com/openkcm/krypton/commit/34d142c9e9988c7a5b0a832f21901a896e176f17))
