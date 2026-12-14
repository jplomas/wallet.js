## [6.4.0](https://github.com/theQRL/wallet.js/compare/v6.3.1...v6.4.0) (2026-12-14)

### Features

* bump @noble/hashes, @theqrl/mldsa87 and dev-deps ([bee1ec7](https://github.com/theQRL/wallet.js/commit/bee1ec794179611173740975f8a7fcc1dff19173))

## [6.3.1](https://github.com/theQRL/wallet.js/compare/v6.3.0...v6.3.1) (2026-11-28)

### Bug Fixes

* **ci:** downgrade semantic-release to v25 and update Node.js LTS pin ([2c07643](https://github.com/theQRL/wallet.js/commit/2c0764301478a82b093b78008d688873d57e2bea))

## [6.3.0](https://github.com/theQRL/wallet.js/compare/v6.2.7...v6.3.0) (2026-09-17)

### Features

* reject weak ML-DSA-87 public keys and invalid secret keys at every entry point ([970272e](https://github.com/theQRL/wallet.js/commit/970272e2023603a63e8e4bc11cdaf628c331d9d0))

### Bug Fixes

* validate-then-copy TOCTOU & cross-verify pin in docs ([5f531eb](https://github.com/theQRL/wallet.js/commit/5f531ebe8432f106d64d992234f756729b006fc9))

## [6.2.7](https://github.com/theQRL/wallet.js/compare/v6.2.6...v6.2.7) (2026-09-06)

### Dependencies

* **deps:** bump dev dependencies and pin GitHub Actions to latest ([dcf3c62](https://github.com/theQRL/wallet.js/commit/dcf3c628136dcd932df04cea16ea98a4541ba178))

## [6.2.6](https://github.com/theQRL/wallet.js/compare/v6.2.5...v6.2.6) (2026-09-06)

### Bug Fixes

* version bump qrypto.js to 2.1.5 and @noble/hashes to 2.4.0 ([6d6136f](https://github.com/theQRL/wallet.js/commit/6d6136f30785347d5c22aab559b88c926d5c1806))
* version bump qrypto.js to 2.1.5 and @noble/hashes to 2.4.0 ([965b768](https://github.com/theQRL/wallet.js/commit/965b768a08a86b538ac7835eb43609d16afbd48e)), closes [#118](https://github.com/theQRL/wallet.js/issues/118)

### Dependencies

* **deps:** update @noble/hashes to 2.4.0 and @theqrl/mldsa87 to 2.1.5 ([0cde957](https://github.com/theQRL/wallet.js/commit/0cde9578a3dbbae010b83bc7857b656e132c0b1c))

## [6.2.5](https://github.com/theQRL/wallet.js/compare/v6.2.4...v6.2.5) (2026-09-03)

### Bug Fixes

* trim whitespace before removing 0x prefix ([7dd8541](https://github.com/theQRL/wallet.js/commit/7dd8541c520805e4513312228ef5f928dd6c010d))

## [6.2.4](https://github.com/theQRL/wallet.js/compare/v6.2.3...v6.2.4) (2026-08-11)

### Bug Fixes

* prevent Uint8Array subclasses from aliasing wallet key state ([3994e03](https://github.com/theQRL/wallet.js/commit/3994e0334c54403534e399592da7c37df9fd5e9a))
* zeroize transient keygen secret key in ML-DSA-87 wallet factories ([9a436d0](https://github.com/theQRL/wallet.js/commit/9a436d0659f5132d5b0cbd03fdd903190fcf0124))

## [6.2.3](https://github.com/theQRL/wallet.js/compare/v6.2.2...v6.2.3) (2026-06-13)

### Bug Fixes

* bump @theqrl/mldsa87 to 2.1.3 ([a68e598](https://github.com/theQRL/wallet.js/commit/a68e598263e594cc32c4886ef8074c857c4d6442))

## [6.2.2](https://github.com/theQRL/wallet.js/compare/v6.2.1...v6.2.2) (2026-06-12)

### Bug Fixes

* enforce canonical descriptors, total verify, and publish-before-release ([2b242cd](https://github.com/theQRL/wallet.js/commit/2b242cd21b0ba8a0a83e0163613da2612ea63e74))
* version bump qrypto.js ([f232d95](https://github.com/theQRL/wallet.js/commit/f232d95fcb8a09d7fd728a2b5cc53bbb6396d8f6))

## [6.2.1](https://github.com/theQRL/wallet.js/compare/v6.2.0...v6.2.1) (2026-06-10)

### Bug Fixes

* codecov-action version bump ([9565c6a](https://github.com/theQRL/wallet.js/commit/9565c6ac42b22b09204929736db542bab430bd54))

## [6.2.0](https://github.com/theQRL/wallet.js/compare/v6.1.0...v6.2.0) (2026-06-10)

### Features

* stable error codes on crypto validation errors ([37bf1a3](https://github.com/theQRL/wallet.js/commit/37bf1a336ec8414ca370c25e19f24ce5fd4f3f45))

### Bug Fixes

* copy caller Seed in newWalletFromSeed; define lifecycle contract ([764f746](https://github.com/theQRL/wallet.js/commit/764f746302688b2dece336f926f0a3167b75e257))
* validate Wallet constructor and binToMnemonic inputs ([65cbd6d](https://github.com/theQRL/wallet.js/commit/65cbd6d5e46966177f59a6958eff88a872f9ce4a))

## [6.1.0](https://github.com/theQRL/wallet.js/compare/v6.0.1...v6.1.0) (2026-05-22)

### Features

* EIP-55 style checksumming ([6890145](https://github.com/theQRL/wallet.js/commit/68901451956e5570f3a4e20efaec3a7e254dae11))

### Bug Fixes

* checksum browser test ([748d9d8](https://github.com/theQRL/wallet.js/commit/748d9d820b6456fa70dabf3f67797f6816c2a14f))

## [6.0.1](https://github.com/theQRL/wallet.js/compare/v6.0.0...v6.0.1) (2026-05-20)

### Bug Fixes

* mldsa87 module version bump ([8160fce](https://github.com/theQRL/wallet.js/commit/8160fcefe5ed74a0d779d9cd6727295d2a8f0cfd))
* types, deps & ci action bumps ([be7f36f](https://github.com/theQRL/wallet.js/commit/be7f36fbb66c7f56fd16570b8bc8df4e7eb6ace9))

## [6.0.0](https://github.com/theQRL/wallet.js/compare/v5.1.0...v6.0.0) (2026-05-20)

### ⚠ BREAKING CHANGES

* 64-byte addresses only

### Features

* 64-byte addresses only ([2b469a1](https://github.com/theQRL/wallet.js/commit/2b469a18d2b6510f587e51b006ae556031090c8e))

## [5.1.0](https://github.com/theQRL/wallet.js/compare/v5.0.0...v5.1.0) (2026-05-19)

### Features

* hedged signing / MLDSA dep bump ([29e6214](https://github.com/theQRL/wallet.js/commit/29e621485fa025eb443bf79ba29dac157cbaa5b4))

## [5.0.0](https://github.com/theQRL/wallet.js/compare/v4.0.0...v5.0.0) (2026-04-23)

### ⚠ BREAKING CHANGES

* ctx is now ZOND || version || descriptor

### Features

* ctx is now ZOND || version || descriptor ([6ad0260](https://github.com/theQRL/wallet.js/commit/6ad026050da21dcdf7c067135ae82b007fc6bf42))

## [4.0.0](https://github.com/theQRL/wallet.js/compare/v3.0.1...v4.0.0) (2026-04-16)

### ⚠ BREAKING CHANGES

* variable address length

### Features

* variable address length ([7177fc4](https://github.com/theQRL/wallet.js/commit/7177fc4ec35322aa5c687db949277132079a7524))

## [3.0.1](https://github.com/theQRL/wallet.js/compare/v3.0.0...v3.0.1) (2026-04-03)

### Bug Fixes

* remove redundant [@typedef](https://github.com/typedef) causing conflict for Descriptor ([32d18a5](https://github.com/theQRL/wallet.js/commit/32d18a5d7ba53b69d1560d6d8e9848a40374a1b0))

## [3.0.0](https://github.com/theQRL/wallet.js/compare/v2.0.1...v3.0.0) (2026-03-31)

### ⚠ BREAKING CHANGES

* 48-byte addresses and minor non-breaking audit fixes

### Features

* 48-byte addresses and minor non-breaking audit fixes ([c8a30e4](https://github.com/theQRL/wallet.js/commit/c8a30e4ae3f18b5692557191ad93f16615bc3610))

## [2.0.1](https://github.com/theQRL/wallet.js/compare/v2.0.0...v2.0.1) (2026-03-24)

### Bug Fixes

* version bump @theqrl/mldsa87 ([7449c03](https://github.com/theQRL/wallet.js/commit/7449c0348219e553b4c5758f1570bd9805f8a1a3))

## [2.0.0](https://github.com/theQRL/wallet.js/compare/v1.1.2...v2.0.0) (2026-03-18)

### ⚠ BREAKING CHANGES

* ctx abstracted to this library

### Features

* ctx abstracted to this library ([08c374c](https://github.com/theQRL/wallet.js/commit/08c374c699374f68852d1db7a7176b7e7a4cf41f))

## [1.1.2](https://github.com/theQRL/wallet.js/compare/v1.1.1...v1.1.2) (2026-02-10)

### Bug Fixes

* cjs/esm rollup ([9b3715c](https://github.com/theQRL/wallet.js/commit/9b3715c54c5304c46c3dd247aa1510e181ff4e48))

## [1.1.1](https://github.com/theQRL/wallet.js/compare/v1.1.0...v1.1.1) (2026-02-10)

### Bug Fixes

* dep update and fix eslint nits ([002831c](https://github.com/theQRL/wallet.js/commit/002831c02ed0e74bce3a54780b3280b6f8676201))

## [1.1.0](https://github.com/theQRL/wallet.js/compare/v1.0.6...v1.1.0) (2026-02-10)

### Features

* update to v1.1.0 of @theqrl/mldsa87 and deps ([9232888](https://github.com/theQRL/wallet.js/commit/92328880fe6831f3510020199248f3c095b10a75))

## [1.0.6](https://github.com/theQRL/wallet.js/compare/v1.0.5...v1.0.6) (2026-02-02)

### Bug Fixes

* use @theqrl/mldsa87 ^1.0.9 ([c452373](https://github.com/theQRL/wallet.js/commit/c45237341a80108c16c29597900d6ca90684e9e2))

## [1.0.5](https://github.com/theQRL/wallet.js/compare/v1.0.4...v1.0.5) (2026-02-02)

### Bug Fixes

* zero seed & intermediate buffers ([f08c279](https://github.com/theQRL/wallet.js/commit/f08c27949c15adce7f276e10aa7d7bfcab1c36ee))

## [1.0.4](https://github.com/theQRL/wallet.js/compare/v1.0.3...v1.0.4) (2026-01-18)

### Bug Fixes

* provenance/attestation ([3a31e51](https://github.com/theQRL/wallet.js/commit/3a31e519c8f1e2d63f63d6cd8c4b3909ffe2a821))
* qrypto.js version and supply chain ci ([621bbaa](https://github.com/theQRL/wallet.js/commit/621bbaacb1e768c2c010f135d1bd648f56fc5cfa))

## [1.0.3](https://github.com/theQRL/wallet.js/compare/v1.0.2...v1.0.3) (2026-01-17)

### Bug Fixes

* update to latest @theqrl/mldsa87 package ([652bdc8](https://github.com/theQRL/wallet.js/commit/652bdc8066c09f942ace8bd4826ca5c161ad90f7))

## [1.0.2](https://github.com/theQRL/wallet.js/compare/v1.0.1...v1.0.2) (2026-01-16)

### Bug Fixes

* trigger release (bump mldsa package version) ([8f9da84](https://github.com/theQRL/wallet.js/commit/8f9da848292eabdb0f39b40a59c13a7dbb4b9706))

## [1.0.1](https://github.com/theQRL/wallet.js/compare/v1.0.0...v1.0.1) (2026-01-11)

### Bug Fixes

* defensive copies for descriptor/seed/extendedSeed ([72db1fa](https://github.com/theQRL/wallet.js/commit/72db1fac8ec05d8e3c6b8c41928263a069cbccfc))

## [1.0.0](https://github.com/theQRL/wallet.js/compare/v0.2.2...v1.0.0) (2026-01-11)

### ⚠ BREAKING CHANGES

* trigger release
* post-internal audit release

### Features

* post-internal audit release ([6257cf3](https://github.com/theQRL/wallet.js/commit/6257cf366962c95c22d1aa478bbed3783433a513))
* trigger release ([691b42a](https://github.com/theQRL/wallet.js/commit/691b42a9a3ff5b6e152fc644e9ff675420c05963))

## [0.2.2](https://github.com/theQRL/wallet.js/compare/v0.2.1...v0.2.2) (2026-01-11)


### Bug Fixes

* add repository info to package.json ([c1d4b6c](https://github.com/theQRL/wallet.js/commit/c1d4b6ce3bfa0a1d64726cabf27640c0bba09dfa))

## [0.2.1](https://github.com/theQRL/wallet.js/compare/v0.2.0...v0.2.1) (2026-01-11)


### Bug Fixes

* coverage and auto-deploy ([e246af0](https://github.com/theQRL/wallet.js/commit/e246af032ba99309617cd9a81ddfa3c4b5893e7e))

# [0.2.0](https://github.com/theQRL/wallet.js/compare/v0.1.3...v0.2.0) (2026-01-11)


### Bug Fixes

* automated releases ([ae989aa](https://github.com/theQRL/wallet.js/commit/ae989aa658ac416b9bcbda0ebd5f3baee22773db))
* cross-verify corrections ([db5f9e7](https://github.com/theQRL/wallet.js/commit/db5f9e7abd23a086a4d8c86535f428a731f7bd64))
* cross-verify go calls ([8b9b373](https://github.com/theQRL/wallet.js/commit/8b9b37387625ea7702a5233c52043d7a6453bee0))
* cross-verify go location ([911de55](https://github.com/theQRL/wallet.js/commit/911de557a3c98cc2817760d8153656366916537a))
* use ESM in cross-verify scripts ([2c7973c](https://github.com/theQRL/wallet.js/commit/2c7973c3b85fb12aa3efc5659e24fb91aba8966e))


### Features

* automatically release via semantic-release ([fbb3147](https://github.com/theQRL/wallet.js/commit/fbb3147234a51cbe60215cb921b5d0d062e5d1ef))
