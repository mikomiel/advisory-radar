# Changelog

All notable changes to advisory-radar. Format: Keep a Changelog; versions are
SemVer.

The version, this file and the release tag are maintained by
[release-please](https://github.com/googleapis/release-please) from the
conventional commits merged to `main`. Merging its release pull request is the
release decision: the `vX.Y.Z` tag it creates is what builds and publishes
`ghcr.io/mikomiel/advisory-radar` (tag + `latest`). Do not edit a released
section by hand -- [CONTRIBUTING.md](CONTRIBUTING.md#releases) owns the release
boundary.

## [0.9.0](https://github.com/mikomiel/advisory-radar/compare/v0.8.0...v0.9.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* **levels:** keep warnings in the panel until they become critical ([#322](https://github.com/mikomiel/advisory-radar/issues/322))
* **messages:** shorten every advisory message to five lines ([#321](https://github.com/mikomiel/advisory-radar/issues/321))
* **levels:** make remote takeover the default rule for critical ([#303](https://github.com/mikomiel/advisory-radar/issues/303))

### Added

* **cli:** add --version and check-update release check ([#250](https://github.com/mikomiel/advisory-radar/issues/250)) ([6acfc89](https://github.com/mikomiel/advisory-radar/commit/6acfc8918f847dceed6b0e5cb4359b74ba268fb3))
* **config,cli,web:** support ADVISORY_RADAR_ROOT_PATH subpath serving ([#257](https://github.com/mikomiel/advisory-radar/issues/257)) ([c80f7e1](https://github.com/mikomiel/advisory-radar/commit/c80f7e1cc429f1537ad71b00a844420d4d58f2c7))
* **config,cli:** support typed numeric env options and healthcheck env ([#234](https://github.com/mikomiel/advisory-radar/issues/234)) ([4fc8489](https://github.com/mikomiel/advisory-radar/commit/4fc8489da80b1624de100bbccb58c9cdc9866059))
* **config,web:** support typed boolean env options and form handling ([#235](https://github.com/mikomiel/advisory-radar/issues/235)) ([7421cb3](https://github.com/mikomiel/advisory-radar/commit/7421cb331a6b13089caee6760278e50e7bbfb899))
* **config:** support ${NAME:-default} expansion and harden URL scan ([#232](https://github.com/mikomiel/advisory-radar/issues/232)) ([9f70ae3](https://github.com/mikomiel/advisory-radar/commit/9f70ae3e975af229f8eb86d2f7d188a3f9b342b5))
* **examples:** add magento-agency and devops-stack starter presets ([#242](https://github.com/mikomiel/advisory-radar/issues/242)) ([93defe6](https://github.com/mikomiel/advisory-radar/commit/93defe6eb8d3bb14e16645d94579e8d9d5abd752))
* **feeds:** add opt-in bounded JSON Feed pagination ([#253](https://github.com/mikomiel/advisory-radar/issues/253)) ([bb8f17e](https://github.com/mikomiel/advisory-radar/commit/bb8f17ec23ce33ab65ee75a4ec5478dbe0e13f88))
* **http,csaf:** decode bounded gzip and use conditional GET for changes.csv ([#223](https://github.com/mikomiel/advisory-radar/issues/223)) ([d2d808b](https://github.com/mikomiel/advisory-radar/commit/d2d808b09f674868035664096fdc1eae332f9d40))
* **intel:** pace NVD lookups monotonically from Intel start ([#227](https://github.com/mikomiel/advisory-radar/issues/227)) ([efc1466](https://github.com/mikomiel/advisory-radar/commit/efc1466f19461c3f59f1c5ba41d75deb9a440d10))
* **kev:** report KEV entries for your products and late additions for every CVE on record ([#294](https://github.com/mikomiel/advisory-radar/issues/294)) ([76c3b9a](https://github.com/mikomiel/advisory-radar/commit/76c3b9acab68c1c93df206e30e320484e26339f5))
* **levels:** keep warnings in the panel until they become critical ([#322](https://github.com/mikomiel/advisory-radar/issues/322)) ([233ddfc](https://github.com/mikomiel/advisory-radar/commit/233ddfc38cb1ba43d611ab13244e67db16174589))
* **levels:** make remote takeover the default rule for critical ([#303](https://github.com/mikomiel/advisory-radar/issues/303)) ([4cf190a](https://github.com/mikomiel/advisory-radar/commit/4cf190a1c78d499c095dc01c22f1c04a8fa25a2e)), refs [#269](https://github.com/mikomiel/advisory-radar/issues/269)
* **levels:** raise a CVE that the vendor or its record says is exploited ([#329](https://github.com/mikomiel/advisory-radar/issues/329)) ([3ac31a9](https://github.com/mikomiel/advisory-radar/commit/3ac31a916211fb04d3c9cdd30d82edc6a2e40058))
* **messages:** shorten every advisory message to five lines ([#321](https://github.com/mikomiel/advisory-radar/issues/321)) ([f0ccc87](https://github.com/mikomiel/advisory-radar/commit/f0ccc87c31c528b27e1225b3dae181e358f2e209))
* **notifiers:** add a native Matrix notifier ([#299](https://github.com/mikomiel/advisory-radar/issues/299)) ([0993965](https://github.com/mikomiel/advisory-radar/commit/0993965f7edceff8077f0e0a960c9d58ab779244))
* **notifiers:** add Pushover and Slack and send plain text where Markdown is not rendered ([#290](https://github.com/mikomiel/advisory-radar/issues/290)) ([5591d2c](https://github.com/mikomiel/advisory-radar/commit/5591d2cb352d17172269cc7a110ea45de1f32b5e))
* **panel:** choose and preview the level rule and warnings on the configuration page ([#327](https://github.com/mikomiel/advisory-radar/issues/327)) ([2b34d07](https://github.com/mikomiel/advisory-radar/commit/2b34d079ce9c86b02024ea575d521d39f970dd61))
* **panel:** enter and store notifier credentials bound to their destination ([#302](https://github.com/mikomiel/advisory-radar/issues/302)) ([2b3e603](https://github.com/mikomiel/advisory-radar/commit/2b3e603f8ab826f032467e0ae2eebf01ba855174))
* **panel:** label advisories without a score with an optional decision model ([#331](https://github.com/mikomiel/advisory-radar/issues/331)) ([6646ce5](https://github.com/mikomiel/advisory-radar/commit/6646ce5bae86d52135bcae4806ab4d0c93b93d3a))
* **panel:** pick the products you run from a catalogue ([#300](https://github.com/mikomiel/advisory-radar/issues/300)) ([423fdcc](https://github.com/mikomiel/advisory-radar/commit/423fdcc5e7955b6c7da28b57c5489c8483329709))
* **panel:** show the evidence for each CVE and why it was not sent ([#298](https://github.com/mikomiel/advisory-radar/issues/298)) ([a19f317](https://github.com/mikomiel/advisory-radar/commit/a19f317fcc1bfcacfc0ebea514de4c991fa24f1e))
* populate routing fields on Adobe Commerce bulletins ([#226](https://github.com/mikomiel/advisory-radar/issues/226)) ([51214c5](https://github.com/mikomiel/advisory-radar/commit/51214c5a78767de1fec8b6c460c157fde9348c3c))
* **routing,web:** add ephemeral match.inventory routing and UI controls ([#244](https://github.com/mikomiel/advisory-radar/issues/244)) ([d6f1219](https://github.com/mikomiel/advisory-radar/commit/d6f121905ad06270eab06703d03e3cfd49d4676d))
* **sources:** add new NVD records as an optional source ([#307](https://github.com/mikomiel/advisory-radar/issues/307)) ([cf61caf](https://github.com/mikomiel/advisory-radar/commit/cf61caf7c3db5d57926417125bc88a44d849b34e))
* **storage,web:** cache unchanged state reads with readability metadata ([#243](https://github.com/mikomiel/advisory-radar/issues/243)) ([0213a69](https://github.com/mikomiel/advisory-radar/commit/0213a69f96c81ca0d4879f600e1414aa852b62c3))
* **warnings:** add an optional daily summary of the panel ([#328](https://github.com/mikomiel/advisory-radar/issues/328)) ([69587e1](https://github.com/mikomiel/advisory-radar/commit/69587e1dfad14b8d740df5d7d2e7120d895a0883))


### Fixed

* **config,web:** harden notifier overlay carry-over and webhook auth ([#228](https://github.com/mikomiel/advisory-radar/issues/228)) ([fc88226](https://github.com/mikomiel/advisory-radar/commit/fc882268a2e0525a9f132676f25fe693a3ab3989))
* **config:** classify percent-encoded URL userinfo as credential position ([#245](https://github.com/mikomiel/advisory-radar/issues/245)) ([8a3035a](https://github.com/mikomiel/advisory-radar/commit/8a3035a5e3b5e010b2866391cf37c7a5df483631))
* **config:** keep lenient follow_next_url escape and document boolean option ([#254](https://github.com/mikomiel/advisory-radar/issues/254)) ([9d3cab6](https://github.com/mikomiel/advisory-radar/commit/9d3cab607925c6611c3855cf0755b0df47d5f244))
* **config:** let state commands run when any typed option holds an unset variable ([#342](https://github.com/mikomiel/advisory-radar/issues/342)) ([d66b527](https://github.com/mikomiel/advisory-radar/commit/d66b527d37109ef1b9e2ea76716e3b83ebdd2089))
* **delivery:** do not let a full parked list block new advisories ([#293](https://github.com/mikomiel/advisory-radar/issues/293)) ([a0b6e3e](https://github.com/mikomiel/advisory-radar/commit/a0b6e3e84be5a76d2b068a671f6e7c0147a4717a))
* do not repeat old KEV alerts after an upgrade ([#336](https://github.com/mikomiel/advisory-radar/issues/336)) ([c8dc493](https://github.com/mikomiel/advisory-radar/commit/c8dc49382749db959057b60385b7cdd22bcfe887))
* **enrichment:** treat a rejected NVD key as a failed lookup ([#289](https://github.com/mikomiel/advisory-radar/issues/289)) ([0ee4c94](https://github.com/mikomiel/advisory-radar/commit/0ee4c9470fb41df26dd671c645074d193baaef33))
* **feeds:** repair the presets and the PHP and Node.js parsing ([#291](https://github.com/mikomiel/advisory-radar/issues/291)) ([50118b7](https://github.com/mikomiel/advisory-radar/commit/50118b7dafcf83188d0996a4877e10f60dd2bad5))
* find PHP, WordPress, Apache httpd and the kernel under the names of KEV, NVD and Red Hat ([#335](https://github.com/mikomiel/advisory-radar/issues/335)) ([fa717cd](https://github.com/mikomiel/advisory-radar/commit/fa717cd9134397ef38874409849a417a677c6e37))
* handle a corrected clock, unreadable files and a full disk ([#324](https://github.com/mikomiel/advisory-radar/issues/324)) ([e76cd50](https://github.com/mikomiel/advisory-radar/commit/e76cd50bb843635c51ededbc425f997834f1ce7d))
* **inventory:** make a merge as old as its least recently changed file ([#304](https://github.com/mikomiel/advisory-radar/issues/304)) ([fda250e](https://github.com/mikomiel/advisory-radar/commit/fda250ee75034bfe245c9a76ba86ca56c351345e)), refs [#265](https://github.com/mikomiel/advisory-radar/issues/265)
* name the last critical message, end waits after a clock correction, keep the model key off the panel ([#333](https://github.com/mikomiel/advisory-radar/issues/333)) ([f8c76fc](https://github.com/mikomiel/advisory-radar/commit/f8c76fc6514b2336d1afd2ac374c85e474b645bd))
* **notifiers:** retry unconfigured Apprise gateways ([#266](https://github.com/mikomiel/advisory-radar/issues/266)) ([6e401a9](https://github.com/mikomiel/advisory-radar/commit/6e401a9c1d2e85b540bccbb1aafa75a98c7d275b))
* **routing:** preserve cached KEV hits when kev_known is False ([#231](https://github.com/mikomiel/advisory-radar/issues/231)) ([bfd4164](https://github.com/mikomiel/advisory-radar/commit/bfd41647841ddcbb6e8d52304db83c1b0db94939))
* **sources:** let an operator accept a window gap ([#288](https://github.com/mikomiel/advisory-radar/issues/288)) ([8f1c816](https://github.com/mikomiel/advisory-radar/commit/8f1c816c996e0db3788bbe7e6aaf7454ddd5fdfd))
* use the delivery room that idle sources leave free ([#340](https://github.com/mikomiel/advisory-radar/issues/340)) ([8c9f438](https://github.com/mikomiel/advisory-radar/commit/8c9f4387bf3b2d06067ea4bfa1afdf0342ca2cb1))
* **web:** guard ntfy auth combinations when saving notifier rows ([#222](https://github.com/mikomiel/advisory-radar/issues/222)) ([442fd89](https://github.com/mikomiel/advisory-radar/commit/442fd8960aa33f4fa76661828a88997a3c9d7938))
* **web:** keep stored values that the settings forms do not show ([#292](https://github.com/mikomiel/advisory-radar/issues/292)) ([5cc1e53](https://github.com/mikomiel/advisory-radar/commit/5cc1e5362944beb3992d21107e32affb3860590f))

## [0.8.0](https://github.com/mikomiel/advisory-radar/compare/v0.7.0...v0.8.0) (2026-12-29)


### Added

* **cli:** add offline check subcommand for config validation ([#216](https://github.com/mikomiel/advisory-radar/issues/216)) ([568bf49](https://github.com/mikomiel/advisory-radar/commit/568bf49ba8c5e041c0f0750232c8b2077575e6aa))
* **http:** log safe transport failure categories and document SSL_CERT_FILE ([#212](https://github.com/mikomiel/advisory-radar/issues/212)) ([a3c602d](https://github.com/mikomiel/advisory-radar/commit/a3c602d2cb55e080e321cf723706a3c878206a2a))
* **inventory:** add opt-in fail-closed merge drop mode ([#220](https://github.com/mikomiel/advisory-radar/issues/220)) ([a557cbe](https://github.com/mikomiel/advisory-radar/commit/a557cbee657a5631a422165e98dcaad2ec570618))
* **metrics:** expose oldest sendable pending message age ([#217](https://github.com/mikomiel/advisory-radar/issues/217)) ([5a73d75](https://github.com/mikomiel/advisory-radar/commit/5a73d7578da2f76bae7dffbc9ff93ff19bbb819b))
* **ntfy:** support Bearer/Basic auth, safe click URL, and non-duplicated body ([#213](https://github.com/mikomiel/advisory-radar/issues/213)) ([9538eec](https://github.com/mikomiel/advisory-radar/commit/9538eecd2ab9073141afdd4952c3d934a6d483bd))
* skip idle-pass saves and store compact JSON in SQL backends ([#196](https://github.com/mikomiel/advisory-radar/issues/196)) ([2b2738b](https://github.com/mikomiel/advisory-radar/commit/2b2738b12bf6aaee0a983c3b576aa27beee1183d))
* **versions:** add Packagist version comparison and name normalisation ([#219](https://github.com/mikomiel/advisory-radar/issues/219)) ([c3a425d](https://github.com/mikomiel/advisory-radar/commit/c3a425d7b11e4cf7af062dd0f698b0512bbb052e))


### Fixed

* harden Gotify token transport and SMTP recipient/header handling ([#194](https://github.com/mikomiel/advisory-radar/issues/194)) ([2e05bc9](https://github.com/mikomiel/advisory-radar/commit/2e05bc9371a536e8e68ee9b22bff6400eb0f7ccc))
* **logging:** include exception reason and log level ([#215](https://github.com/mikomiel/advisory-radar/issues/215)) ([45dc11a](https://github.com/mikomiel/advisory-radar/commit/45dc11a830da958716914d976473106b25d460c3))
* return HTTP 503 when the state store is unavailable ([#197](https://github.com/mikomiel/advisory-radar/issues/197)) ([5177f2d](https://github.com/mikomiel/advisory-radar/commit/5177f2deab81376bba18c6bb378d4fb5cd269516))
* **watchlist:** check debian_source_packages before products for DSAs ([#208](https://github.com/mikomiel/advisory-radar/issues/208)) ([37aa604](https://github.com/mikomiel/advisory-radar/commit/37aa604bcdbd2ca91e5835345cabb6e682c3122b))

## [0.7.0](https://github.com/mikomiel/advisory-radar/compare/v0.6.0...v0.7.0) (2026-12-22)


### Added

* publish the image through the shared release actions ([#170](https://github.com/mikomiel/advisory-radar/issues/170)) ([946ce10](https://github.com/mikomiel/advisory-radar/commit/946ce10a7229a3626e72d11c50c24cbcf045570d))

## [0.6.0](https://github.com/mikomiel/advisory-radar/compare/v0.5.0...v0.6.0) (2026-11-19)


### Added

* **inventory:** import SBOM and OSV-Scanner results as evidence ([#163](https://github.com/mikomiel/advisory-radar/issues/163)) ([e379483](https://github.com/mikomiel/advisory-radar/commit/e379483a04e5a884006ea544806d18082341f74d))
* **pipeline:** add a pass time budget and durable CVE enrichment ([#160](https://github.com/mikomiel/advisory-radar/issues/160)) ([56c0229](https://github.com/mikomiel/advisory-radar/commit/56c0229cb2ebaf343171413d871f9d7eefdb5e63))
* **sources:** add a CSAF source for the Red Hat provider ([#162](https://github.com/mikomiel/advisory-radar/issues/162)) ([a45dc51](https://github.com/mikomiel/advisory-radar/commit/a45dc51a505d033f669496efaa7142d36f9a48d4))
* **state:** archive delivery history after two years, add benchmark ([#161](https://github.com/mikomiel/advisory-radar/issues/161)) ([bdf747d](https://github.com/mikomiel/advisory-radar/commit/bdf747d50ff571d8199e34782e07dc2062e7dfc5))
* **web:** catalogue-driven source and notifier forms with test send ([#159](https://github.com/mikomiel/advisory-radar/issues/159)) ([4eaa333](https://github.com/mikomiel/advisory-radar/commit/4eaa33386e10c4c2d30d1c908fe9e98263c901c7))

## [0.5.0](https://github.com/mikomiel/advisory-radar/compare/v0.4.0...v0.5.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **web:** POST /parked/drop now renders a confirmation page; the drop happens on POST /parked/drop/confirm with the same snapshot digest.

### Added

* **web:** confirm bulk parked drops and show attempts per row ([#151](https://github.com/mikomiel/advisory-radar/issues/151)) ([a8911ef](https://github.com/mikomiel/advisory-radar/commit/a8911ef0b48bd8f758991acc0b2724ba64dff50d))
* **web:** preview where an escalation is routed ([#152](https://github.com/mikomiel/advisory-radar/issues/152)) ([97bf83b](https://github.com/mikomiel/advisory-radar/commit/97bf83b4d1c40faffcf372b5f5e69f139169dadb)), closes [#89](https://github.com/mikomiel/advisory-radar/issues/89)


### Fixed

* **pipeline:** keep the higher watch level on a late new message ([#148](https://github.com/mikomiel/advisory-radar/issues/148)) ([99bef9c](https://github.com/mikomiel/advisory-radar/commit/99bef9cf8d9fc60bd723969ef2b0314a710200a4))

## [0.4.0](https://github.com/mikomiel/advisory-radar/compare/v0.3.1...v0.4.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **deploy:** compose keeps state in the named volume `advisory-radar-data` instead of ./data (move the data, or switch the volume line back to ./data as docs/deployment.md describes); the web UI is published on 127.0.0.1 only in compose and the quadlet; the example notifier is disabled. The new compose file and quadlet need an image that contains this change.
* **web:** an auth token or webhook secret shorter than 24 characters now stops startup; settings overlay references to environment variables must be listed in `overlay_references` in config.yml; OPML imports with ${...} references are refused.

### Added

* **messages:** render notifications in English or Polish ([#135](https://github.com/mikomiel/advisory-radar/issues/135)) ([34b9f85](https://github.com/mikomiel/advisory-radar/commit/34b9f85d8d933964e33eeccfb688470620eaecce))
* **notifiers:** add a log notifier for shadow runs ([#134](https://github.com/mikomiel/advisory-radar/issues/134)) ([5c3b29d](https://github.com/mikomiel/advisory-radar/commit/5c3b29d89b4c8cb27c98cf13cfaa5820a9e21b17))


### Fixed

* **deploy:** make the container deployment paths start and stay healthy ([#142](https://github.com/mikomiel/advisory-radar/issues/142)) ([77186ac](https://github.com/mikomiel/advisory-radar/commit/77186acd446ac04d152ec835fdb23ce064369393))
* **pipeline:** harden outage backlog, store faults, delivery order and fetch limits ([#140](https://github.com/mikomiel/advisory-radar/issues/140)) ([a86fefa](https://github.com/mikomiel/advisory-radar/commit/a86fefa5f492c95e1d98aa3cc023e49083971b64))
* **web:** harden overlay references, proxy trust, probes and secret loading ([#141](https://github.com/mikomiel/advisory-radar/issues/141)) ([3d068a8](https://github.com/mikomiel/advisory-radar/commit/3d068a8dcb594d1d51e0133382be8246cb1b244e))

## [0.3.1](https://github.com/mikomiel/advisory-radar/compare/v0.3.0...v0.3.1) (2026-11-15)


### Fixed

* **web:** keep store errors out of /readyz and escape revision banners ([#129](https://github.com/mikomiel/advisory-radar/issues/129)) ([55a24bc](https://github.com/mikomiel/advisory-radar/commit/55a24bc438b1fa49ec5fa62d2017b6880f5fdf27))

## [0.3.0](https://github.com/mikomiel/advisory-radar/compare/v0.2.2...v0.3.0) (2026-11-13)


### Added

* **web:** add an actionable dashboard and a unified advisory inbox ([#125](https://github.com/mikomiel/advisory-radar/issues/125)) ([eb45b7c](https://github.com/mikomiel/advisory-radar/commit/eb45b7c475fca943a3a7d39c253d4c53564dfda9))

## [0.2.2](https://github.com/mikomiel/advisory-radar/compare/v0.2.1...v0.2.2) (2026-11-13)


### Fixed

* **settings:** serialise overlay writes across processes ([#120](https://github.com/mikomiel/advisory-radar/issues/120)) ([977b09d](https://github.com/mikomiel/advisory-radar/commit/977b09d7c2c102ed53723789a65c4725b04f1e7d))

## [0.2.1](https://github.com/mikomiel/advisory-radar/compare/v0.2.0...v0.2.1) (2026-11-13)


### Fixed

* **alerts:** keep source provenance and retain later notification events ([#118](https://github.com/mikomiel/advisory-radar/issues/118)) ([1f8a205](https://github.com/mikomiel/advisory-radar/commit/1f8a20576778f4a812b34e9920d1541120a1b064))
* **state:** refuse unreadable documents and test 3.13-3.14 ([#116](https://github.com/mikomiel/advisory-radar/issues/116)) ([25ef072](https://github.com/mikomiel/advisory-radar/commit/25ef0727caaeda97b3a0fccaa1bec62903ffeec6))
* **web:** report the result of Run a pass now ([#115](https://github.com/mikomiel/advisory-radar/issues/115)) ([0a0a6f4](https://github.com/mikomiel/advisory-radar/commit/0a0a6f4111d2bf24af4274baa3654c69db0cebf3))

## [0.2.0](https://github.com/mikomiel/advisory-radar/compare/v0.1.0...v0.2.0) (2026-11-13)


### Added

* add a source catalogue with sources list and sources test ([#44](https://github.com/mikomiel/advisory-radar/issues/44)) ([0a7a78f](https://github.com/mikomiel/advisory-radar/commit/0a7a78f306176f4d97af988c90cd793065bb245f))
* **ci:** a required `review` status, and one owner for both automation rules ([#25](https://github.com/mikomiel/advisory-radar/issues/25)) ([2f9d72e](https://github.com/mikomiel/advisory-radar/commit/2f9d72e3b325169c4a66b7eaee4a6e32db992eb9))
* **ci:** exempt dependency updates from the App review ([#26](https://github.com/mikomiel/advisory-radar/issues/26)) ([5fa50c9](https://github.com/mikomiel/advisory-radar/commit/5fa50c982e389f4295139b877ae15afadaa1dbba))
* **config:** per-source thresholds, and route predicates on measured facts ([#53](https://github.com/mikomiel/advisory-radar/issues/53)) ([0c09257](https://github.com/mikomiel/advisory-radar/commit/0c092571c7118a1278b802c17dd2d32e5fe9cdea))
* **config:** set the risk thresholds, and preview a decision before relying on it ([#52](https://github.com/mikomiel/advisory-radar/issues/52)) ([0d908a2](https://github.com/mikomiel/advisory-radar/commit/0d908a2606dd7723d629033780cec5cb24916392))
* **delivery:** one digest per routing group, quiet hours, and a signed webhook ([#56](https://github.com/mikomiel/advisory-radar/issues/56)) ([58b0f7e](https://github.com/mikomiel/advisory-radar/commit/58b0f7e88124f0ef14b0cfc85fe3ed8650c59bfe))
* **enrich:** optional NVD key and conditional GET for feeds ([#24](https://github.com/mikomiel/advisory-radar/issues/24)) ([c69e4a7](https://github.com/mikomiel/advisory-radar/commit/c69e4a7561302281772ec7563624330a2a5b686f))
* **observability:** readiness endpoint and honest metrics ([#23](https://github.com/mikomiel/advisory-radar/issues/23)) ([2948517](https://github.com/mikomiel/advisory-radar/commit/2948517cbed64221ea8d0d8051a301fda1d840e5))
* route notifications by rule instead of to every notifier ([#47](https://github.com/mikomiel/advisory-radar/issues/47)) ([042f90b](https://github.com/mikomiel/advisory-radar/commit/042f90b303e19bb254f64ac7440219144ec097f9))
* settings you can change without a restart ([#46](https://github.com/mikomiel/advisory-radar/issues/46)) ([2cf771b](https://github.com/mikomiel/advisory-radar/commit/2cf771bc605ee2ba3e519cedbc17390792866a10))
* **sources:** add, test and watch sources from the browser ([#51](https://github.com/mikomiel/advisory-radar/issues/51)) ([75cf224](https://github.com/mikomiel/advisory-radar/commit/75cf22464328c8948db917c65e4c11ed53562433))
* **sources:** read any feed format, poll each source at its own pace, import OPML ([#54](https://github.com/mikomiel/advisory-radar/issues/54)) ([f063735](https://github.com/mikomiel/advisory-radar/commit/f06373559ea85f5662f8045d52c7c053d2c1fec3))
* **storage:** a store seam, SQLite and PostgreSQL for the state document ([#55](https://github.com/mikomiel/advisory-radar/issues/55)) ([4577553](https://github.com/mikomiel/advisory-radar/commit/45775533c125edfeec21860e1e56b76c497a1461))
* **ui:** filterable lists, an advisory page and per-entry queue actions ([#48](https://github.com/mikomiel/advisory-radar/issues/48)) ([ca045b9](https://github.com/mikomiel/advisory-radar/commit/ca045b907947ed930977d4c27ae63f01d4228db0))
* **ui:** one designed shell for every page ([#50](https://github.com/mikomiel/advisory-radar/issues/50)) ([65ab95e](https://github.com/mikomiel/advisory-radar/commit/65ab95ea4f48080e752dcc75fa83ea30458c2de4))
* **watchlist:** edit the product scope in the browser ([#57](https://github.com/mikomiel/advisory-radar/issues/57)) ([11dd8a0](https://github.com/mikomiel/advisory-radar/commit/11dd8a0b198e8d31f0fd66b7b872d3f0e51fb9ae))
* **web:** security headers, form tokens, sign-out and login throttling ([#22](https://github.com/mikomiel/advisory-radar/issues/22)) ([a96a225](https://github.com/mikomiel/advisory-radar/commit/a96a2255c950702c3a6a7b88647981205794a2aa))


### Fixed

* **changedetection:** urlencode tag query parameters ([#107](https://github.com/mikomiel/advisory-radar/issues/107)) ([b7701f1](https://github.com/mikomiel/advisory-radar/commit/b7701f1c4943fd2fb99404d2cc3a10ab2f007ca2))
* **ci:** a lifecycle event cannot revoke its own head ([#27](https://github.com/mikomiel/advisory-radar/issues/27)) ([81b78c5](https://github.com/mikomiel/advisory-radar/commit/81b78c5b646225f92075991c927f510735dda65f))
* **ci:** a review wakes the gate, and the gate wakes the merge ([#39](https://github.com/mikomiel/advisory-radar/issues/39)) ([230e7f9](https://github.com/mikomiel/advisory-radar/commit/230e7f9b21cced71a46c1ccee742e7722f7b744e))
* **ci:** automerge selects candidates by the one approval rule ([#35](https://github.com/mikomiel/advisory-radar/issues/35)) ([71ce36e](https://github.com/mikomiel/advisory-radar/commit/71ce36e600165a61f87604fc922002617a1ca206))
* **ci:** delete the merged head branch after an automerge ([#45](https://github.com/mikomiel/advisory-radar/issues/45)) ([55d3d87](https://github.com/mikomiel/advisory-radar/commit/55d3d87a9491156cdbbdcfd7ba511af3a5c8d8a1))
* **core:** bound classification independently of quiet-held messages, and stop discarding a disabled source's cursors ([#108](https://github.com/mikomiel/advisory-radar/issues/108)) ([e694351](https://github.com/mikomiel/advisory-radar/commit/e69435141621e695483813080fca5f065301c739))
* **core:** keep a withdrawn OSV record out of current severity evidence ([#112](https://github.com/mikomiel/advisory-radar/issues/112)) ([59ada19](https://github.com/mikomiel/advisory-radar/commit/59ada19a470e660bec3088a8d6857eb7ea41eac3))
* **core:** record bootstrap history as backlog without rewriting seen records ([#111](https://github.com/mikomiel/advisory-radar/issues/111)) ([ddeabf1](https://github.com/mikomiel/advisory-radar/commit/ddeabf17027a107e659467c88309e2aaf5df3475))
* **feeds:** honour declared plain text in JSON Feed and Atom ([#109](https://github.com/mikomiel/advisory-radar/issues/109)) ([22264dd](https://github.com/mikomiel/advisory-radar/commit/22264dd12ccbf6661fc25aeaf09cc7f860ae3b22)), closes [#71](https://github.com/mikomiel/advisory-radar/issues/71)
* **webhook:** merge validated structured ids with prose ids, and answer 4xx for undecodable payloads ([#110](https://github.com/mikomiel/advisory-radar/issues/110)) ([e420c4c](https://github.com/mikomiel/advisory-radar/commit/e420c4cc77579cd065d4e456029ac75c7acab05d))
* **web:** render stored timestamps as UTC dates, not epochs ([#42](https://github.com/mikomiel/advisory-radar/issues/42)) ([ad603b3](https://github.com/mikomiel/advisory-radar/commit/ad603b3171e4a3bc017fbaf24ddcbbb2f1cbde89))

## [0.1.0] - 2026-11-06

The first public release: the extracted security-advisory notifier, packaged as a
single container with plugin seams for sources and notifiers.

### Added
- Core pipeline: configurable source plugins (RSS/Atom, FreshRSS GReader,
  changedetection.io API polling, generic inbound webhook) with per-source
  window-gap detection; enrichment via CVE.org, NVD, FIRST EPSS, CISA KEV,
  OSV, Debian security tracker, php.net ChangeLog, nodejs.org posts, Adobe
  APSB bulletins.
- Per-CVE severity verdicts (KEV / SSVC active / remote-unauthenticated CVSS
  >= 9.0 / EPSS threshold; suppression below CVSS 4.0 only on complete data),
  daily re-evaluation with at most one escalation per level, Markdown-neutralised
  vendor text, bounded fetch budgets, fail-closed source faults.
- Notifier plugins: Apprise, Discord webhook, Matrix webhook, ntfy, Gotify,
  generic webhook, SMTP.
- Web UI (dashboard, alerts, parked queue with release/drop, runs, config
  view, run-a-pass, token login), `/healthz` and Prometheus `/metrics`,
  in-process scheduler.
- Atomic JSON state with parking of undeliverable messages (never silently
  discarded), backlog cutoff, export window gap detection, log redaction.
- Deployment: rootless multi-stage Dockerfile with healthcheck,
  `docker-compose.yml`, Podman quadlet, `docs/deployment.md` (incl. Beszel
  monitoring), GHCR release workflow on `v*` tags.
- CI on free GitHub-hosted runners: ruff, pytest, pinned gitleaks secret
  scan, internal-identifier guard, docker build smoke. Dependabot weekly.
- Community files: CONTRIBUTING, SECURITY (private vulnerability reporting),
  CODE_OF_CONDUCT, issue/PR templates, branch protection on `main`.
