# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

## [3.6.0] - 2026-12-15

Minor rather than patch: the bundled CLIs change accepted options, dynamic
SBOM defaults, and blocking behavior. Review the upgrade notes before updating.

### Upgrade notes
- **`<language>_enabled_rules` now takes effect.** An explicit allowlist
  narrows the scan for that language. Clear the list at its source or set
  `all_rules_enabled: 'true'` to run every rule. If every listed ID is unknown,
  the scanner logs a warning and runs every rule for the language.
- **Socket Tier 1 rejects four options in `socket_additional_params` that it
  used to ignore.** Socket npm CLI 1.19.0 and later make `socket scan reach`
  fail on `--ignore-unresolved`, `--exclude-configs`, `--include-configs` and
  `--verbose`, because each could swallow the scan target. Remove them from
  `socket_additional_params`, or Tier 1 fails.
- **The heavy image's Socket Python CLI changes its exit codes and blocks on
  more findings.** It moves from 2.12.0 to 2.16.8. Check any pipeline step that
  runs `socketcli` from the heavy image and matches on an exit code or uses
  `--strict-blocking`; see the CLI's
  [upgrade guidance](https://github.com/SocketDev/socket-python-cli#upgrading-from-212-or-earlier).
  Socket Basics does not run `socketcli` itself, so its own exit codes are
  unchanged.
  - 2.13.0 exits `2` for invalid flags (was `1`), `130` for Ctrl+C (was `2`),
    and applies `--disable-blocking` and `--exit-code-on-api-error` to missing
    tokens and other setup failures.
  - 2.14.0 makes `--strict-blocking` fail on every blocking finding on the
    branch, including existing ones, each advisory on a package, and code-only
    or reopened pull requests, so a pipeline that passed on 2.13 can start to
    fail. To preview, run once with `--strict-blocking --disable-blocking`.
    Without `--scm`, `--strict-blocking` also needs the `full-scans:list` and
    `repo:list` token scopes.
  - 2.14.0 exits `3` when a scan comparison has missing or invalid package
    lists.
- **Dynamic SBOM scans include build tooling by default.** Socket npm CLI
  1.22.0 and later include build plugins, sbt meta-builds, MSBuild SDKs and .NET
  local tools as development dependencies. Use
  `--dynamic-sbom-inference-skip-tooling` in `socket_additional_params` or
  `skipTooling` in `socket.json` to leave them out. The removed
  `--dynamic-sbom-inference-include-tooling` flag fails; migrate stored
  `includeTooling: false` settings with `socket manifest setup`.
  Build-tool runs also have a timeout of 10 minutes per build root, or 20
  minutes when reachability compiles it. Adjust it with
  `--dynamic-sbom-inference-build-timeout`, or use `0` to disable the timeout.
- **The heavy image's `socketcli` honors the organization's ignore policy.**
  On organizations using Socket Policies, `@SocketSecurity ignore` and
  `@SocketSecurity ignore-all` comments only suppress alerts the policy allows.
  An alert kept at Block still fails the CLI run; rerun GitLab merge request pipelines to
  refresh commit statuses after an ignore.

### Added
- Socket Tier 1, and `socketcli` in the heavy image, can download the Coana
  reachability engine on networks that cannot reach `storage.googleapis.com`:
  set `SOCKET_COANA_MIRROR_URL` to an https mirror of Socket's download bucket,
  such as an Artifactory remote repository. See
  [Network access for Tier 1](docs/parameters.md#network-access-for-tier-1).

### Changed
- The app-tests image updates Go from 1.27.3 to 1.27.4. (#148)
- The images ship Node.js 24 (LTS, supported until April 2028) instead of
  Node.js 22.
- Bundled tools: Socket npm CLI 1.15.0 -> 1.23.0, Socket Python CLI 2.12.0 ->
  2.16.8; TruffleHog 3.99.8 -> 3.100.1 in the socket-basics and heavy images
  (#142).
- Socket Tier 1 runs Coana 15.16.0 instead of 15.15.0, pinned by Socket npm
  CLI 1.23.0. The heavy image's Python CLI 2.16.8 pins Coana 15.16.2.
- Socket Python SDK (`socketdev`) 3.6.2 -> 3.7.0, which Socket Python CLI
  2.16.8 pins exactly. It keeps each advisory on a package as its own alert
  instead of merging advisories of the same severity into one, and exposes
  `SocketAlert.actionAfterPullRequestIgnore` for the policy outcome after a PR
  ignore. Source installs now require `socketdev>=3.7.0`.

### Security
- CI verifies the downloaded OpenGrep binary's SHA-256 checksum, passes only
  the required Docker Hub secrets to the publish workflow, and reuses Docker
  layers only within the same job. (#149)

### Fixed
- SAST applies explicit rule allowlists and keeps finding fingerprints stable
  when the installed rules directory is read-only. C and C++ have independent
  allowlists. C# and .NET refer to the same analyzer and combine their lists.
- The Action and CLI default to empty rule allowlists. An empty list runs every
  bundled rule for the enabled language.
- All-languages scans skip Erlang and Objective-C rule files because OpenGrep
  cannot load them.
- Temporary custom and filtered SAST rule files are removed after each scan.

## [3.5.0] - 2026-11-13

Minor rather than patch: Socket Tier 1 parses `socket_additional_params`
differently (#125) and needs new network access (#118), and either can break an
existing setup.

### Upgrade notes
- **Socket Tier 1 needs outbound access to `api.socket.dev` and
  `storage.googleapis.com`.** Socket npm CLI 1.9.0 and later download the
  Coana reachability engine from Socket instead of npm, with no npm fallback.
  An npm mirror no longer covers it, `SOCKET_CLI_COANA_LAUNCHER` has no
  effect, and a `--reach-version` older than the move fails. The heavy image's
  Python CLI made the same change in 2.11.1, which shipped in 3.4.1. See
  [Network access for Tier 1](docs/parameters.md#network-access-for-tier-1).
- A comma between a Tier 1 option and its value is no longer a separator:
  change `--reach-analysis-timeout,90s` to `--reach-analysis-timeout=90s`.
  Comma-joined options such as `--view=full,--all` still split. (#125)
- Pass multiple exclusions as repeated `--exclude-paths` flags. (#125)

### Changed
- The images set `NODE_USE_ENV_PROXY=1`, so Socket Tier 1 honors `HTTPS_PROXY`
  and `NO_PROXY`. The Socket npm CLI does not apply `HTTPS_PROXY` to its own
  requests, and Tier 1 behind a proxy failed with `getaddrinfo EAI_AGAIN
  api.socket.dev`. Node only acts on it when a proxy variable is set. Native
  installs need it set by hand.
- Bundled tools: OpenGrep v1.26.0 -> v1.33.1, TruffleHog 3.96.0 -> 3.99.8,
  Socket npm CLI 1.1.165 -> 1.15.0, Socket Python CLI 2.11.3 -> 2.12.0, uv
  0.12.1 -> 0.13.7; in the app-tests image, gosec v2.28.0 -> v2.30.0 and Go
  1.26.5 -> 1.27.3. Java SAST benchmark results are unchanged on OpenGrep 1.33.1.
- Socket Tier 1 runs the Coana reachability engine 15.15.0, the version both
  bundled Socket CLIs now pin.
- Socket Python SDK (`socketdev`) 3.6.1 -> 3.6.2, which Socket Python CLI
  2.12.0 pins exactly. Source installs now require `socketdev>=3.6.2`.
- TruffleHog no longer reports AppOptics or Bing Subscription Key credentials;
  upstream retired both detectors in 3.97.0.
- Base and tool images are pinned as literal `FROM` tags so Dependabot can
  update them. `--build-arg TRUFFLEHOG_VERSION` no longer has any effect.

### Fixed
- Socket Tier 1 keeps commas and quoted spaces inside `socket_additional_params`
  values, so `--reach-ecosystems=npm,pypi` reaches the Socket CLI as one
  argument. Malformed quoting fails with an `Invalid socket_additional_params`
  error. (#125)
- TruffleHog 3.99.8 is built on Go 1.27.3, clearing the CVE-2026-111943
  finding noted in 3.4.1.

## [3.4.1] - 2026-10-21

### Changed
- Socket Python CLI 2.9.0 -> 2.11.3 in the heavy and app-tests images. 2.11.3
  carries the same eMudhra CA fix for its own image and requires
  `certifi>=2026.10.19` (SocketDev/socket-python-cli#415, #418).
- Socket Python SDK 3.6.0 -> 3.6.1, which requires `certifi>=2026.10.19`.
- Trivy 0.73.0 -> 0.76.1, upstream's release for the eMudhra compromise. It is
  built on Go 1.27.3, which blocks the compromised intermediates in Go itself
  and clears container scanner findings against Trivy's Go version.

### Fixed

- **The images no longer trust certificates from the compromised eMudhra
  intermediate CAs** (keys disclosed 2026-10-20). Both images now require
  `ca-certificates` `20250419+deb13u1`, Node 22.23.4, pip 26.2.2 and `certifi`
  2026.10.19 or newer, and source installs (`pip install -e .`) require the same
  `certifi`. curl, git, Python `requests`, pip, Node, and the bundled Trivy and
  TruffleHog now reject those chains. Container scanners may still report
  CVE-2026-111943 against the TruffleHog binary until it is rebuilt on Go
  1.26.10 or 1.27.3.

## [3.4.0] - 2026-09-18

Findings for the hardcoded-credential rules now report where a credential is
without reproducing what it is. Minor rather than patch: the snippet a finding
carries changes for every consumer that reads it, and the release adds a new
rule-metadata key.

### Upgrade notes

No configuration change is required, but findings differ on the first run after
upgrading.

- **`codeSnippet` content changes for the credential rules.** The field keeps
  the assignment target and surrounding syntax where that is unambiguous, as
  well as the file and line, and masks the literal. A baseline keyed on exact
  snippet text will not match; key on rule ID plus location instead. Rules whose
  match is not a credential are unaffected. (#119)
- **The same applies to `detailedReport.content` and `dataflowTrace`.** Both
  quote source lines and both are masked on the same terms. (#119)
- **A finding's `description` can also change.** OpenGrep expands metavariables
  into a rule's message before returning a result, so a message quoting the
  matched value carried it too. Expanded metavariables are masked for the
  credential rules. (#119)
- **Masking is deliberately conservative in several visible places.**
  `define('SECRET', '...')` masks the constant name along with the value, and
  `password: "admin"` hides which default was used. Ambiguous unquoted values
  can also mask the rest of a statement or line rather than risk treating part
  of the credential as source syntax. Rule ID, file and line still identify the
  finding in each case. (#119)

### Fixed
- **A finding's snippet no longer reproduces the value it reports.** A SAST
  finding's `codeSnippet` is the source line the rule matched. For nearly every
  rule that line is the code the finding is about; for the hardcoded-credential
  rules it contains the credential, so the finding carried the value into
  `.socket.facts.json`, the uploaded facts and the configured notifiers.
  Snippets for those rules now keep the assignment target and syntax when safe,
  keep the file and line, and mask the literal's contents. This covers 20 rules
  across all fifteen bundled language rule sets, not only the Python and
  JavaScript ones:
  `*-hardcoded-secret(s)`, `*-hardcoded-credentials`,
  `*-hardcoded-password-default`, `*-default-credentials`,
  `*-plain-text-password`, `*-weak-jwt-secret` and `*-empty-password`. Rules
  whose match is logic keep their snippets verbatim, and a complete assigned
  call with a literal argument is treated as code, so
  `user.password = request.form.get('password')` keeps its expression while the
  quoted argument is masked. (#119)
- Every snippet, dataflow-trace step, rule message and detailed report, whatever
  rule produced it, is now masked of values matching a well-known credential
  format: AWS key
  IDs, GitHub tokens, Stripe keys, Slack tokens, Google API keys, npm and PyPI
  tokens, JWTs, PEM private key bodies, and credentials in a URL authority. A
  rule unrelated to secrets can still match a line that carries one. (#119)
- TruffleHog's `redactedValue` kept the first and last four characters of any
  value longer than eight, which left most of a short password readable. Values
  under sixteen characters are now masked in full. (#119)
- TruffleHog no longer scans the facts file the run writes. That file lands
  inside the scan target, so a previous run's output was on disk during the walk
  and its contents were reported as findings of their own, pointing at the
  output file rather than the source line. (#119)

### Changed
- socketdev 3.5.0 -> 3.6.0 in the lockfile. The `>=3.5.0` floor in
  `pyproject.toml` is unchanged. (#117)
- `load_explicit_env_config` builds its "API key sources detected" debug line by
  iterating a tuple of variable names rather than a dict of presence booleans.
  The line is unchanged, including the exclusion of an exported-but-empty
  variable. (#119)

### Added
- A `redact` rule-metadata key. Set it on a custom SAST rule to mark the match
  as a credential, or to opt a rule out; without it, the rule name decides. (#119)

## [3.3.0] - 2026-09-15

Small release pairing a CLI parity addition with a notification fix. The fix
changes behavior for anyone who configured a GitHub token through the Socket
dashboard: PR comments that were silently never posted will start posting.

### Added
- `--scan-all` / `--no-scan-all` CLI flags, the command-line equivalent of the
  `scan_all` action input, `INPUT_SCAN_ALL` and the `scan_all` JSON/dashboard
  key. `scan_all` was the one scope setting the 3.2.0 parity pass missed, so
  the remediation the unresolvable-scope error recommends was not reachable
  from the CLI at all. `--no-scan-all` forces the fail-closed behavior back on
  for a single run when `scan_all` is already set elsewhere; passing neither
  flag leaves the configured value untouched. (#115)

### Changed
- The unresolvable `changed_files` error now names the remediation for each
  interface (`--scan-all`, the `scan_all` action input, `INPUT_SCAN_ALL`, a
  `--config` JSON or dashboard key) instead of saying only "set scan_all".
  (#115)
- Socket Python CLI 2.8.0 -> 2.9.0 in the heavy and app-tests images.

### Fixed
- **GitHub PR notifier now reads the `github_token` notifier parameter.** The
  parameter is declared as `github_token` in `notifications.yaml`, which is the
  key the notification manager resolves dashboard configuration and the
  `GITHUB_TOKEN` environment variable into, but the notifier looked up `token`.
  A token supplied through dashboard configuration enabled the notifier without
  reaching the GitHub API call, so the run logged `no GitHub token available`
  and posted nothing. Environment-variable configuration was unaffected, since
  the notifier fell back to reading `GITHUB_TOKEN` directly. `token` is still
  accepted for callers that construct the notifier themselves. (#114)

## [3.2.0] - 2026-09-10

Scanner accuracy release. TruffleHog secret verification and the Java SAST rule
set were both fixed, and both change which findings a scan produces — read the
upgrade notes before rolling this out to a pipeline that gates on findings.

### Upgrade notes

Nothing here requires a configuration change, but expect different results on
the first run after upgrading.

- **TruffleHog secrets can now block a run.** With `trufflehog_show_unverified`
  off (the default), the connector passed `--no-verification`, which disabled
  verification outright instead of filtering to verified results. Severity is
  derived from each finding's `Verified` flag, so every result came back
  unverified, low severity and non-blocking: on the default path no secret
  could ever block a run, the exact inverse of intent. Verification now always
  runs and the setting only selects result types, so a real leaked credential
  is reported as critical and blocking. (#110)
- **TruffleHog verification reaches third-party endpoints.** Verification is a
  live check: candidate credentials are sent to the issuing provider's
  validation endpoint on every scan. This is TruffleHog's own default behavior,
  but it is new for runs with `trufflehog_show_unverified` off. Egress
  restricted runners should account for it. (#110)
- **A TruffleHog scan that cannot run now fails the run.** A non-zero exit, a
  missing binary or a source error was logged and converted into an empty clean
  result, so a broken install or a malformed exclude pattern was
  indistinguishable from a repository with no secrets. These now fail with
  TruffleHog's exit code and stderr — the same fail-closed idiom as an
  unresolvable `changed_files` scope in 3.1.0. (#110)
- **Java SAST findings shift substantially, in both directions.** Twelve rules
  were rewritten (see Fixed). Existing Java baselines will lose most of their
  current findings and gain new ones at call sites the old patterns could never
  match, so re-baseline instead of diffing against a previous run. (#112)

### Added
- `--version` and `--socket-org` CLI flags. `--socket-org` is the command-line
  equivalent of the `socket_org` action input and the `SOCKET_ORG` environment
  variable; the API key remains environment-only. (#111)
- Action inputs for settings that previously existed only as CLI flags or
  environment variables: `verbose`, `console_tabular_enabled`,
  `console_json_enabled`, `jira_url`, `jira_project`, `ms_sentinel_shared_key`,
  `opengrep_notification_method` and `trufflehog_notification_method`. The
  older `server`, `project`, `ms_sentinel_key` and `notification_method` names
  remain as aliases. (#111)
- A **Name Mapping** section in `docs/parameters.md` listing every setting as
  CLI flag, action input, environment variable and JSON key, generated from
  `connectors.yaml`, `notifications.yaml` and `action.yml`, plus a test that
  keeps `action.yml` and the parameter declarations in step. (#111)
- Documentation for the `-heavy` image variant and for when the standard image
  is the right choice. (#111)
- Java SAST: `java-xss` (CWE-79) and `java-xpath-injection` (CWE-643) taint
  rules; an OWASP Benchmark scorer (`scripts/score_owasp_benchmark.py`) with the
  method and results in `docs/java-sast-benchmark.md`; and annotated Java rule
  regression fixtures under `tests/fixtures/opengrep/java`, which CI now runs
  against the opengrep release pinned in the Dockerfile. (#112)
- `scripts/check_release_docs.py` also verifies that action references use an
  exact release tag and that the bundled scanner versions quoted in the guides
  match the Dockerfile pins; `--write` updates both. (#111)

### Changed
- TruffleHog reports verified and unknown results by default, and adds
  unverified results only when `trufflehog_show_unverified` is on. Verified
  findings are critical and blocking; unknown and unverified findings remain
  low and non-blocking. Boolean strings are now coerced wherever the setting
  comes from, so a Socket dashboard config supplying `"false"` is no longer
  read as on. (#110)
- Socket Python CLI 2.7.0 → 2.8.0 in the heavy and app-tests images. (#112)

### Removed
- The `workspace` and `GITHUB_API_URL` GitHub Action inputs. Neither had an
  effect: the action always scans `GITHUB_WORKSPACE`, and `GITHUB_API_URL` is
  provided by the runner. Workflows that still set them receive an
  "Unexpected input" warning and otherwise behave as before. (#111)
- `docs/alert-quality-improvement-plan.md`, a draft working document from a
  hackathon branch. The plan itself is now tracked separately. (#111)

### Fixed
- **Java SAST precision and recall.** Twelve rules were rewritten after a
  customer evaluation reported roughly 90% false positives. Two systematic
  defects drove the recall gap: patterns written with simple type names never
  matched fully qualified call sites, and crypto rules matched exact algorithm
  literals instead of transformation strings. On OWASP Benchmark v1.2 recall
  rises from 13.2% to 71.3% while precision improves from 64.5% to 76.7%; on
  six mature open source projects (~17,400 files) findings drop by 92%, and the
  four lint-style rules (`java-empty-catch-block`, `java-system-out-usage`,
  `java-reflection-injection`, `java-hardcoded-credentials`) report nothing
  there — the first three alone produced 74% of the original noise. About a
  quarter of that volume drop comes from new test, benchmark and example path
  exclusions rather than rule logic; `docs/java-sast-benchmark.md` records the
  method, the per-category numbers and the caveats. (#112)
- Java SAST false positives removed along the way: `RSA/ECB/...` is no longer a
  weak cipher; a hardened cookie no longer hides an unhardened neighbour;
  parameterized `JdbcTemplate`/`PreparedStatement` calls, the four-argument
  LDAP `search(base, filter, args, controls)` form, `MessageDigest.update()`,
  and the `Path.startsWith`/canonical-path containment idioms are no longer
  reported; SnakeYAML `SafeConstructor` loads are excluded (including the 2.0
  `LoaderOptions` form) while `loadAs`/`loadAll` are now sinks; `"10.0.0.1"` is
  reported as a hardcoded IP and `"10.2.3"` is not. (#112)
- The Sentinel and Sumo Logic notifiers now read `ms_sentinel_workspace_id`,
  `ms_sentinel_key` and `sumologic_endpoint` from CLI flags, action inputs and
  dashboard configuration, in addition to the `MS_SENTINEL_*` and
  `SUMO_LOGIC_HTTP_SOURCE_URL` environment variables. (#111)
- Documentation consistency pass across the GitHub Action, Docker and local
  installation guides. CLI examples use the flag names that
  `socket-basics --help` prints. Docker examples keep the facts file inside the
  workspace so the dashboard upload succeeds, and show the environment variables
  needed for PR comments outside GitHub Actions. The GitHub Action guide reflects
  the bundled Trivy scanner, lists only declared inputs, and passes discovered
  Dockerfiles through in the auto-discovery example. JSON configuration examples
  use the keys the loader reads, the S3 variable names and `--config` precedence
  match the code, GitLab and Jenkins examples override the image entrypoint,
  pre-commit hook examples use the published image name, and the installation
  guide states the Python 3.10 requirement and the npm install path for the
  Socket CLI. New guidance covers large repositories and facts-file size. (#111)
- TruffleHog parameter documentation: exclude paths accept files and globs, not
  only directories, and `trufflehog_show_unverified` widens result types rather
  than toggling verification. A JSON configuration example named a nonexistent
  `show_unverified` key. (#110)

## [3.1.0] - 2026-09-02

### Added
- `pr_comment_enabled` (default `true`): set to `false` to run scans without
  posting or updating the pull request comment. Findings still reach the Socket
  dashboard, since the facts upload runs before any notifier. (#97)
- `pr_comment_collapse_all` (default `false`): starts the collapsible OpenGrep
  (SAST) and Socket Tier 1 sections collapsed, including critical findings.
  Flat-table outputs (TruffleHog, Trivy Dockerfile) are unaffected. (#97)
- Negative `--no-*` forms for every default-true boolean CLI flag, e.g.
  `--no-pr-comment`. (#97)
- The resolved `changed_files` scope is logged on every scoped run — file count
  at INFO, full list at DEBUG — so an empty diff and a failed lookup are
  distinguishable in run logs. (#105)
- `scan_all` is now a declared action input, and doubles as the fail-open escape
  hatch for `changed_files`: when the scope cannot be resolved, widen to a
  full-repo scan with a warning instead of failing. Every enabled scanner widens
  consistently on that path. (#98, #105)

### Changed
- **Behavioral:** a `changed_files` scope that cannot be resolved (unreadable
  repository, missing base ref, shallow checkout with no base) now **fails the
  run** with a configuration error instead of scanning. Previously this exited
  green having scanned nothing. Pipelines with a broken diff-only setup will
  start failing on the first run after upgrading — read the error, which names
  the underlying git problem. Set `scan_all` to widen instead of failing.
  (#98, #105)
- A successfully resolved `changed_files` scope is now authoritative over
  `scan_all`, which previously overrode it. `scan_all` applies only on the
  failure path. A genuinely empty diff (e.g. a delete-only PR) still skips the
  scoped scanners. (#98)
- Socket toolchain refresh: Socket npm CLI 1.1.154 → 1.1.165 in every image,
  and Socket Python CLI 2.6.3 → 2.7.0 in the heavy and app-tests images. The
  socketdev Python SDK is already current at 3.5.0.
- Notifier parameters from `notifications.yaml` now take CLI overrides through
  the same path as connector parameters, fixing flags that parsed but never
  reached the effective config. Absent boolean flags resolve to "unset" rather
  than `false`, so CLI defaults no longer clobber environment, JSON, or
  dashboard config. (#97)

### Fixed
- `changed_files` diff-only mode resolved to zero files on every run of the
  pre-built Docker action, so scans exited green having scanned nothing: the
  container runs as root over a runner-owned checkout, and git refuses to read a
  repository it does not own. Git subprocesses now mark the workspace
  `safe.directory` via command-scope `GIT_CONFIG_*` entries, and any
  caller-supplied `GIT_CONFIG_*` entries are preserved. The same mismatch broke
  git-based repository, branch, and commit discovery in local Docker runs. (#105)
- `changed_files` was only resolved for CLI-built configs, so environment, JSON,
  and dashboard configs silently scanned the whole repository, and a literal
  `"auto"` was iterated character by character into an empty scope. Every config
  source now runs through one resolver. (#98)
- Pull request base detection falls back to `pull_request.base.sha`/`.ref` from
  the event payload when `GITHUB_BASE_REF` is unset, covering
  `pull_request_target`, `pull_request_review` and `pull_request_review_comment`.
  `issue_comment` carries no usable base and now warns to pass `GITHUB_BASE_REF`
  from the workflow. (#98)
- TruffleHog and Trivy no longer substitute their own staged-file scope when an
  explicit `changed_files` request is in effect. Trivy's Dockerfile scan skips
  when no Dockerfile changed, and TruffleHog drops changed paths that no longer
  exist on disk. (#98)

### Internal
- core-tool-watch reconciles one canonical `core-tool-drift` issue on `main`
  pushes, tracks the Socket Python and npm CLIs plus `Dockerfile.heavy`, and
  reads Trivy releases from `ghcr.io/socketdev/trivy`. The npm `socket` CLI is
  pinned in every image, and Docker publish no longer authors a GitHub
  Release. (#104)
- Release prep keeps action and image references in README and `docs/**` in sync
  with the release version; 73 stale `2.0.3` references normalized. (#106)
- Dependency updates: pyyaml (#107), docker/setup-buildx-action (#108).
- app-tests image refreshes `socketsecurity` index metadata on install, so a
  stale cached index cannot make a freshly published pin look nonexistent.

## [3.0.0] - 2026-08-06

Major release: Trivy-backed scanning returns, now built and published through
Socket's own supply chain.

### Added
- Container image and Dockerfile scanning (Trivy) restored in the pre-built
  GitHub Action and Docker images. Trivy now comes from a **Socket-built
  distribution** — rebuilt from unmodified upstream source (v0.73.0) by
  Socket's own release pipeline and pinned by digest in the Dockerfiles
  (`TRIVY_IMAGE` build arg; overridable for builds without registry access).
- `latest` and `latest-heavy` floating Docker tag aliases. Exact version tags
  remain immutable registry-side; pin an exact version or digest for
  reproducible pipelines.
- End-to-end integration test for the Trivy connector (fixture Dockerfile scan
  through `--dockerfiles`), plus smoke-test assertions that the bundled trivy
  matches the pinned version and can execute the connector's scan path.

### Changed
- **Behavioral (the reason this is a major):** Trivy-backed scanning was
  intentionally disabled in the 2.x pre-built images following the March 2026
  upstream Trivy supply-chain incident, and documented as such throughout the
  project. With this release it is deliberately re-enabled: configurations
  that set Trivy parameters (`--images`, `--dockerfiles`,
  `trivy_vuln_enabled`, …) will begin producing container/Dockerfile findings
  again, so pipelines that gate on findings should expect new results on the
  first run after upgrading.
- OSS toolchain refresh: TruffleHog 3.96.0, OpenGrep v1.26.0 (SAST rule
  updates may shift findings), uv 0.12.1, gosec v2.28.0, Go 1.26.5
  (app-tests), Socket CLI 2.6.3 (heavy image), and the socketdev Python SDK to
  3.5.0 (typed fail-closed batch purl parameters; adopted by core-tool-watch in
  a follow-up). Runtime bases (`python:3.12`,
  `node:22`) are unchanged.
- Docker Hub publish credentials are now scoped to the `publish` GitHub
  environment (deployment restricted to `main` and `v*` tags) instead of
  repo-level secrets.
- Manual re-publish (`workflow_dispatch`) is recovery-only: re-pushing an
  already-published version tag is rejected by the registry's immutable-tag
  rule.
- Dependabot no longer tracks the trivy base image; Trivy updates flow through
  Socket's release process, never independent bumps.
- CI: GitHub Actions dependency updates (#95, #96).

### Fixed
- The app-tests image had been unbuildable since the repository layout
  migration (stale source references, wrong build context, dereferenced npm
  symlinks, corrupt `uv.lock`) — repaired and building in CI again.
- Documentation: removed the now-outdated "temporarily ships without Trivy"
  notices repo-wide (they described the intentional 2.x posture); APT install
  instructions now use upstream's `generic` distribution (required since
  Trivy v0.72.0); warnings against Trivy 0.69.4–0.69.6 retained for native
  installs.

## [2.2.1] - 2026-07-30

### Fixed

- Fixed TruffleHog secret scanning when `trufflehog_exclude_dir` is configured:
  all entries now pass through one filter file and are honored for changed-file
  and explicit-file scans. Previously, configured values could be interpreted
  as filter filenames and fail or alter scans.
- Added glob-pattern support for exclusions such as
  `**/appsettings.*.json`, with matching anchored beneath the workspace and
  root-relative globs kept distinct from recursive `**` globs.
- Normalized exclusion entries before pattern generation so dot segments and
  repeated path separators behave consistently.
- Fixed exclusion matching when the configured workspace is the filesystem root.
- Normalized in-workspace TruffleHog finding paths relative to the workspace so
  host paths do not appear in facts and component identifiers remain stable
  across runs, working directories, and operating systems.

## [2.2.0] - 2026-07-29

### Added
- Publish multi-arch Docker images for `linux/amd64` and `linux/arm64`.
- Add a heavy image variant (`socket-basics:<version>-heavy` tag suffix) bundling
  Socket Basics with the pinned Python Socket CLI.

### Fixed
- Normalize manual Docker release tag inputs before checkout.
- core-tool-watch now opts into fail-closed Socket purl batch semantics
  (`poll` + `alerts`), so fresh-but-unanalyzed pins surface as labeled
  pending/not-found failures instead of silently dropped rows.

## [2.1.0] - 2026-07-22

### Added
- Diff-only scan scoping now applies to SAST/OpenGrep via `changed_files` and
  `scan_files`.
- Added GitHub Action inputs for `changed_files` and `scan_files`.

### Fixed
- Delete-only changed-file scans now skip instead of falling back to a full
  workspace scan.
- Updated parameter docs to reflect SAST/OpenGrep diff-only scoping.

## [2.0.3] - 2026-04-24

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
### 🔧 Other Changes
* fix: Harden GHA workflows by @reberhardt7 in https://github.com/SocketDev/socket-basics/pull/58
* docs: cleanup docs guidance, additional workflow hardening by @lelia in https://github.com/SocketDev/socket-basics/pull/60
* fix(rules): improve precision of 4 high-FP dotnet opengrep rules by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/63

## New Contributors
* @reberhardt7 made their first contribution in https://github.com/SocketDev/socket-basics/pull/58

**Full Changelog**: https://github.com/SocketDev/socket-basics/compare/v2.0.2...v2.0.3

## [2.0.2] - 2026-03-23

<!-- Release notes generated using configuration in .github/release.yml at v2.0.2 -->

## What's Changed
### 📦 Dependencies
* Bump urllib3 from 2.5.0 to 2.6.3 by @dependabot[bot] in https://github.com/SocketDev/socket-basics/pull/21
### 🔧 Other Changes
* Removed qualifiers by @dacoburn in https://github.com/SocketDev/socket-basics/pull/1
* Doug/fix trivy socket results by @dacoburn in https://github.com/SocketDev/socket-basics/pull/2
* Fix action.yml configuration and add GitHub token by @dacoburn in https://github.com/SocketDev/socket-basics/pull/3
* Update action.yml description for clarity by @dacoburn in https://github.com/SocketDev/socket-basics/pull/4
* docs: fix link by @ahmadnassri in https://github.com/SocketDev/socket-basics/pull/5
* Added back in transitive logic and fixed format of integration messages by @dacoburn in https://github.com/SocketDev/socket-basics/pull/6
* Fixed documentation and version checks by @dacoburn in https://github.com/SocketDev/socket-basics/pull/7
* Added action inputs by @dacoburn in https://github.com/SocketDev/socket-basics/pull/8
* Updated examples with PR check and pinning to commit hashes by @dacoburn in https://github.com/SocketDev/socket-basics/pull/9
* Fixing issue of the git detection logic not using the workspace or GI… by @dacoburn in https://github.com/SocketDev/socket-basics/pull/10
* Doug/add node and socket back into container by @dacoburn in https://github.com/SocketDev/socket-basics/pull/11
* Fix for caching result by @dacoburn in https://github.com/SocketDev/socket-basics/pull/12
* Doug/improve default sast ruleset by @dacoburn in https://github.com/SocketDev/socket-basics/pull/13
* Fixed hard coded detection for golang by @dacoburn in https://github.com/SocketDev/socket-basics/pull/14
* Fixing regression in rule name by @dacoburn in https://github.com/SocketDev/socket-basics/pull/15
* Remove non-existent install options from local-installation.md by @graydonhope in https://github.com/SocketDev/socket-basics/pull/16
* Fix: Empty CLI string defaults no longer override env/API config by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/17
* Bump version to 1.0.26 by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/20
* docs: add Dockerfile auto-discovery workflow pattern by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/25
* Add scan_type parameter to full scan API calls by @mtorp in https://github.com/SocketDev/socket-basics/pull/24
* Upgrade 1.0.28 by @mtorp in https://github.com/SocketDev/socket-basics/pull/27
* feat: add SKIP_SOCKET_REACH and SKIP_SOCKET_SUBMISSION env vars for Node.js Socket CLI integration by @jdalton in https://github.com/SocketDev/socket-basics/pull/29
* Remove CODEOWNERS entry for @SocketDev/eng by @Raynos in https://github.com/SocketDev/socket-basics/pull/31
* Improve usefulness of generic output by @trevnorris in https://github.com/SocketDev/socket-basics/pull/28
* Pin trufflehog to known-good version tag by @lelia in https://github.com/SocketDev/socket-basics/pull/32
* Fix notifiers reading repo/branch from wrong source by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/30
* Fix: Jira dashboard config params not reaching notifier by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/22
* Update CODEOWNERS to reference GitHub Enterprise team name by @lelia in https://github.com/SocketDev/socket-basics/pull/33
* Enhance GitHub PR comment experience by @lelia in https://github.com/SocketDev/socket-basics/pull/26
* Fix `CODEOWNERS` syntax  by @lelia in https://github.com/SocketDev/socket-basics/pull/35
* Fix webhook notifier not reading URL from dashboard config by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/34
* Final `CODEOWNERS` update with new team name by @lelia in https://github.com/SocketDev/socket-basics/pull/36
* Bump Trivy from v0.67.2 to v0.69.2 by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/39
* Bump version to prep for release by @lelia in https://github.com/SocketDev/socket-basics/pull/40
* Pin `opengrep` version, add Docker smoketest by @lelia in https://github.com/SocketDev/socket-basics/pull/41
* Add GitHub workflow for `pytest` by @lelia in https://github.com/SocketDev/socket-basics/pull/42
* Fix Slack and MS Teams notifiers not reading URL from dashboard config by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/37
* Add structured findings to webhook payload by @dc-larsen in https://github.com/SocketDev/socket-basics/pull/38
* feat: 🐳 multi-stage Docker builds, immutable release pipeline, `CHANGELOG` automation by @lelia in https://github.com/SocketDev/socket-basics/pull/46
* fix(ci): add conventional commit prefixes to Dependabot config by @lelia in https://github.com/SocketDev/socket-basics/pull/53
* fix(ci): support breaking change indicator (!) in commit-lint pattern by @lelia in https://github.com/SocketDev/socket-basics/pull/54
* fix(ci): accept full tag name in workflow_dispatch, drop auto-v-prefix by @lelia in https://github.com/SocketDev/socket-basics/pull/55
* feat!: switch to pre-built GHCR images by @lelia in https://github.com/SocketDev/socket-basics/pull/48
* fix: remove trivy from Docker build while assessing compromise impact by @dacoburn in https://github.com/SocketDev/socket-basics/pull/56
* chore: fix release and updater script by @lelia in https://github.com/SocketDev/socket-basics/pull/57

## New Contributors
* @dacoburn made their first contribution in https://github.com/SocketDev/socket-basics/pull/1
* @ahmadnassri made their first contribution in https://github.com/SocketDev/socket-basics/pull/5
* @graydonhope made their first contribution in https://github.com/SocketDev/socket-basics/pull/16
* @dc-larsen made their first contribution in https://github.com/SocketDev/socket-basics/pull/17
* @mtorp made their first contribution in https://github.com/SocketDev/socket-basics/pull/24
* @jdalton made their first contribution in https://github.com/SocketDev/socket-basics/pull/29
* @Raynos made their first contribution in https://github.com/SocketDev/socket-basics/pull/31
* @dependabot[bot] made their first contribution in https://github.com/SocketDev/socket-basics/pull/21
* @trevnorris made their first contribution in https://github.com/SocketDev/socket-basics/pull/28
* @lelia made their first contribution in https://github.com/SocketDev/socket-basics/pull/32

**Full Changelog**: https://github.com/SocketDev/socket-basics/commits/v2.0.2
