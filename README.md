# capsules-hub

A pure-Crush validator, `index.json` builder and static-site generator for the
[`capsules`](https://github.com/nixpt/capsules) registry. It reads one TOML
entry per package (`packages/<name>.toml`), validates each against the entry
schema, and writes a static site plus a machine-readable index.

## Running

Dependencies (`toml-crush`, `semver-crush`, `schema-crush`, `template-crush`,
and `crush-test` for the tests) are git+tag dependencies on the published
`v0.1.0` repos, resolved and pinned by `crush-pkg` (`capsule.lock`):

```sh
crush-pkg run --fs --fs-root . --max-steps 50000000 -- [packages_dir] [out_dir]
```

Without `crush-pkg`, check out the five repos as siblings and pass each `src`
directory with `-L`, plus this repo's own `src`:

```sh
crush run \
  -L ../toml-crush/src -L ../semver-crush/src \
  -L ../schema-crush/src -L ../template-crush/src -L src \
  --fs --fs-root . --max-steps 50000000 \
  src/main.crush [packages_dir] [out_dir]
```

- Exit status is 1 if any entry fails validation, 0 otherwise.
- `packages_dir` defaults to `sample-registry/packages`, `out_dir` to `dist`.
- `--max-steps 50000000` is required: the default of 1,000,000 runs out at
  around 20 entries.
- Output: `out_dir/index.json`, `out_dir/index.html`, and
  `out_dir/p/<name>/index.html` per package. If any entry fails validation the
  build prints `FAIL <name>: ...` lines and aborts without writing output.

## Unit tests

```sh
cd tests
crush-pkg run --max-steps 50000000
```

Or with sibling checkouts:

```sh
cd tests
crush run \
  -L ../../toml-crush/src -L ../../semver-crush/src \
  -L ../../schema-crush/src -L ../../template-crush/src \
  -L ../../crush-test/src \
  --max-steps 50000000 src/main.crush
```

(Adjust the relative paths to wherever the dependency checkouts live.)
`tests/src/registry.crush` is a symlink to `src/registry.crush`.

## Entry schema

Each `packages/<name>.toml` is validated strictly (unknown keys are rejected):

- `name` (required): matches `^[a-z][a-z0-9_-]{2,47}$`, must equal the
  filename stem, and must not be a reserved name (`std`, `core`, `fs`, `net`,
  `crush`, ...; see `is_reserved_name`).
- `repo` (required): canonical `https://github.com/<owner>/<repo>`, no `.git`.
- `description`, `license`, `submitted_by` (required strings);
  `public_key` (optional).
- `category` (required): one of `parsing`, `crypto`, `utilities`, `testing`,
  `cli`, `data`, `web`, `templates`, `graphics`, `system`, `ai`.
- `[[versions]]` (at least one). Each needs `version` (semver, unique within
  the entry), `tag` (non-empty), `rev` (full 40-char lowercase hex commit SHA),
  `capabilities` (array of strings) and `yanked` (bool). Optional:
  `min_crush`, `yank_reason`, `tree_sha256`, `sig`.
- Capability diff: the latest non-yanked version's declared capabilities must
  match the capsule's actual capabilities exactly (undeclared and unused ones
  are both errors).
- Auto-merge label: an entry that validates, declares no capabilities, and has
  zero actual and zero transitive capabilities is labelled
  `auto-merge(zero-cap)`; everything else is `review-required`.

## Status / known gaps

- The auto-merge label is a stub. `main.crush` runs in demo mode: it passes the
  entry's own declared capabilities as the "actual" capabilities, so the diff
  can never fail, and `transitive_zero_cap` is hard-coded `true`.
- Not checked yet: tag/version consistency, `min_crush` being valid semver,
  repo owner vs `submitted_by`, SPDX validity of `license`, and a non-zero
  `rev`.
- Only the latest non-yanked version's capabilities are diffed; older versions
  are not.
- The hub itself declares `fs.read`, `fs.write`, `fs.list` and `fs.mkdir`. The
  "zero-capability" remark applies to `src/registry.crush` only (it does no
  I/O); `src/main.crush` does the file access.
- CI for the registry is planned (REG-4) and not part of this repo yet.

## Licence

Dual-licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
