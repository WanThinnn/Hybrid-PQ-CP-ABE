---
icon: lucide/tags
---

# Release

Pushing a `v*` tag or publishing a GitHub Release builds and tests Windows x64
(MSVC), Linux x86_64, macOS Intel, and macOS Apple Silicon on native runners.
A separate Linux job builds the WebAssembly SDK and runs the Node.js runtime
suite against the extracted ZIP. Native and WASM builds start in parallel after
licensing checks. A subsequent interoperability job verifies the WASM archive's
checksum and version, then tests it against the native Linux signature fixture.
All these jobs must pass before publication or downstream npm/Python packaging.
The release attaches all four native SDK
ZIPs, the WASM ZIP, and `SHA256SUMS.txt` after every check passes. Vault is built
separately by **Build Vault Plugin**. A manual workflow run produces downloadable
Actions artifacts.

## Manual builds without publishing

1. Run **Release Library** (`release.yml`) from the desired branch or tag. Choose
   `version_file=VERSION` or `VERSION-DEV` (the default). Manual runs only upload
   artifacts; they do not create or attach a GitHub Release. The resulting ZIP
   names and embedded `VERSION` use the selected file. Download the SDK ZIPs from
   the run's **Artifacts** section.
   Runs using `VERSION-DEV` are labeled **Beta SDK build**;
   stable-version manual runs are labeled **SDK build**. The run summary shows
   the actual version read from the selected file, such as **Version: {{ beta_version }}**.
2. To build npm or Python packages, wait for that SDK run to succeed, then run
   **Build npm Package** or **Build Python Wheels** from the same source commit.
   Choose the same `version_file`, enter the SDK run's numeric `sdk_run_id`
   (the number after `/actions/runs/` in its URL), and leave `publish=false`.
3. Download `npm-package-v<VERSION>` (`.tgz`) or `python-wheel-*-v<VERSION>` (`.whl`) from the package
   run's **Artifacts** section. No GitHub Release, npm publication, or PyPI
   publication is needed.

Direct users to [Download SDK: Beta builds](../bindings/download.md#beta-builds)
for download links and platform selection. Beta npm, Python, and Vault runs
also use **Beta ... build** titles. Versioned files identify the actual beta
version. The source file and resolved version appear in the run summary.
Artifacts also include the actual version in their names, such as
`vault-plugin-linux-x86_64-v{{ beta_version }}`, so users can identify them before download.

SDK artifacts include `SHA256SUMS.txt`. Package builds check the source workflow,
successful run status, source commit, ZIP checksum, and embedded version before
using them. `VERSION-DEV` requires `sdk_run_id` and cannot be published. A stable
`VERSION` build may leave `sdk_run_id` blank to use the existing GitHub Release.

## Publishing

Use the CLI release helper to publish the SDK to GitHub: pushing its `v*` tag
triggers `release.yml`. Its manual Actions dispatch is always an artifact-only
test build.

For the other build workflows, `publish` defaults to **false**. In that mode
they build, test, and upload Actions artifacts only. They never create a GitHub
Release, append release assets, or publish to npm/PyPI. Setting **true** opts
into the corresponding publishing jobs after successful verification:

| Workflow | `publish=false` (check/test) | `publish=true` (real publication) |
| --- | --- | --- |
| Build npm Package | Tested `.tgz` artifact | Publish the tested `.tgz` to npm |
| Build Python Wheels | Tested `.whl` artifacts | Publish wheels to PyPI and attach them to the existing GitHub Release |
| Build Vault Plugin | Tested plugin ZIP artifact | Attach the verified ZIP to the existing GitHub Release |

Selecting `VERSION` alone does not publish anything. `VERSION-DEV` is for
check/test artifacts and is rejected for normal publishing jobs. The docs
examples workflow only runs checks and has no publishing jobs.

After the GitHub Release is available, manually run **Build Python Wheels**
from a ref whose `VERSION` matches that release. With `publish=false`, the
workflow builds and tests all four wheels and keeps them as Actions artifacts.
With `publish=true`, it also attaches the verified `.whl` files to the GitHub
Release and publishes them to PyPI.

The workflow must be committed before creating the tag/release. Historical
prebuilt files tracked by Git LFS are not used. Use
`./scripts/release.sh 6.0.1 --dry-run` to preview the release assets.
After committing the release changes, `./scripts/release.sh 6.0.1` checks the
root `VERSION` file and release notes, asks before pushing, then pushes the branch and tag.
The public version header is generated during builds and need not exist when tagging.
By default it refuses to replace an existing tag. To retry an unpublished release
after fixing CI, run `./scripts/release.sh 6.0.1 --replace-tag`. After confirmation,
it pushes the branch, removes the existing tag from origin and locally, then
creates and pushes a new tag at the current commit. Remote deletion stops if the
tag changed since preflight. Use `--replace-tag --dry-run` to preview without changes.
For releases already distributed to users, publish a new version instead.

## Acknowledgements
Special thanks to [Aya0wind](https://github.com/Aya0wind) for Rabe-ffi, [Cloudflare](https://github.com/cloudflare/circl) for CIRCL TKN20, [Open Quantum Safe](https://github.com/open-quantum-safe) for `liboqs`, [CryptoPP](https://github.com/weidai11/cryptopp), and [Cosmian](https://github.com/Cosmian/cover_crypt) for CoverCrypt. CoverCrypt attribution and its BUSL-1.1 license are retained in `vendor/cover_crypt/`.
