# AGENTS.md

Instructions for AI coding agents working on **pvr.waipu**, the waipu.tv PVR client addon for Kodi (C++).

## Pull requests

- **One change per pull request.** A PR contains exactly one bug fix, feature or change, so it can be reviewed on its own. Put unrelated changes into separate PRs.
- **No changes outside the scope.** Do not refactor, reformat, rename or clean up code that the change does not need.
- **Do not touch release files.** Never change the version, `pvr.waipu/changelog.txt` or the `<news>` section in `pvr.waipu/addon.xml.in`. The maintainer handles releases.
- **Disclose AI assistance** in the PR description.

## Writing style

Applies to code comments, commit messages, PR descriptions and comments on PRs and issues:

- Short and to the point. No filler, no marketing language, no repeating what the diff already shows.
- PR description: what changed and why, in a few lines.
- Code comments only where the code is not self-explanatory.

## Implementation

- Prefer simple, readable and easy-to-follow implementations. Clever solutions are welcome as long as they stay easy to understand and review.
- Avoid obscure tricks and unnecessary abstraction.
- Follow the existing structure and patterns in `src/`.
- Do not add new dependencies (libraries, or addon imports in `addon.xml.in`) without prior agreement from the maintainer.

## No workarounds for upstream bugs

If a problem is caused by a bug, missing feature or TODO in Kodi (`xbmc/xbmc`) or in any dependency (e.g. `inputstream.adaptive`, `inputstream.ffmpegdirect`, libraries):

- Do **not** implement a workaround in pvr.waipu.
- Fix it upstream instead: prepare a pull request for the affected project and follow that project's contribution guidelines.
- Explain the root cause and the proposed upstream fix to the user.

## Translations

- Only edit `pvr.waipu/resources/language/resource.language.en_gb/strings.po`.
- All other languages are managed via Weblate and must not be edited.

## Secrets and personal data

- Never commit or post (in code, PRs, issues or comments) credentials, access or refresh tokens, JWTs, device IDs, cookies, account data, or Kodi logs and API responses that contain them.
- New log output must not print secrets or personal data.
- Redact logs before sharing them.

## Before opening a pull request

All of the following must be true:

1. **It builds.** The addon compiles against Kodi as described in `README.md` and `.github/workflows/build.yml`.
2. **It is formatted.** All changed C/C++ files are formatted with `clang-format` using the repository's `.clang-format` (CI checks `src/`).
3. **Tests pass.** If the repository contains tests, all of them pass.
4. **The user has tested it at runtime.** The user must run the change in Kodi themselves and confirm that it works. Give the user concrete test steps. Do not open the pull request before the user has confirmed the runtime test.
