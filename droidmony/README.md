# Droidmony

This directory is Droidmony's userland, copied from the upstream project so that the HosNextGSI
image can build its runtime, drivers and security chip. The upstream project is
https://github.com/NarYuki/Droidmony, and the copy is from its tag `v0.2.0`, commit
`0cf79837cbbf22e7ff7d093abc5422316e1a81e4`.

Droidmony is licensed under the GNU Affero General Public License v3.0 only (SPDX
`AGPL-3.0-only`). [`LICENSE`](LICENSE) is its text, and [`THIRD_PARTY.md`](THIRD_PARTY.md) lists
the work of others that it contains, each with its own licence. Files here keep their headers.

## What was imported

- `runtime/`, `drivers/`, `native/`, `protocol/`, `overlay/`, `chip/`, `tools/` and `tests/`.
- `build.sh`, `LICENSE` and `THIRD_PARTY.md`.
- `docs/`: `building.md` and `how-it-works.md`.
- `app/src/main/assets/licenses/`: the licence texts that the upstream app shows. Nothing else
  of `app/`.

## What was left out

- The Android app under `app/` (the Kotlin and Java code that shows the screens and runs the
  containers), `shared/` and the Gradle files.

The logic of that app is ported natively into HosNextGSI instead: its setup and recovery steps
are in `recovery/setup`, its guest handling is in `guest`, and its screen and input are in
`display`. The app's code is not built here.

## How to update

1. Check out the new upstream tag in a separate clone. Do not edit this copy by hand.
2. Copy the imported paths listed above over this directory, the same set and no more.
3. Keep `LICENSE` and `THIRD_PARTY.md` in step with the upstream ones.
4. Write the new tag and commit at the top of this file.
5. Build the runtime and drivers as described in `docs/building.md`, then build the image.

`prebuilt/` is not copied from here. It comes from release 0.2.0 of the upstream project: run
`prebuilt/fetch.sh` to get `prebuilt/msh` and `prebuilt/msh.bin`. Those are AGPL-3.0 as well,
and fetching a newer release means updating this file too.
