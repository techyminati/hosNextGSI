# PocketNT

This directory holds [PocketNT](https://github.com/everettjf/PocketNT), a user-mode NT kernel
that winGSI runs Windows 11 ARM64 on. It is GPL-3.0, see [`LICENSE`](LICENSE).

## Where it comes from

- Upstream: https://github.com/everettjf/PocketNT
- Commit: `419d72396e590a87f8b17174819b08229bfbbc85`

## What was imported

- `kernel/`: the NT kernel
- `driver/`: the driver layer
- `shell/`: the shell
- `setup/`: setup
- `scripts/`: build scripts
- `LICENSE`

## What was left out

The Android app, the project website, and the tests. None of them is needed to build the image.

## How to update

Copy the new upstream tree over the directories above, at a new commit. Put the commit hash in
the section above, and build again with `prebuilt/build.sh`.

Keep changes out of here where possible. Put winGSI's own code in the other directories of this
tree, and change PocketNT only when there is no other way. Each change to PocketNT should be
listed here, with the reason.
