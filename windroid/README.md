# WinDroid

This directory holds the parts of [WinDroid](https://github.com/WindySha/WinDroid) by WindySha that
winGSI runs Windows 10 Mobile on. WinDroid's kernel is a modified version of
[PocketNT](https://github.com/everettjf/PocketNT) for one Windows: 10 Mobile, build 10.0.15254, for
ARM64. It cannot run Windows 11, and the one in [`pocketnt/`](../pocketnt) cannot run this.
It is GPL-3.0, see [`LICENSE`](LICENSE); [`THIRD-PARTY.md`](THIRD-PARTY.md) lists the code of others.

## Where it comes from

- Upstream: https://github.com/WindySha/WinDroid
- Commit: `6d3cf469dfa3d4a08d39155e03884c5de5085da1` (0.7.8)

## What was imported, unchanged

- `kernel/`: the kernel and its drivers, without its tests
- `crates/w10m-pack/`: what unpacks a `windows.w10p`, without its tests, and
  `crates/w10m-image/src/regf.rs`, which it is built with
- `LICENSE`, `licenses/`, `THIRD-PARTY.md`

## What was left out

- The Android app: `display/`, `recovery/` and `rootdir/` do its work here.
- The programs that run inside Windows (`apps/`, `app/overlay/`). A `windows.w10p` has them already,
  they cannot be built without Windows' own packages, and one file of the overlay
  (`VideoSinkOTA.dll`) is Microsoft's.
- Downloading `windows.w10p`. It is Microsoft's software, and unlike Windows 11 it does not come from
  Microsoft's own server. You bring the file yourself: WinDroid's
  [docs/windows-image.md](https://github.com/WindySha/WinDroid/blob/main/docs/windows-image.md)
  says how one is made.

## How to update

Copy the new upstream files over the ones above, put the commit in here, and build again with
`prebuilt/build.sh`. Keep changes out of here where possible, and list any here with the reason.
