# Pikacord: RUST

Independent Rust client mod stack for Discord's Phoenix native client, Android first.
Own code only; Sunbird and DiscordPhoenixPatcher are architectural references for ideas and behaviour (see `PROVENANCE.md`).

## What works today

`pikacord-cli patch` takes a Phoenix split set and produces a patched, installable set:

- `base.apk`: rewrites the `PhoenixLaunch` launcher preference lookups (`SharedPreferences.getString("launch_client", …)`) to the `"phoenix"` constant in place, keeping instruction counts, branch targets and try ranges valid; refreshes DEX SHA-1 and Adler-32.
- `config.<abi>.apk` (arm64-v8a, x86_64): points the Phoenix host library's `liblog.so` `DT_NEEDED` at `libpkc.so`, forces the host app-access experiment evaluator(s) to return `true`, and bundles `lib/<abi>/libpkc.so` stored uncompressed and 16 KiB aligned.
- `libpkc.so` (`pikacord-loader`): minimal Android `cdylib` with an `.init_array` constructor that logs `loader active pid=…` to logcat under tag `PikacordRust`.

Everything is built and tested in GitHub Actions (`.github/workflows/build.yml`) because the development host has no Rust/NDK/JDK toolchain:

1. `test` — `cargo test --workspace --all-targets` (ZIP/ELF/DEX/synthetic host ELF fixtures).
2. `android-loader` — cross-compiles `libpkc.so` for arm64-v8a, armeabi-v7a, x86_64, x86 with the NDK.
3. `patch-phoenix` — downloads the latest Phoenix alpha splits from the tracker, runs the patcher, verifies the byte-diff scope against the originals, zipaligns + signs the split set with a throwaway key, and uploads the artifact `pikacord-rust-phoenix-splits-arm64` for 7 days. Patched Discord APKs are never published as releases.

## Using the artifact (when you have a device)

The patched splits keep the `com.discord` package name, so uninstall any existing `com.discord` (official Discord or Pikacord RN) first. Then:

```sh
gh run download -R Kaiso-666/Pikacord-RUST -n pikacord-rust-phoenix-splits-arm64
adb install-multiple signed/base.apk signed/config.arm64_v8a.apk signed/config.xxhdpi.apk signed/config.en.apk
adb logcat -s PikacordRust
```

`PikacordRust: loader active pid=…` in logcat proves the loader hook ran.

## Roadmap

- Runtime hook layer (layout/JS bundle patching) and Pikacord settings entry.
- Theme engine (ClearVision / Vendetta / Bunny compatibility) and Translucent UI on Phoenix.
- In-app patcher inside Pikacord Manager so no desktop `adb` is needed.
