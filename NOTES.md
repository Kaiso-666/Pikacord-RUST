# NOTES — Pikacord: RUST

## GOAL
Independent Rust mod stack for Discord's Phoenix native client (Android first), built and tested only in GitHub Actions.
NEXT: get CI green (unit tests, NDK loader cross-build, real Phoenix split patch + sign); then add host experiment gate patch.

## State (2026-12-27, end of session)
- CI GREEN on Phoenix alpha 361207: base.apk patched in classes3.dex (3 `launch_client` call sites), config.arm64_v8a.apk patched in `lib/arm64-v8a/libapp.so` (`liblog.so` -> `libpkc.so`, 1 experiment-gate evaluator forced to return true; experiments present: `2026-11-phoenix-app-access`, `2026-12-phoenix-app-access-desktop`), `libpkc.so` injected stored + 16 KiB aligned, splits zipaligned + apksigner v1/v2/v3 verified, artifact `pikacord-rust-phoenix-splits-arm64` (7-day retention) holds bare `base.apk` + `config.arm64_v8a.apk` (ONLY those two; the workflow's `PHOENIX_SPLITS` downloads config.xxhdpi/config.en but does NOT patch or upload them).
- Artifact now holds a complete arm64/xxhdpi/en split set signed with one throwaway key: `base.apk`, `config.arm64_v8a.apk` (patched), `config.xxhdpi.apk`, `config.en.apk` (unmodified), `build-info.txt`. Install: uninstall existing `com.discord` first, then `adb install-multiple` all four (`gh run download -R Kaiso-666/Pikacord-RUST -n pikacord-rust-phoenix-splits-arm64`).
- Not yet verified on a real device (no adb/Phoenix on Termux host): whether the patched set installs, launches past the account gate, and logs `PikacordRust: loader active pid=…` (logcat tag `PikacordRust`). That is the next thing to test when the operator is back.
- Workflow dispatch input `phoenix_version` pins a versionCode; default resolves the latest alpha via `tracker/index`.
- Diff verification in CI: base changes only `classes3.dex` (header + 3 clusters ≤ 8 bytes), abi changes only `lib/arm64-v8a/libapp.so` (3 bytes in `liblog.so`→`libpkc.so` + 8-byte evaluator entry) and adds `libpkc.so`.

## Earlier state (2026-12-27)
- Repo: https://github.com/Kaiso-666/Pikacord-RUST (public, main). Local: `~/Pikacord-RUST`.
- Workspace: `pikacord-apk` (zip rewrite, ELF `DT_NEEDED` rewrite, DEX launcher preference patch, binary manifest edit, resources.arsc package rename), `pikacord-loader` (Android `cdylib` `libpkc.so`, `.init_array` constructor logging to logcat tag `PikacordRust`), `pikacord-cli` (`inspect`, `patch`).
- CI `.github/workflows/build.yml`: test → android-loader (NDK, arm64-v8a / armeabi-v7a / x86_64 / x86) → patch-phoenix (downloads splits from tracker, patches base + config.arm64_v8a, aligns + signs with throwaway key, uploads 3-day artifact `pikacord-rust-phoenix-splits-arm64`).
- Host device has no Phoenix/Sunbird installed; Termux has no Rust/JDK/NDK/adb, so nothing can be compiled or installed locally.

## Design decisions
- Loader hook = rename `DT_NEEDED` `liblog.so` → `libpkc.so` (same 9-byte length) in the Phoenix host lib inside the ABI split; bundle `lib/<abi>/libpkc.so` stored uncompressed, 16 KiB aligned.
- Launcher patch = find `PhoenixLaunch` (`Lcom/discord/phoenix_launch/PhoenixLaunch;`) code item, locate `SharedPreferences->getString("launch_client", ...)` and replace the invoke + `move-result-object vR` (4 units) with `const-string vR, "phoenix"` + 2 nops; instruction count unchanged so branch/try ranges stay valid. Refresh DEX SHA-1 + Adler-32. (Independent approach; simpler and sturdier than instruction reshuffling.)
- Phase 1 keeps splits separate (base + config.arm64_v8a + density + language) with package `com.discord`; install via `adb install-multiple` / session installer on a device without official Discord. No single-APK merge yet (needs resources.arsc merge).
- Phase 2 (pending): patch Phoenix host experiment gate (`*-phoenix-app-access` experiment evaluators → return true) in `libapp.so` / `liblibdiscord_wasm_host.so` so the account access gate opens without waiting on server experiments.
- Signed split artifacts are CI artifacts only (3-day retention), never Releases; no Discord APK hosting.

## Provenance
- Sunbird (EUPL-1.2) and Vendicated/DiscordPhoenixPatcher (no license) were read as architectural/behavioural references only; all Rust code here is independently written. No source, comments, identifiers, tests or assets copied.

## Gotchas
- `tracker.vendetta.rocks/tracker/download/<version>/<split>` returns 405 on HEAD, 200 on GET; direct `base` download is ~72 MB; slow from mobile network (stalled at 16 MB locally), fine on GitHub runners.
- Tracker latest: `GET /tracker/index` → `{"latest":{"alpha":361207,...}}`.
- Android libs in Phoenix may use APS2 packed relocations (for the future host patch).
- `#[unsafe(link_section = ".init_array")]` needs Rust ≥ 1.82 (CI uses stable).
