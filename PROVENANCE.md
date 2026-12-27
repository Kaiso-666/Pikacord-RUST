# Provenance

Pikacord: RUST is an independent implementation written from scratch in Rust.

External projects consulted for architecture, wire formats and observed behaviour only:

- **Sunbird** (https://github.com/sunbird-tools/sunbird, EUPL-1.2): Android split patching flow, loader-injection idea (`DT_NEEDED` swap on the Phoenix host library), Phoenix host/DEX patching concepts, theme slot model.
- **Discord Phoenix Patcher** (https://github.com/Vendicated/DiscordPhoenixPatcher): public demonstration that Phoenix Android builds can be downloaded from the tracker, repackaged, patched and re-signed; experiment names and the launcher preference key/value are observable facts of Phoenix builds, not creative code.
- **Valenced** / **ClearVision**: theme format conventions for the theme pipeline (later phase).

No source code, comments, identifiers, test code or assets from those projects are copied into this repository. File formats (ZIP, ELF, DEX, Android binary XML/ARSC) follow public specifications. Pikacord's own code is BSD-3-Clause (see `LICENSE`).

Anyone reusing this repository should still get their own legal review of the EUPL/BSD boundary before redistribution.
