pub mod dex;
pub mod elf;
pub mod error;
pub mod host;
pub mod manifest;
pub mod zip;

pub use error::{Error, Result};

/// Name of the injected loader inside `lib/<abi>/`. Must be the same byte
/// length as the `DT_NEEDED` entry it replaces (`liblog.so`).
pub const LOADER_NAME: &str = "libpkc.so";
pub const REPLACED_NEEDED: &str = "liblog.so";
pub const HOST_LIB_NAMES: [&str; 2] = ["libapp.so", "liblibdiscord_wasm_host.so"];

#[derive(Debug, Clone, Default)]
pub struct BasePatchReport {
    pub dex_entries: Vec<String>,
    pub dex_sites: usize,
}

#[derive(Debug, Clone, Default)]
pub struct AbiPatchReport {
    pub host_entry: String,
    pub needed_rewrites: usize,
    pub loader_entry: String,
    pub experiments: Vec<String>,
    pub evaluators: usize,
}

#[derive(Debug, Clone, Default)]
pub struct InspectReport {
    pub package: Option<String>,
    pub entries: usize,
    pub dex_entries: Vec<String>,
    pub native_libs: Vec<String>,
    pub has_loader: bool,
}

impl std::fmt::Display for InspectReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "package: {}", self.package.as_deref().unwrap_or("<none>"))?;
        writeln!(f, "entries: {}", self.entries)?;
        writeln!(f, "dex: {}", self.dex_entries.len())?;
        for name in &self.dex_entries {
            writeln!(f, "  {name}")?;
        }
        writeln!(f, "native libs: {}", self.native_libs.len())?;
        for name in &self.native_libs {
            writeln!(f, "  {name}")?;
        }
        writeln!(f, "loader present: {}", self.has_loader)
    }
}

/// Maps a split suffix (`arm64_v8a`) or ABI directory name (`arm64-v8a`) to
/// the `lib/<abi>/` directory used inside the APK.
pub fn abi_directory(abi: &str) -> Result<&'static str> {
    match abi {
        "arm64_v8a" | "arm64-v8a" => Ok("arm64-v8a"),
        "armeabi_v7a" | "armeabi-v7a" => Ok("armeabi-v7a"),
        "x86_64" => Ok("x86_64"),
        "x86" => Ok("x86"),
        "riscv64" => Ok("riscv64"),
        other => Err(Error::Unsupported(format!("ABI {other:?}"))),
    }
}

pub fn inspect_apk(data: &[u8]) -> Result<InspectReport> {
    let archive = zip::ApkZip::read(data)?;
    let mut report = InspectReport {
        entries: archive.entries.len(),
        ..InspectReport::default()
    };
    if let Some(entry) = archive.get("AndroidManifest.xml") {
        if let Ok(bytes) = entry.read_all() {
            report.package = manifest::manifest_package(&bytes).ok().flatten();
        }
    }
    for entry in &archive.entries {
        if entry.name.ends_with(".dex") {
            report.dex_entries.push(entry.name.clone());
        }
        if entry.name.starts_with("lib/") && entry.name.ends_with(".so") {
            if entry.name.ends_with(&format!("/{LOADER_NAME}")) {
                report.has_loader = true;
            }
            report.native_libs.push(entry.name.clone());
        }
    }
    Ok(report)
}

/// Patches the base split: rewrites the `PhoenixLaunch` launcher preference
/// call sites in every dex that carries them and refreshes the DEX integrity
/// header. Returns the rewritten APK and what was changed.
pub fn patch_base_apk(data: &[u8]) -> Result<(Vec<u8>, BasePatchReport)> {
    let mut archive = zip::ApkZip::read(data)?;
    let mut report = BasePatchReport::default();
    let names: Vec<String> = archive
        .entries
        .iter()
        .filter(|entry| entry.name.ends_with(".dex"))
        .map(|entry| entry.name.clone())
        .collect();
    for name in names {
        let Some(entry) = archive.get(&name) else { continue };
        let compressed = entry.method == 8;
        let mut bytes = entry.read_all()?;
        if !bytes.starts_with(b"dex\n") {
            continue;
        }
        let sites = dex::patch_launch_preference(&mut bytes)?;
        if sites == 0 {
            continue;
        }
        if let Some(entry) = archive.get_mut(&name) {
            entry.set_bytes(&bytes, compressed);
        }
        report.dex_entries.push(name);
        report.dex_sites += sites;
    }
    if report.dex_sites == 0 {
        return Err(Error::NotFound(
            "PhoenixLaunch launcher preference call in base APK dex files".into(),
        ));
    }
    Ok((archive.write()?, report))
}

/// Patches an ABI config split: points the Phoenix host library's `liblog.so`
/// dependency at the bundled loader and adds `lib/<abi>/libpkc.so` stored
/// uncompressed with 16 KiB alignment. Returns the rewritten split and what
/// was changed.
pub fn patch_abi_split(data: &[u8], abi: &str, loader: &[u8]) -> Result<(Vec<u8>, AbiPatchReport)> {
    let abi_dir = abi_directory(abi)?;
    let mut archive = zip::ApkZip::read(data)?;
    let prefix = format!("lib/{abi_dir}/");
    let loader_entry = format!("{prefix}{LOADER_NAME}");
    let is_preferred = |name: &str| {
        HOST_LIB_NAMES
            .iter()
            .any(|host| format!("{prefix}{host}").as_str() == name)
    };
    let mut candidates: Vec<String> = archive
        .entries
        .iter()
        .filter(|entry| {
            entry.name.starts_with(&prefix)
                && entry.name.ends_with(".so")
                && entry.name != loader_entry
        })
        .map(|entry| entry.name.clone())
        .collect();
    candidates.sort_by_key(|name| u8::from(!is_preferred(name)));
    let mut chosen: Option<(String, usize, host::HostPatchReport)> = None;
    for name in candidates {
        let Some(entry) = archive.get(&name) else { continue };
        let compressed = entry.method == 8;
        let mut bytes = entry.read_all()?;
        if elf::header(&bytes).is_err() {
            continue;
        }
        match elf::rewrite_needed(&mut bytes, REPLACED_NEEDED, LOADER_NAME) {
            Ok(count) => {
                let gate = host::patch_experiment_gate(&mut bytes, abi_dir)?;
                if let Some(entry) = archive.get_mut(&name) {
                    entry.set_bytes(&bytes, compressed);
                }
                chosen = Some((name, count, gate));
                break;
            }
            Err(Error::NotFound(_)) => continue,
            Err(other) => return Err(other),
        }
    }
    let (host_entry, needed_rewrites, gate) = chosen.ok_or_else(|| {
        Error::NotFound(format!(
            "ELF in {prefix} needing {REPLACED_NEEDED} for the loader hook"
        ))
    })?;
    if loader.is_empty() {
        return Err(Error::Format("loader library is empty".into()));
    }
    archive.upsert(&loader_entry, loader, false);
    Ok((
        archive.write()?,
        AbiPatchReport {
            host_entry,
            needed_rewrites,
            loader_entry,
            experiments: gate.experiments_found,
            evaluators: gate.evaluators.len(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_names_normalize() {
        assert_eq!(abi_directory("arm64_v8a").unwrap(), "arm64-v8a");
        assert_eq!(abi_directory("arm64-v8a").unwrap(), "arm64-v8a");
        assert_eq!(abi_directory("armeabi_v7a").unwrap(), "armeabi-v7a");
        assert_eq!(abi_directory("x86_64").unwrap(), "x86_64");
        assert!(abi_directory("mips").is_err());
    }
}
