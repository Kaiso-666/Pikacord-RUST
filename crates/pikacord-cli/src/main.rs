use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use pikacord_apk as apk;

const USAGE: &str = "\
pikacord-cli — Pikacord: RUST Phoenix split patcher

USAGE:
  pikacord-cli inspect <apk>
  pikacord-cli diag-host <libapp.so> [--abi arm64-v8a]
  pikacord-cli patch --base <base.apk> --abi-split <config.abi.apk> \
                     --loader <libpkc.so> --out-dir <dir> [--abi <arm64_v8a|...>]
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("inspect") => cmd_inspect(&args[1..]),
        Some("diag-host") => cmd_diag_host(&args[1..]),
        Some("patch") => cmd_patch(&args[1..]),
        Some("--help" | "-h" | "help") | None => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(other) => Err(format!("unknown command {other:?}\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("inspect needs an APK path")?;
    let data = fs::read(path).map_err(|err| format!("{path}: {err}"))?;
    let report = apk::inspect_apk(&data).map_err(|err| err.to_string())?;
    print!("{report}");
    Ok(())
}

fn cmd_diag_host(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("diag-host needs a native library path")?;
    let abi = flag(args, "--abi")?.unwrap_or_else(|| "arm64-v8a".to_owned());
    let data = fs::read(path).map_err(|err| format!("{path}: {err}"))?;
    let text = apk::host::diagnose(&data, &abi).map_err(|err| err.to_string())?;
    print!("{text}");
    Ok(())
}

fn flag(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut found = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            let value = args
                .get(index + 1)
                .ok_or_else(|| format!("{name} needs a value"))?;
            if found.is_some() {
                return Err(format!("{name} given twice"));
            }
            found = Some(value.clone());
            index += 2;
        } else {
            index += 1;
        }
    }
    Ok(found)
}

fn required(args: &[String], name: &str) -> Result<String, String> {
    flag(args, name)?.ok_or_else(|| format!("missing required {name}"))
}

fn cmd_patch(args: &[String]) -> Result<(), String> {
    let base_path = PathBuf::from(required(args, "--base")?);
    let abi_path = PathBuf::from(required(args, "--abi-split")?);
    let loader_path = PathBuf::from(required(args, "--loader")?);
    let out_dir = PathBuf::from(required(args, "--out-dir")?);
    let abi = match flag(args, "--abi")? {
        Some(value) => value,
        None => abi_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.strip_prefix("config."))
            .unwrap_or("arm64_v8a")
            .to_owned(),
    };
    let base_name = base_path
        .file_name()
        .ok_or("invalid --base path")?
        .to_os_string();
    let abi_name = abi_path
        .file_name()
        .ok_or("invalid --abi-split path")?
        .to_os_string();
    let base_out = out_dir.join(&base_name);
    let abi_out = out_dir.join(&abi_name);
    if base_out == base_path || abi_out == abi_path {
        return Err("--out-dir must differ from the input directory".into());
    }
    fs::create_dir_all(&out_dir).map_err(|err| format!("{}: {err}", out_dir.display()))?;

    let base_data = fs::read(&base_path).map_err(|err| format!("{}: {err}", base_path.display()))?;
    let (patched_base, base_report) = apk::patch_base_apk(&base_data).map_err(|err| err.to_string())?;
    fs::write(&base_out, &patched_base).map_err(|err| format!("{}: {err}", base_out.display()))?;
    println!(
        "base: {} dex entries, {} call sites -> {}",
        base_report.dex_entries.join(","),
        base_report.dex_sites,
        base_out.display()
    );

    let abi_data = fs::read(&abi_path).map_err(|err| format!("{}: {err}", abi_path.display()))?;
    let loader = fs::read(&loader_path).map_err(|err| format!("{}: {err}", loader_path.display()))?;
    let (patched_abi, abi_report) =
        apk::patch_abi_split(&abi_data, &abi, &loader).map_err(|err| err.to_string())?;
    fs::write(&abi_out, &patched_abi).map_err(|err| format!("{}: {err}", abi_out.display()))?;
    println!(
        "abi: host={} needed={} loader={} experiments=[{}] evaluators={} -> {}",
        abi_report.host_entry,
        abi_report.needed_rewrites,
        abi_report.loader_entry,
        abi_report.experiments.join(","),
        abi_report.evaluators,
        abi_out.display()
    );

    for path in [&base_out, &abi_out] {
        let written = fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?;
        let report = apk::inspect_apk(&written).map_err(|err| err.to_string())?;
        println!("verified {} package={}", path.display(), report.package.as_deref().unwrap_or("<none>"));
    }
    Ok(())
}
