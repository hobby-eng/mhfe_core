//! Rechecks the dependency archives and the profile WASM artifact for AUD-014.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};
use toml::Value;
use wasmparser::{Encoding, Parser, Payload};

const LOCKS: [&str; 3] = ["Cargo.lock", "fuzz/Cargo.lock", "wasm/Cargo.lock"];
const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const LOCKED_CRATES: [&str; 2] = ["secret-protection-core", "reed-solomon-core"];

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [action, revision, cache] if action == "locks" => {
            let revision = revision.to_str().ok_or("revision must be UTF-8")?;
            if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("supply a full Git SHA".into());
            }
            let indexes = fs::read_dir(cache)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()?;
            for lock in LOCKS {
                let snapshot = Command::new("git")
                    .args(["show", &format!("{revision}:{lock}")])
                    .output()?;
                if !snapshot.status.success() {
                    return Err(format!("git show failed for {revision}:{lock}").into());
                }
                let text = std::str::from_utf8(&snapshot.stdout)?;
                check_lock(lock, text, &indexes)?;
            }
        }
        [action, module] if action == "wasm" => check_wasm(Path::new(module), None)?,
        [action, module, wasmtime] if action == "wasm" => {
            check_wasm(Path::new(module), Some(Path::new(wasmtime)))?;
        }
        _ => {
            return Err("usage: locks <commit> <registry-cache> | wasm <module> [wasmtime]".into());
        }
    }
    Ok(())
}

fn field<'a>(package: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
    package
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("package entry is missing {key}").into())
}

fn check_lock(lock: &str, text: &str, indexes: &[PathBuf]) -> Result<(), Box<dyn Error>> {
    let document: Value = toml::from_str(text)?;
    let packages = document
        .get("package")
        .and_then(Value::as_array)
        .ok_or("missing package list")?;
    let mut registry_count = 0;
    for package in packages {
        let name = field(package, "name")?;
        let Some(source) = package.get("source") else {
            if package.get("checksum").is_some() {
                return Err(format!("{lock}: unexpected checksum for local package {name}").into());
            }
            continue;
        };
        if source.as_str() != Some(REGISTRY) {
            return Err(format!("{lock}: unexpected source for {name}").into());
        }
        let version = field(package, "version")?;
        let archive = format!("{name}-{version}.crate");
        if Path::new(&archive).file_name() != Some(archive.as_ref()) {
            return Err(format!("{lock}: invalid archive filename {archive:?}").into());
        }
        let expected = field(package, "checksum")?;
        let path = indexes
            .iter()
            .map(|index| index.join(&archive))
            .find(|path| path.is_file())
            .ok_or_else(|| format!("{lock}: {archive} is absent from the cache"))?;
        let actual = hex_digest(&fs::read(path)?);
        if actual != expected {
            return Err(format!("{lock}: checksum mismatch for {archive}").into());
        }
        registry_count += 1;
        if LOCKED_CRATES.contains(&name) {
            println!("{lock}: {name}-{version} {actual}");
        }
    }
    println!(
        "{lock}: {registry_count}/{} registry archives verified",
        packages.len()
    );
    Ok(())
}

fn check_wasm(path: &Path, wasmtime: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let module = fs::read(path)?;
    for payload in Parser::new(0).parse_all(&module) {
        match payload? {
            Payload::Version { encoding, .. } if encoding != Encoding::Module => {
                return Err("expected a core WebAssembly module".into());
            }
            Payload::ImportSection(imports) if imports.count() != 0 => {
                return Err("profile module imports host objects".into());
            }
            _ => {}
        }
    }
    println!(
        "profile module has zero imports, SHA-256 {}",
        hex_digest(&module)
    );
    if let Some(wasmtime) = wasmtime {
        let result = Command::new(wasmtime)
            .args(["run", "--invoke", "checks"])
            .arg(path)
            .output()?;
        if !result.status.success() || std::str::from_utf8(&result.stdout)?.trim() != "28" {
            return Err(format!(
                "expected 28 profile checks, got status {} and stdout {:?}",
                result.status,
                String::from_utf8_lossy(&result.stdout)
            )
            .into());
        }
        println!("28 profile checks passed under Wasmtime");
    }
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
