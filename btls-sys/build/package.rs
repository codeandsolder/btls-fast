//! An exported native package is the indivisible unit of native linkage and
//! Rust declarations. The consumer checks the ABI contract, not the producer's
//! toolchain installation or hashes of immutable files.
use serde_json::Value;
#[cfg(any(feature = "source-build", test))]
use serde_json::json;
use std::fs;
use std::io;
use std::path::Path;

pub const MANIFEST: &str = "btls-native.json";
pub const BINDINGS: &str = "bindings.rs";

#[cfg(any(feature = "source-build", test))]
pub fn write(
    root: &Path,
    contract: &Value,
    dynamic_runtime: Option<&str>,
    generator: &Value,
) -> io::Result<()> {
    let manifest = json!({
        "format": 1,
        "contract": contract,
        "dynamic_runtime": dynamic_runtime,
        "generator": generator,
    });
    fs::write(root.join(MANIFEST), serde_json::to_vec_pretty(&manifest)?)
}

/// A successfully opened package supplies the runtime selected by its producer.
pub fn install(root: &Path, out: &Path, expected: &Value) -> io::Result<Option<String>> {
    let invalid = |message: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {message}", root.display()),
        )
    };
    let manifest: Value = serde_json::from_slice(&fs::read(root.join(MANIFEST))?)?;
    if manifest.get("format").and_then(Value::as_u64) != Some(1) {
        return Err(invalid("unsupported BTLS native package format"));
    }
    if manifest.get("contract") != Some(expected) {
        return Err(invalid(&format!(
            "BTLS native package ABI mismatch: expected {expected}, found {}",
            manifest["contract"]
        )));
    }
    let runtime = match manifest.get("dynamic_runtime") {
        Some(Value::Null) => None,
        Some(Value::String(name)) if !name.is_empty() && !name.contains(['\n', '\r']) => {
            Some(name.clone())
        }
        _ => return Err(invalid("invalid packaged C++ runtime")),
    };
    let bindings = root.join(BINDINGS);
    if fs::metadata(&bindings)?.len() == 0 {
        return Err(invalid("empty packaged Rust bindings"));
    }
    fs::copy(bindings, out.join(BINDINGS))?;
    Ok(runtime)
}
