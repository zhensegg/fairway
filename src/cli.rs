//! Shared entry point for both engines. Only the serve command starts a runtime.

use crate::config::Config;

pub fn startup(binary: &str) -> Result<Option<(String, Config)>, String> {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "expected a UTF-8 argument"))
        .collect::<Result<Vec<_>, _>>()?;
    let usage = format!("Usage: {binary} [config.toml]\n       {binary} check [config.toml]");
    let (check, path) = match args.as_slice() {
        [] => (false, "config.toml"),
        [arg] if arg == "--version" || arg == "-V" => {
            println!("{binary} {}", env!("CARGO_PKG_VERSION"));
            return Ok(None);
        }
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{usage}\n\ncheck validates the configuration without starting the proxy.");
            return Ok(None);
        }
        [arg] if arg == "check" => (true, "config.toml"),
        [cmd, file] if cmd == "check" && !file.starts_with('-') => (true, file.as_str()),
        [file] if !file.starts_with('-') => (false, file.as_str()),
        _ => return Err(usage),
    };

    let config = Config::load(path).map_err(|e| format!("{path}: {e}"))?;
    if check {
        println!("{binary}: {path}: configuration OK");
        return Ok(None);
    }
    Ok(Some((path.to_owned(), config)))
}
