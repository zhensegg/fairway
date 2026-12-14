//! Configuration recovery. Keep the exact bytes that produced the active snapshot.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::Config;
use crate::core::{build_snapshot, Snapshot};

#[derive(Clone)]
pub struct Store {
    pub primary: PathBuf,
    backup: PathBuf,
}

pub struct Boot {
    pub control: Option<crate::management::Control>,
    pub store: Store,
    pub config: Config,
    pub workers: usize,
    pub snapshot: Snapshot,
    // None on recovery: never promote a broken primary or rewrite the backup.
    pub pending: Option<String>,
}

impl Store {
    pub fn new(path: &str) -> Result<Self, String> {
        let primary = PathBuf::from(path);
        let mut name = primary
            .file_name()
            .ok_or("expected a configuration file")?
            .to_owned();
        name.push(".last-good");
        let backup = match std::env::var_os("FAIRWAY_STATE_DIR") {
            Some(dir) => PathBuf::from(dir).join(name),
            None => primary.with_file_name(name),
        };
        Ok(Self { primary, backup })
    }

    pub fn read(path: &Path) -> Result<(Config, String), String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let cfg = Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((cfg, text))
    }

    /// Prepare all configuration-dependent resources before opening listeners.
    /// Port conflicts are operational errors, not a reason to switch addresses.
    pub fn boot(self, worker_override: Option<usize>, supports_h3: bool) -> Result<Boot, String> {
        let prepare = |path: &Path| {
            let (mut cfg, bytes) = Self::read(path)?;
            let control = if cfg.management.is_some() {
                let mut journal = self.backup.as_os_str().to_owned();
                journal.push(".managed.json");
                Some(crate::management::Control::open(
                    &mut cfg,
                    PathBuf::from(journal),
                )?)
            } else {
                None
            };
            let workers = worker_override.unwrap_or_else(|| {
                if cfg.global.workers > 0 {
                    cfg.global.workers
                } else {
                    std::thread::available_parallelism().map_or(4, usize::from)
                }
            });
            if !(1..=1024).contains(&workers) {
                return Err("workers must be between 1 and 1024".into());
            }
            let tls = cfg.acme.as_ref().map(crate::acme::frontend).transpose()?;
            let extra = usize::from(supports_h3 && cfg.listeners.http.http3);
            let snapshot = build_snapshot(&cfg, workers, extra, tls)?;
            Ok::<_, String>((cfg, bytes, workers, snapshot, control))
        };

        let (config, pending, workers, snapshot, control) = match prepare(&self.primary) {
            Ok((cfg, bytes, workers, snapshot, control)) => {
                (cfg, Some(bytes), workers, snapshot, control)
            }
            Err(primary) => {
                let (cfg, _, workers, snapshot, control) =
                    prepare(&self.backup).map_err(|backup| {
                        format!("startup failed: {primary}; recovery failed: {backup}")
                    })?;
                eprintln!(
                    "[fairway] {primary}; using last-good configuration from {}",
                    self.backup.display()
                );
                (cfg, None, workers, snapshot, control)
            }
        };
        Ok(Boot {
            control,
            store: self,
            config,
            workers,
            snapshot,
            pending,
        })
    }

    pub fn save(&self, bytes: &str) -> Result<(), String> {
        atomic_write(&self.backup, bytes.as_bytes())
            .map_err(|e| format!("cannot persist {}: {e}", self.backup.display()))
    }
}

/// Atomically replace one private state file, including its permissions.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // A killed container may leave a temporary file and restart with the same PID.
    let (tmp, mut file) = loop {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = PathBuf::from(name);
        match options.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    // Rename already committed. Keep memory in sync even if directory fsync fails.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if let Err(e) = fs::File::open(dir).and_then(|d| d.sync_all()) {
            eprintln!("[fairway] backup directory sync failed: {e}");
        }
    }
    Ok(())
}
