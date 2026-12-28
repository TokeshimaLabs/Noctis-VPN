use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const MAX_LOG_FILE_BYTES: u64 = 1024 * 1024; // 1 MB per file (2 files max: noctis.log + noctis.log.1)
const MAX_ROTATE_FAIL_BYTES: u64 = MAX_LOG_FILE_BYTES * 2;
const ROTATE_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const LOG_FILE_NAME: &str = "noctis.log";
const LOG_BACKUP_NAME: &str = "noctis.log.1";

struct DiskLogger {
    dir: PathBuf,
    max_bytes: u64,
    writer: Option<BufWriter<File>>,
    written_bytes: u64,
    last_flush: Instant,
    last_rotate_fail: Option<Instant>,
    disabled: bool,
}

impl DiskLogger {
    fn new(dir: PathBuf, max_bytes: u64) -> Self {
        Self {
            dir,
            max_bytes,
            writer: None,
            written_bytes: 0,
            last_flush: Instant::now(),
            last_rotate_fail: None,
            disabled: false,
        }
    }

    fn check_elevated_safety(&mut self) -> bool {
        if self.disabled {
            return false;
        }
        if crate::system::is_elevated()
            && crate::system::autostart::has_reparse_point_in_data_dir(&self.dir)
        {
            if let Some(mut w) = self.writer.take() {
                let _ = w.flush();
            }
            self.disabled = true;
            return false;
        }
        true
    }

    fn ensure_open(&mut self) -> std::io::Result<()> {
        if self.writer.is_some() {
            return Ok(());
        }
        if !self.check_elevated_safety() {
            return Ok(());
        }
        let active = self.dir.join(LOG_FILE_NAME);
        let file = open_log_file_checked(&self.dir, &active, true)?;
        self.written_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.writer = Some(BufWriter::new(file));
        self.last_flush = Instant::now();
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        if !self.check_elevated_safety() {
            return Ok(());
        }
        if self
            .last_rotate_fail
            .is_some_and(|t| t.elapsed() < ROTATE_RETRY_BACKOFF)
        {
            return Ok(());
        }
        if let Some(mut w) = self.writer.take() {
            let _ = w.flush();
        }
        let active = self.dir.join(LOG_FILE_NAME);
        let backup = self.dir.join(LOG_BACKUP_NAME);
        if active.exists() {
            if !self.check_elevated_safety() {
                return Ok(());
            }
            if fs::rename(&active, &backup).is_err() {
                // Back off on AV/sharing lock instead of retrying rename on every single log line.
                self.last_rotate_fail = Some(Instant::now());
            } else {
                self.last_rotate_fail = None;
            }
        }
        let file = open_log_file_checked(&self.dir, &active, true)?;
        self.written_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.writer = Some(BufWriter::new(file));
        self.last_flush = Instant::now();
        Ok(())
    }

    fn write_line(&mut self, ts: u64, level: &str, message: &str) -> std::io::Result<()> {
        // Never persist DEBUG lines to disk: avoids high-frequency pipe stalls during Debug bursts
        // and prevents visited domains from accumulating permanently in `noctis.log`.
        if level.eq_ignore_ascii_case("DEBUG") || self.disabled {
            return Ok(());
        }
        self.ensure_open()?;
        if self.disabled {
            return Ok(());
        }
        // Sanitize control characters (CRLF, ESC/ANSI sequences) to prevent log forging.
        let clean_level: String = level
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let clean_msg: String = message
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let formatted = format!("[{ts}] [{clean_level}] {clean_msg}\n");
        let line_len = formatted.len() as u64;
        if self.written_bytes.saturating_add(line_len) > self.max_bytes {
            self.rotate()?;
        }
        // Cap growth if rotation keeps failing (e.g. locked by AV) so noctis.log never grows unbounded.
        if self.written_bytes.saturating_add(line_len)
            > MAX_ROTATE_FAIL_BYTES.max(self.max_bytes * 2)
        {
            return Ok(());
        }
        if let Some(ref mut w) = self.writer {
            w.write_all(formatted.as_bytes())?;
            self.written_bytes = self.written_bytes.saturating_add(line_len);
            let urgent = level.eq_ignore_ascii_case("WARN")
                || level.eq_ignore_ascii_case("ERROR")
                || level.eq_ignore_ascii_case("PANIC");
            if urgent || self.last_flush.elapsed() >= FLUSH_INTERVAL {
                w.flush()?;
                self.last_flush = Instant::now();
            }
        }
        Ok(())
    }

    fn flush(&mut self) {
        if let Some(ref mut w) = self.writer {
            let _ = w.flush();
            self.last_flush = Instant::now();
        }
    }
}

static DISK_LOGGER: OnceLock<Mutex<DiskLogger>> = OnceLock::new();

/// Initializes persistent rotating disk logging inside `data_dir`.
pub fn init_disk_logger(data_dir: &Path) {
    let _ = fs::create_dir_all(data_dir);
    let _ = DISK_LOGGER.set(Mutex::new(DiskLogger::new(
        data_dir.to_path_buf(),
        MAX_LOG_FILE_BYTES,
    )));
}

/// Appends one already-redacted non-DEBUG log line to `<data_dir>/noctis.log`, using a persistent
/// `BufWriter` flushed on `WARN`/`ERROR`/`PANIC` or every 2 seconds and rotating at 1 MB.
pub fn append_log_line(ts: u64, level: &str, message: &str) {
    if level.eq_ignore_ascii_case("DEBUG") {
        return;
    }
    let Some(lock) = DISK_LOGGER.get() else {
        return;
    };
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let _ = guard.write_line(ts, level, message);
}

/// Flushes buffered disk log entries (called before reading diagnostics and on app exit).
pub fn flush_disk_logger() {
    if let Some(lock) = DISK_LOGGER.get() {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.flush();
    }
}

/// Opens a log file without following reparse points and verifies the opened handle stays under
/// `dir` when running elevated, closing symlink/junction TOCTOU on log write and diagnostics read.
fn open_log_file_checked(dir: &Path, path: &Path, append: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    if append {
        opts.create(true).append(true);
    } else {
        opts.read(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        if crate::system::is_elevated() {
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
    }
    let file = opts.open(path)?;
    if crate::system::is_elevated() {
        crate::system::verify_elevated_file_handle(&file, dir).map_err(std::io::Error::other)?;
    }
    Ok(file)
}

/// Writes a panic report synchronously to `<data_dir>/noctis.log` so crashes in background
/// threads leave a clear trace across restarts. Uses `try_lock` to avoid deadlocking if the panic
/// happened while `DISK_LOGGER` was already locked on the same thread.
pub fn log_panic(message: &str) {
    let Some(lock) = DISK_LOGGER.get() else {
        return;
    };
    let mut guard = match lock.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    let _ = guard.write_line(crate::system::now_unix_secs(), "PANIC", message);
}

fn read_logs_unlocked(data_dir: &Path) -> String {
    if crate::system::is_elevated()
        && crate::system::autostart::has_reparse_point_in_data_dir(data_dir)
    {
        return String::new();
    }
    let mut out = String::new();
    for name in [LOG_BACKUP_NAME, LOG_FILE_NAME] {
        let p = data_dir.join(name);
        if let Ok(f) = open_log_file_checked(data_dir, &p, false) {
            let mut buf = Vec::new();
            if f.take(MAX_LOG_FILE_BYTES + 4096)
                .read_to_end(&mut buf)
                .is_ok()
            {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&String::from_utf8_lossy(&buf));
            }
        }
    }
    out
}

/// Reads persisted rotating logs (`noctis.log.1` followed by `noctis.log`) for diagnostics export.
/// Holds `DISK_LOGGER` across flush+read so concurrent rotation cannot collide on Windows locks,
/// and refuses to read if elevated reparse-point safety tripped.
pub fn read_persisted_logs(data_dir: &Path) -> String {
    if crate::system::is_elevated()
        && crate::system::autostart::has_reparse_point_in_data_dir(data_dir)
    {
        return String::new();
    }
    if let Some(lock) = DISK_LOGGER.get() {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.disabled || !guard.check_elevated_safety() {
            return String::new();
        }
        guard.flush();
        return read_logs_unlocked(data_dir);
    }
    read_logs_unlocked(data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_disk_log_into_two_files_and_skips_debug_entries() {
        let dir = std::env::temp_dir().join(format!("noctis_logfile_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut logger = DiskLogger::new(dir.clone(), 1024);
        logger
            .write_line(1700000000, "DEBUG", "visited secret-domain.example.com")
            .unwrap();
        let payload = "A".repeat(400);
        for i in 0..6u64 {
            logger.write_line(1700000001 + i, "INFO", &payload).unwrap();
        }
        logger.flush();

        assert!(dir.join(LOG_FILE_NAME).exists());
        assert!(dir.join(LOG_BACKUP_NAME).exists());
        assert!(fs::metadata(dir.join(LOG_FILE_NAME)).unwrap().len() <= 1024);

        let combined = read_persisted_logs(&dir);
        assert!(combined.contains("1700000006"));
        assert!(!combined.contains("secret-domain.example.com"));

        let _ = fs::remove_dir_all(&dir);
    }
}
