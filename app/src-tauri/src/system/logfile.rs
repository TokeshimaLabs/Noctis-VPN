use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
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
    last_open_fail: Option<Instant>,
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
            last_open_fail: None,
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

    fn ensure_open(&mut self, is_panic: bool) -> std::io::Result<()> {
        if self.writer.is_some() {
            return Ok(());
        }
        if !is_panic
            && self
                .last_open_fail
                .is_some_and(|t| t.elapsed() < ROTATE_RETRY_BACKOFF)
        {
            return Ok(());
        }
        if !self.check_elevated_safety() {
            return Ok(());
        }
        let active = self.dir.join(LOG_FILE_NAME);
        let file = match open_log_file_checked(&self.dir, &active, true) {
            Ok(f) => {
                self.last_open_fail = None;
                f
            }
            Err(err) => {
                self.last_open_fail = Some(Instant::now());
                return Err(err);
            }
        };
        self.written_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.writer = Some(BufWriter::new(file));
        self.last_flush = Instant::now();
        Ok(())
    }

    fn rotate(&mut self, bypass_backoff: bool) -> std::io::Result<()> {
        if !bypass_backoff
            && (self
                .last_rotate_fail
                .is_some_and(|t| t.elapsed() < ROTATE_RETRY_BACKOFF)
                || self
                    .last_open_fail
                    .is_some_and(|t| t.elapsed() < ROTATE_RETRY_BACKOFF))
        {
            return Ok(());
        }
        if !self.check_elevated_safety() {
            return Ok(());
        }
        if let Some(mut w) = self.writer.take() {
            let _ = w.flush();
        }
        let active = self.dir.join(LOG_FILE_NAME);
        let backup = self.dir.join(LOG_BACKUP_NAME);
        if active.exists() {
            if fs::rename(&active, &backup).is_err() {
                // Back off on AV/sharing lock instead of retrying rename on every single log line.
                self.last_rotate_fail = Some(Instant::now());
            } else {
                self.last_rotate_fail = None;
                // Reset counter immediately after successful rename so a subsequent open failure
                // doesn't re-enter `rotate()` on every log line during backoff.
                self.written_bytes = 0;
            }
        }
        let file = match open_log_file_checked(&self.dir, &active, true) {
            Ok(f) => {
                self.last_open_fail = None;
                f
            }
            Err(err) => {
                self.last_open_fail = Some(Instant::now());
                return Err(err);
            }
        };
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
        let is_panic = level.eq_ignore_ascii_case("PANIC");
        self.ensure_open(is_panic)?;
        if self.disabled {
            return Ok(());
        }
        let hard_cap = MAX_ROTATE_FAIL_BYTES.max(self.max_bytes * 2);
        let in_backoff = self
            .last_rotate_fail
            .is_some_and(|t| t.elapsed() < ROTATE_RETRY_BACKOFF);
        if !is_panic && in_backoff && self.written_bytes >= hard_cap {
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
            self.rotate(is_panic)?;
        }
        // Cap growth if rotation keeps failing (e.g. locked by AV); allow a small extra budget for
        // PANIC reports so crashes are captured without growing `noctis.log` unboundedly.
        let effective_cap = if is_panic {
            hard_cap.saturating_add(256 * 1024)
        } else {
            hard_cap
        };
        if self.written_bytes.saturating_add(line_len) > effective_cap {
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
/// threads leave a clear trace across restarts. Uses a thread-local reentrancy guard plus a
/// bounded `try_lock` retry loop so concurrent panics aren't dropped while preventing deadlocks.
pub fn log_panic(message: &str) {
    thread_local! {
        static IN_PANIC_LOG: Cell<bool> = const { Cell::new(false) };
    }
    if IN_PANIC_LOG.with(|flag| flag.replace(true)) {
        return;
    }
    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            IN_PANIC_LOG.with(|flag| flag.set(false));
        }
    }
    let _reset = ResetGuard;

    let Some(lock) = DISK_LOGGER.get() else {
        return;
    };
    for attempt in 0..20 {
        match lock.try_lock() {
            Ok(mut guard) => {
                let _ = guard.write_line(crate::system::now_unix_secs(), "PANIC", message);
                return;
            }
            Err(std::sync::TryLockError::Poisoned(e)) => {
                let mut guard = e.into_inner();
                let _ = guard.write_line(crate::system::now_unix_secs(), "PANIC", message);
                return;
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                if attempt < 19 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

fn read_logs_unlocked(data_dir: &Path, skip_elevated_check: bool) -> String {
    if !skip_elevated_check
        && crate::system::is_elevated()
        && crate::system::autostart::has_reparse_point_in_data_dir(data_dir)
    {
        return String::new();
    }
    let mut out = String::new();
    for name in [LOG_BACKUP_NAME, LOG_FILE_NAME] {
        let p = data_dir.join(name);
        if let Ok(mut f) = open_log_file_checked(data_dir, &p, false) {
            let mut seeked = false;
            if let Ok(meta) = f.metadata() {
                if meta.len() > MAX_LOG_FILE_BYTES {
                    let start = meta.len() - MAX_LOG_FILE_BYTES;
                    if f.seek(SeekFrom::Start(start)).is_ok() {
                        seeked = true;
                    }
                }
            }
            let mut buf = Vec::new();
            if f.take(MAX_LOG_FILE_BYTES + 4096)
                .read_to_end(&mut buf)
                .is_ok()
            {
                let slice = if seeked {
                    buf.iter()
                        .position(|&b| b == b'\n')
                        .map(|idx| &buf[idx + 1..])
                        .unwrap_or(buf.as_slice())
                } else {
                    buf.as_slice()
                };
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&String::from_utf8_lossy(slice));
            }
        }
    }
    out
}

/// Reads persisted rotating logs (`noctis.log.1` followed by `noctis.log`) for diagnostics export.
/// Holds `DISK_LOGGER` across flush+read so concurrent rotation cannot collide on Windows locks,
/// and refuses to read if elevated reparse-point safety tripped.
pub fn read_persisted_logs(data_dir: &Path) -> String {
    if let Some(lock) = DISK_LOGGER.get() {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.disabled || !guard.check_elevated_safety() {
            return String::new();
        }
        guard.flush();
        return read_logs_unlocked(data_dir, true);
    }
    read_logs_unlocked(data_dir, false)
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

    #[test]
    fn read_persisted_logs_tails_newest_entries_when_file_exceeds_limit() {
        let dir =
            std::env::temp_dir().join(format!("noctis_logfile_tail_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let log_path = dir.join(LOG_FILE_NAME);
        let mut f = File::create(&log_path).unwrap();
        writeln!(f, "[1] [INFO] OLDEST_FIRST_LINE").unwrap();
        let pad = format!("[2] [INFO] {}\n", "X".repeat(1000));
        for _ in 0..1200 {
            f.write_all(pad.as_bytes()).unwrap();
        }
        writeln!(f, "[999999] [ERROR] NEWEST_CRASH_TRACE").unwrap();
        f.sync_all().unwrap();
        drop(f);

        let text = read_logs_unlocked(&dir, false);
        assert!(text.contains("NEWEST_CRASH_TRACE"));
        assert!(!text.contains("OLDEST_FIRST_LINE"));

        let _ = fs::remove_dir_all(&dir);
    }
}
