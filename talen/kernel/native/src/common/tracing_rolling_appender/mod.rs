#![deny(warnings)]

use chrono::LocalResult;
use chrono::prelude::*;
use std::{
    convert::TryFrom,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    path::Path,
    sync::{
        Arc, Condvar, Mutex, Once, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Determines when a file should be "rolled over".
pub trait RollingCondition {
    /// Determine and return whether or not the file should be rolled over.
    fn should_rollover(&mut self, now: &DateTime<Local>, current_filesize: u64) -> bool;
}

/// Determines how often a file should be rolled over
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RollingFrequency {
    EveryDay,
    EveryHour,
    EveryMinute,
}

impl RollingFrequency {
    /// Calculates a datetime that will be different if data should be in
    /// different files.
    pub fn equivalent_datetime(&self, dt: &DateTime<Local>) -> DateTime<Local> {
        let (year, month, day) = (dt.year(), dt.month(), dt.day());
        let (hour, min, sec) = match self {
            RollingFrequency::EveryDay => (0, 0, 0),
            RollingFrequency::EveryHour => (dt.hour(), 0, 0),
            RollingFrequency::EveryMinute => (dt.hour(), dt.minute(), 0),
        };
        match Local.with_ymd_and_hms(year, month, day, hour, min, sec) {
            LocalResult::Single(bucket) => bucket,
            // A DST fold: either candidate names the same bucket.
            LocalResult::Ambiguous(first, _) => first,
            // A DST gap: that local time never happens (some zones shift at
            // midnight). Build the bucket in UTC and convert instead of
            // panicking — an unwrap here would take the node down on a log line.
            LocalResult::None => Utc
                .with_ymd_and_hms(year, month, day, hour, min, sec)
                .single()
                .map(|utc| utc.with_timezone(&Local))
                .unwrap_or(*dt),
        }
    }
}

/// Writes data to a file, and "rolls over" to preserve older data in
/// a separate set of files. Old files have a Debian-style naming scheme
/// where we have base_filename, base_filename.1, ..., base_filename.N
/// where N is the maximum number of rollover files to keep.
#[derive(Debug)]
pub struct RollingFileAppender<RC>
where
    RC: RollingCondition,
{
    condition: RC,
    filename: String,
    max_filecount: usize,
    current_filesize: u64,
    // Larger buffering cuts per-line write syscalls. Freshness for live readers
    // is provided by `FileAppenderWrapper`'s timed flush; callers that use the
    // appender directly must flush explicitly (or drop it, which flushes).
    writer_opt: Option<BufWriter<File>>,
}

impl<RC> RollingFileAppender<RC>
where
    RC: RollingCondition,
{
    /// Creates a new rolling file appender with the given condition.
    /// The filename parent path must already exist.
    pub fn new(
        filename: impl AsRef<Path>,
        condition: RC,
        max_filecount: usize,
    ) -> io::Result<RollingFileAppender<RC>> {
        let filename = filename.as_ref().to_str().unwrap().to_string();
        let mut appender = RollingFileAppender {
            condition,
            filename,
            max_filecount,
            current_filesize: 0,
            writer_opt: None,
        };
        // Fail if we can't open the file initially...
        appender.open_writer_if_needed()?;
        Ok(appender)
    }

    /// Determines the final filename, where n==0 indicates the current file
    fn filename_for(&self, n: usize) -> String {
        let f = self.filename.clone();
        if n > 0 { format!("{}.{}", f, n) } else { f }
    }

    /// Rotates old files to make room for a new one.
    /// This may result in the deletion of the oldest file
    fn rotate_files(&self) -> io::Result<()> {
        // ignore any failure removing the oldest file (may not exist)
        let _ = fs::remove_file(self.filename_for(self.max_filecount.max(1)));
        let mut r = Ok(());
        for i in (0..self.max_filecount.max(1)).rev() {
            let rotate_from = self.filename_for(i);
            let rotate_to = self.filename_for(i + 1);
            if let Err(e) = fs::rename(&rotate_from, &rotate_to).or_else(|e| match e.kind() {
                io::ErrorKind::NotFound => Ok(()),
                _ => Err(e),
            }) {
                // capture the error, but continue the loop,
                // to maximize ability to rename everything
                r = Err(e);
            }
        }
        r
    }

    /// Forces a rollover to happen immediately.
    pub fn rollover(&mut self) -> io::Result<()> {
        // Before closing, make sure all data is flushed successfully.
        self.flush()?;
        // We must close the current file before rotating files
        self.writer_opt.take();
        self.current_filesize = 0;
        self.rotate_files()?;
        self.open_writer_if_needed()
    }

    /// Opens a writer for the current file.
    fn open_writer_if_needed(&mut self) -> io::Result<()> {
        if self.writer_opt.is_none() {
            let path = self.filename_for(0);
            let path = Path::new(&path);
            let mut open_options = OpenOptions::new();
            open_options.append(true).create(true);
            let new_file = match open_options.open(path) {
                Ok(new_file) => new_file,
                Err(err) => {
                    let Some(parent) = path.parent() else {
                        return Err(err);
                    };
                    fs::create_dir_all(parent)?;
                    open_options.open(path)?
                }
            };
            self.writer_opt = Some(BufWriter::with_capacity(FILE_BUFFER_CAPACITY, new_file));
            self.current_filesize = path.metadata().map_or(0, |m| m.len());
        }
        Ok(())
    }

    /// Writes data using the given datetime to calculate the rolling condition
    pub fn write_with_datetime(&mut self, buf: &[u8], now: &DateTime<Local>) -> io::Result<usize> {
        if self.condition.should_rollover(now, self.current_filesize)
            && let Err(e) = self.rollover()
        {
            // If we can't rollover, just try to continue writing anyway
            // (better than missing data).
            // This will likely used to implement logging, so
            // avoid using log::warn and log to stderr directly
            eprintln!("WARNING: Failed to rotate logfile {}: {}", self.filename, e);
        }
        self.open_writer_if_needed()?;
        if let Some(writer) = self.writer_opt.as_mut() {
            let buf_len = buf.len();
            writer.write_all(buf).map(|_| {
                self.current_filesize += u64::try_from(buf_len).unwrap_or(u64::MAX);
                buf_len
            })
        } else {
            Err(io::Error::other("unexpected condition: writer is missing"))
        }
    }
}

impl<RC> io::Write for RollingFileAppender<RC>
where
    RC: RollingCondition,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let now = Local::now();
        self.write_with_datetime(buf, &now)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer_opt.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

/// File write buffer capacity before an automatic flush happens.
const FILE_BUFFER_CAPACITY: usize = 64 * 1024;
/// Maximum age of buffered log bytes before the flusher writes them out.
const FILE_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
/// How long panic-path helpers wait for the appender lock before giving up.
const PANIC_LOCK_GIVE_UP: Duration = Duration::from_millis(100);

/// Waits at most `timeout` for the appender lock; used only on panic paths,
/// where hanging on a lock held by the panicking thread or a stuck writer
/// would prevent the process from exiting.
fn try_lock_appender(
    inner: &FileAppenderInner,
    timeout: Duration,
) -> Option<parking_lot::MutexGuard<'_, RollingFileAppenderBase>> {
    let deadline = Instant::now() + timeout;
    loop {
        match inner.appender.try_lock() {
            Some(guard) => return Some(guard),
            None if Instant::now() >= deadline => return None,
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

#[derive(Debug)]
struct FileAppenderInner {
    appender: parking_lot::Mutex<RollingFileAppenderBase>,
    dirty: AtomicBool,
}

#[derive(Debug, Clone)]
pub struct FileAppenderWrapper {
    inner: Arc<FileAppenderInner>,
}

impl FileAppenderWrapper {
    pub fn new(appender: RollingFileAppenderBase) -> Self {
        Self {
            inner: Arc::new(FileAppenderInner {
                appender: parking_lot::Mutex::new(appender),
                dirty: AtomicBool::new(false),
            }),
        }
    }

    pub fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let result = self.inner.appender.lock().write_all(buf);
        if result.is_ok() {
            mark_dirty(&self.inner);
        }
        result
    }

    /// Writes a preformatted log line using an already-read timestamp so the
    /// rolling condition does not query the clock a second time.
    pub fn write_line(&self, buf: &[u8], now: &DateTime<Local>) -> io::Result<()> {
        let result = self
            .inner
            .appender
            .lock()
            .write_with_datetime(buf, now)
            .map(|_| ());
        if result.is_ok() {
            mark_dirty(&self.inner);
        }
        result
    }

    pub fn flush(&self) -> io::Result<()> {
        flush_inner(&self.inner)
    }

    /// Bounded flush for panic paths: waits at most [`PANIC_LOCK_GIVE_UP`] for
    /// the appender lock and gives up instead of hanging when the lock is
    /// owned by the panicking thread or held by a stuck writer. Unlike
    /// [`Self::flush`] it never takes the registry lock either, so a panic
    /// raised while that lock was held can still exit.
    pub fn try_flush(&self) -> io::Result<()> {
        let Some(mut appender) = try_lock_appender(&self.inner, PANIC_LOCK_GIVE_UP) else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "timed out waiting for the rolling log appender lock",
            ));
        };
        flush_locked(&self.inner, &mut appender)
    }

    /// Writes a line for the panic path without ever blocking indefinitely:
    /// the appender lock is waited for at most [`PANIC_LOCK_GIVE_UP`] and the
    /// flush registry is not touched at all (it may be held by the panicking
    /// thread). On timeout the line is skipped; the panic hook still prints
    /// panic details to stderr and `talen-panic.log`, and on success the
    /// line is committed by the hook's trailing [`Self::try_flush`].
    pub fn try_write_line(&self, buf: &[u8], now: &DateTime<Local>) -> io::Result<()> {
        let Some(mut appender) = try_lock_appender(&self.inner, PANIC_LOCK_GIVE_UP) else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "timed out waiting for the rolling log appender lock",
            ));
        };
        appender.write_with_datetime(buf, now).map(|_| ())
    }
}

struct FlushRegistry {
    appenders: Vec<Weak<FileAppenderInner>>,
}

fn registry() -> &'static (Mutex<FlushRegistry>, Condvar) {
    static REGISTRY: OnceLock<(Mutex<FlushRegistry>, Condvar)> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        (
            Mutex::new(FlushRegistry {
                appenders: Vec::new(),
            }),
            Condvar::new(),
        )
    })
}

fn ensure_flusher() {
    static SPAWNED: Once = Once::new();
    SPAWNED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("talen-log-flush".to_owned())
            .spawn(flush_loop);
    });
}

fn register_dirty(inner: &Arc<FileAppenderInner>) {
    ensure_flusher();
    let (lock, cv) = registry();
    let mut registry = lock.lock().unwrap_or_else(|error| error.into_inner());
    if !registry.appenders.iter().any(|weak| {
        weak.upgrade()
            .is_some_and(|existing| Arc::ptr_eq(&existing, inner))
    }) {
        registry.appenders.push(Arc::downgrade(inner));
    }
    cv.notify_all();
}

fn mark_dirty(inner: &Arc<FileAppenderInner>) {
    if inner.dirty.swap(true, Ordering::AcqRel) {
        return;
    }
    register_dirty(inner);
}

/// Flushes the appender while the caller holds its lock and keeps `dirty`
/// truthful: a failed flush restores the flag so the timed flusher retries
/// instead of treating unflushed bytes as committed.
fn flush_locked(
    inner: &FileAppenderInner,
    appender: &mut RollingFileAppenderBase,
) -> io::Result<()> {
    inner.dirty.store(false, Ordering::Release);
    let result = appender.flush();
    if result.is_err() {
        inner.dirty.store(true, Ordering::Release);
    }
    result
}

fn flush_inner(inner: &Arc<FileAppenderInner>) -> io::Result<()> {
    // Clearing `dirty` under the appender lock keeps the invariant that clean
    // means flushed: writers only mark dirty after their buffered write, and
    // once `dirty` is false again the writer's next swap registers a new cycle.
    let result = {
        let mut appender = inner.appender.lock();
        flush_locked(inner, &mut appender)
    };
    if result.is_err() {
        // Leave the appender registered and wake the flusher so a failed
        // flush (e.g. transient ENOSPC) is retried instead of sitting in the
        // buffer until the next log line arrives.
        register_dirty(inner);
    }
    result
}

/// Flushes dirty appenders once per [`FILE_FLUSH_INTERVAL`]. The thread blocks
/// on a condvar while no appender is dirty, so it costs no idle wakeups.
fn flush_loop() {
    let (lock, cv) = registry();
    let mut deadline: Option<Instant> = None;
    loop {
        let mut guard = lock.lock().unwrap_or_else(|error| error.into_inner());
        let mut pending: Vec<Arc<FileAppenderInner>> = Vec::new();
        guard.appenders.retain(|weak| {
            let Some(inner) = weak.upgrade() else {
                return false;
            };
            if inner.dirty.load(Ordering::Acquire) {
                pending.push(inner);
            }
            true
        });

        if pending.is_empty() {
            deadline = None;
            let _guard = cv.wait(guard).unwrap_or_else(|error| error.into_inner());
            continue;
        }

        let flush_at = *deadline.get_or_insert_with(|| Instant::now() + FILE_FLUSH_INTERVAL);
        let now = Instant::now();
        if now < flush_at {
            let (_guard, _) = cv
                .wait_timeout(guard, flush_at - now)
                .unwrap_or_else(|error| error.into_inner());
            continue;
        }

        drop(guard);
        deadline = None;
        for inner in pending {
            let _ = flush_inner(&inner);
        }
    }
}

pub mod base;
pub use base::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_flush_gives_up_when_appender_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("busy.log");
        let appender = RollingFileAppenderBase::builder()
            .filename(path.to_string_lossy().into_owned())
            .build()
            .unwrap();
        let wrapper = FileAppenderWrapper::new(appender);

        let inner = wrapper.inner.clone();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _guard = inner.appender.lock();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();

        let started = Instant::now();
        let error = wrapper.try_flush().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(started.elapsed() < Duration::from_secs(2));

        release_tx.send(()).unwrap();
        holder.join().unwrap();
    }

    #[test]
    fn try_write_line_gives_up_when_appender_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("busy-write.log");
        let appender = RollingFileAppenderBase::builder()
            .filename(path.to_string_lossy().into_owned())
            .build()
            .unwrap();
        let wrapper = FileAppenderWrapper::new(appender);

        let inner = wrapper.inner.clone();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _guard = inner.appender.lock();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();

        let started = Instant::now();
        let error = wrapper
            .try_write_line(b"panic-marker\n", &Local::now())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(started.elapsed() < Duration::from_secs(2));

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert!(!path.exists() || fs::read_to_string(&path).unwrap().is_empty());
    }

    #[test]
    fn try_write_line_is_committed_by_try_flush_without_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panic-path.log");
        let appender = RollingFileAppenderBase::builder()
            .filename(path.to_string_lossy().into_owned())
            .build()
            .unwrap();
        let wrapper = FileAppenderWrapper::new(appender);

        wrapper
            .try_write_line(b"panic-marker\n", &Local::now())
            .unwrap();
        // Nothing reaches the file before the bounded flush at hook exit.
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        wrapper.try_flush().unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "panic-marker\n");
    }
}
