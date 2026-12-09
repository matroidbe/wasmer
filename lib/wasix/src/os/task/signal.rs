use std::{sync::Arc, time::Duration};

use wasmer_wasix_types::types::Signal;

#[derive(thiserror::Error, Debug)]
#[error("Signal could not be delivered")]
pub struct SignalDeliveryError;

/// Signal handles...well...they process signals
pub trait SignalHandlerAbi
where
    Self: std::fmt::Debug,
{
    /// Processes a signal
    fn signal(&self, signal: u8) -> Result<(), SignalDeliveryError>;
}

pub type DynSignalHandlerAbi = dyn SignalHandlerAbi + Send + Sync + 'static;

#[derive(Debug)]
pub struct WasiSignalInterval {
    /// Signal that will be raised
    pub signal: Signal,
    /// Time between the signals
    pub interval: Duration,
    /// Flag that indicates if the signal should repeat
    pub repeat: bool,
    /// Last time that a signal was triggered
    pub last_signal: u128,
    /// Identifies this arming of the timer: the host timer thread fires it
    /// only while the interval it scheduled is still the one in place.
    pub generation: u64,
}

/// Raises interval signals on time, also in a process that is blocked in a
/// wait. Without it an interval is only looked at when the guest happens to
/// process signals, so a backend waiting on a lock never sees its SIGALRM
/// (PostgreSQL's deadlock check, statement_timeout, lock_timeout).
#[cfg(not(target_family = "wasm"))]
pub(crate) mod interval_timer {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc, Condvar, Mutex, OnceLock, Weak,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    };

    use wasmer_wasix_types::types::Signal;

    use crate::os::task::process::WasiProcessInner;

    type ProcessCell = (Mutex<WasiProcessInner>, Condvar);

    struct Entry {
        process: Weak<ProcessCell>,
        signal: Signal,
        generation: u64,
    }

    #[derive(Default)]
    struct Queue {
        entries: BTreeMap<(Instant, u64), Entry>,
    }

    static NEXT: AtomicU64 = AtomicU64::new(1);
    static QUEUE: OnceLock<Arc<(Mutex<Queue>, Condvar)>> = OnceLock::new();

    /// A fresh generation for a newly armed interval.
    pub(crate) fn next_generation() -> u64 {
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    fn queue() -> &'static Arc<(Mutex<Queue>, Condvar)> {
        QUEUE.get_or_init(|| {
            let q: Arc<(Mutex<Queue>, Condvar)> = Default::default();
            let worker = q.clone();
            std::thread::Builder::new()
                .name("wasix-interval-timer".into())
                .spawn(move || run(worker))
                .expect("spawn the WASIX interval timer thread");
            q
        })
    }

    /// Schedules a check of `signal`'s interval on `process` after `after`.
    pub(crate) fn schedule(
        process: &Arc<ProcessCell>,
        signal: Signal,
        generation: u64,
        after: Duration,
    ) {
        let (lock, cvar) = &**queue();
        let mut q = lock.lock().unwrap();
        let key = (Instant::now() + after, next_generation());
        q.entries.insert(
            key,
            Entry {
                process: Arc::downgrade(process),
                signal,
                generation,
            },
        );
        cvar.notify_one();
    }

    fn run(q: Arc<(Mutex<Queue>, Condvar)>) {
        let (lock, cvar) = &*q;
        let mut guard = lock.lock().unwrap();
        loop {
            let now = Instant::now();
            let due = match guard.entries.keys().next() {
                None => {
                    guard = cvar.wait(guard).unwrap();
                    continue;
                }
                Some(&(at, _)) if at > now => {
                    guard = cvar.wait_timeout(guard, at - now).unwrap().0;
                    continue;
                }
                Some(&key) => key,
            };
            let entry = guard.entries.remove(&due).unwrap();
            drop(guard);
            fire(entry);
            guard = lock.lock().unwrap();
        }
    }

    fn fire(entry: Entry) {
        let Some(process) = entry.process.upgrade() else {
            return;
        };
        let raise = {
            let mut inner = process.0.lock().unwrap();
            let Some(interval) = inner.signal_intervals.get_mut(&entry.signal) else {
                return;
            };
            if interval.generation != entry.generation {
                return; // re-armed or cancelled since
            }
            let now = super::super::process::monotonic_nanos();
            let elapsed = now.saturating_sub(interval.last_signal);
            let period = interval.interval.as_nanos();
            if elapsed < period {
                // The guest's own signal check fired it first: wait for the
                // next period from there.
                let left = Duration::from_nanos((period - elapsed) as u64);
                drop(inner);
                schedule(&process, entry.signal, entry.generation, left);
                return;
            }
            interval.last_signal = now;
            if interval.repeat {
                let after = interval.interval;
                drop(inner);
                schedule(&process, entry.signal, entry.generation, after);
            } else {
                inner.signal_intervals.remove(&entry.signal);
            }
            true
        };
        if raise {
            super::super::process::signal_process_cell(&process, entry.signal);
        }
    }
}

pub fn default_signal_handler() -> Arc<DynSignalHandlerAbi> {
    #[derive(Debug)]
    struct DefaultHandler {}
    impl SignalHandlerAbi for DefaultHandler {
        fn signal(&self, signal: u8) -> Result<(), SignalDeliveryError> {
            if let Ok(signal) = TryInto::<Signal>::try_into(signal) {
                match signal {
                    Signal::Sigkill
                    | Signal::Sigterm
                    | Signal::Sigabrt
                    | Signal::Sigquit
                    | Signal::Sigint
                    | Signal::Sigstop => {
                        tracing::debug!("handling terminate signal");
                        std::process::exit(1);
                    }
                    signal => tracing::info!("unhandled signal - {:?}", signal),
                }
            } else {
                tracing::info!("unknown signal - {}", signal)
            }
            Ok(())
        }
    }
    Arc::new(DefaultHandler {})
}
