use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, RawWaker, RawWakerVTable, Waker},
};

#[derive(Debug, Clone, Serialize, Deserialize, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterestType {
    Readable,
    Writable,
    Closed,
    Error,
}

#[derive(Debug)]
pub struct WakerInterestHandler {
    set: HashSet<InterestType>,
    waker: Waker,
}
impl WakerInterestHandler {
    pub fn new(waker: &Waker) -> Box<Self> {
        Box::new(WakerInterestHandler {
            set: Default::default(),
            waker: waker.clone(),
        })
    }
}
impl InterestHandler for WakerInterestHandler {
    fn push_interest(&mut self, interest: InterestType) {
        self.set.insert(interest);
        self.waker.wake_by_ref();
    }

    fn pop_interest(&mut self, interest: InterestType) -> bool {
        self.set.remove(&interest)
    }

    fn has_interest(&self, interest: InterestType) -> bool {
        self.set.contains(&interest)
    }
}

#[derive(Debug, Clone)]
pub struct SharedWakerInterestHandler {
    inner: Arc<Mutex<Box<WakerInterestHandler>>>,
}
impl SharedWakerInterestHandler {
    pub fn new(waker: &Waker) -> Box<Self> {
        Box::new(Self {
            inner: Arc::new(Mutex::new(WakerInterestHandler::new(waker))),
        })
    }
}
impl InterestHandler for SharedWakerInterestHandler {
    fn push_interest(&mut self, interest: InterestType) {
        let mut inner = self.inner.lock().unwrap();
        inner.push_interest(interest);
    }

    fn pop_interest(&mut self, interest: InterestType) -> bool {
        let mut inner = self.inner.lock().unwrap();
        inner.pop_interest(interest)
    }

    fn has_interest(&self, interest: InterestType) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.has_interest(interest)
    }
}

pub trait InterestHandler: Send + Sync + std::fmt::Debug {
    fn push_interest(&mut self, interest: InterestType);

    fn pop_interest(&mut self, interest: InterestType) -> bool;

    fn has_interest(&self, interest: InterestType) -> bool;
}

type SharedInterestHandler = Arc<Mutex<Box<dyn InterestHandler + Send + Sync>>>;

#[derive(Debug, Default)]
struct InterestHandlerFanoutInner {
    next_id: AtomicU64,
    handlers: Mutex<HashMap<u64, SharedInterestHandler>>,
}

/// A cloneable interest handler that fans each callback out to independently
/// registered consumers. The handler map is only held while taking a snapshot;
/// callbacks execute outside it so consumers may safely unregister themselves.
#[derive(Debug, Clone, Default)]
pub struct InterestHandlerFanout {
    inner: Arc<InterestHandlerFanoutInner>,
}

impl InterestHandlerFanout {
    pub fn register(
        &self,
        handler: Box<dyn InterestHandler + Send + Sync>,
    ) -> InterestHandlerRegistration {
        let id = self
            .inner
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .expect("interest-handler fanout identity space exhausted");
        self.inner
            .handlers
            .lock()
            .unwrap()
            .insert(id, Arc::new(Mutex::new(handler)));
        InterestHandlerRegistration {
            inner: Arc::downgrade(&self.inner),
            id,
        }
    }

    pub fn handler_count(&self) -> usize {
        self.inner.handlers.lock().unwrap().len()
    }

    fn snapshot(&self) -> InterestHandlerSnapshot {
        let handlers = self.inner.handlers.lock().unwrap();
        match handlers.len() {
            0 => InterestHandlerSnapshot::Empty,
            1 => InterestHandlerSnapshot::One(handlers.values().next().unwrap().clone()),
            _ => InterestHandlerSnapshot::Many(handlers.values().cloned().collect()),
        }
    }
}

enum InterestHandlerSnapshot {
    Empty,
    One(SharedInterestHandler),
    Many(Vec<SharedInterestHandler>),
}

impl InterestHandler for InterestHandlerFanout {
    fn push_interest(&mut self, interest: InterestType) {
        match self.snapshot() {
            InterestHandlerSnapshot::Empty => {}
            InterestHandlerSnapshot::One(handler) => {
                handler.lock().unwrap().push_interest(interest);
            }
            InterestHandlerSnapshot::Many(handlers) => {
                for handler in handlers {
                    handler.lock().unwrap().push_interest(interest);
                }
            }
        }
    }

    fn pop_interest(&mut self, interest: InterestType) -> bool {
        match self.snapshot() {
            InterestHandlerSnapshot::Empty => false,
            InterestHandlerSnapshot::One(handler) => handler.lock().unwrap().pop_interest(interest),
            InterestHandlerSnapshot::Many(handlers) => {
                handlers.into_iter().fold(false, |seen, handler| {
                    handler.lock().unwrap().pop_interest(interest) || seen
                })
            }
        }
    }

    fn has_interest(&self, interest: InterestType) -> bool {
        match self.snapshot() {
            InterestHandlerSnapshot::Empty => false,
            InterestHandlerSnapshot::One(handler) => handler.lock().unwrap().has_interest(interest),
            InterestHandlerSnapshot::Many(handlers) => handlers
                .into_iter()
                .any(|handler| handler.lock().unwrap().has_interest(interest)),
        }
    }
}

#[derive(Debug)]
pub struct InterestHandlerRegistration {
    inner: Weak<InterestHandlerFanoutInner>,
    id: u64,
}

impl Drop for InterestHandlerRegistration {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let removed = inner.handlers.lock().unwrap().remove(&self.id);
        drop(removed);
    }
}

#[derive(Debug)]
pub struct MultiplexedInterestHandler {
    primary: Box<dyn InterestHandler + Send + Sync>,
    waker_map: InterestWakerMap,
}

impl MultiplexedInterestHandler {
    pub fn new(
        primary: Box<dyn InterestHandler + Send + Sync>,
        waker_map: InterestWakerMap,
    ) -> Box<Self> {
        Box::new(Self { primary, waker_map })
    }
}

impl InterestHandler for MultiplexedInterestHandler {
    fn push_interest(&mut self, interest: InterestType) {
        self.primary.push_interest(interest);
        self.waker_map.push_interest(interest);
    }

    fn pop_interest(&mut self, interest: InterestType) -> bool {
        let primary = self.primary.pop_interest(interest);
        let waker_map = self.waker_map.pop_interest(interest);
        primary || waker_map
    }

    fn has_interest(&self, interest: InterestType) -> bool {
        self.primary.has_interest(interest) || self.waker_map.has_interest(interest)
    }
}

impl From<&Waker> for Box<dyn InterestHandler + Send + Sync> {
    fn from(waker: &Waker) -> Self {
        WakerInterestHandler::new(waker)
    }
}

impl From<&Context<'_>> for Box<dyn InterestHandler + Send + Sync> {
    fn from(cx: &Context) -> Self {
        cx.waker().into()
    }
}

pub fn handler_into_waker(
    handler: Box<dyn InterestHandler + Send + Sync>,
    interest: InterestType,
) -> Arc<InterestHandlerWaker> {
    Arc::new(InterestHandlerWaker {
        handler: Arc::new(Mutex::new(handler)),
        interest,
    })
}

#[derive(Debug, Clone)]
pub struct InterestHandlerWaker {
    handler: Arc<Mutex<Box<dyn InterestHandler + Send + Sync>>>,
    interest: InterestType,
}
impl InterestHandlerWaker {
    pub fn wake_now(&self) {
        let mut handler = self.handler.lock().unwrap();
        handler.push_interest(self.interest);
    }
    pub fn set_interest(self: &Arc<Self>, interest: InterestType) -> Arc<Self> {
        let mut next = self.as_ref().clone();
        next.interest = interest;
        Arc::new(next)
    }
    pub fn as_waker(self: &Arc<Self>) -> Waker {
        let s: *const Self = Arc::into_raw(Arc::clone(self));
        let raw_waker = RawWaker::new(s as *const (), &VTABLE);
        unsafe { Waker::from_raw(raw_waker) }
    }
}

fn handler_waker_wake(s: &InterestHandlerWaker) {
    let waker_arc = unsafe { Arc::from_raw(s) };
    waker_arc.wake_now();
}

fn handler_waker_clone(s: &InterestHandlerWaker) -> RawWaker {
    let arc = unsafe { Arc::from_raw(s) };
    std::mem::forget(arc.clone());
    RawWaker::new(Arc::into_raw(arc) as *const (), &VTABLE)
}

const VTABLE: RawWakerVTable = unsafe {
    RawWakerVTable::new(
        |s| handler_waker_clone(&*(s as *const InterestHandlerWaker)), // clone
        |s| handler_waker_wake(&*(s as *const InterestHandlerWaker)),  // wake
        |s| (*(s as *const InterestHandlerWaker)).wake_now(), // wake by ref (don't decrease refcount)
        |s| drop(Arc::from_raw(s as *const InterestHandlerWaker)), // decrease refcount
    )
};

#[derive(Debug, Clone, Default)]
struct InterestWakerMapState {
    wakers: HashMap<InterestType, Vec<Waker>>,
    triggered: HashSet<InterestType>,
}

#[derive(Debug, Clone, Default)]
pub struct InterestWakerMap {
    state: Arc<Mutex<InterestWakerMapState>>,
}

impl InterestWakerMap {
    pub fn add(&self, interest: InterestType, waker: &Waker) {
        let mut state = self.state.lock().unwrap();
        let entries = state.wakers.entry(interest).or_default();
        if !entries.iter().any(|w| w.will_wake(waker)) {
            entries.push(waker.clone());
        }
    }

    pub fn pop(&self, interest: InterestType) -> bool {
        let mut state = self.state.lock().unwrap();
        state.triggered.remove(&interest)
    }

    pub fn push(&self, interest: InterestType) -> bool {
        let mut state = self.state.lock().unwrap();
        state.triggered.insert(interest)
    }
}

impl InterestHandler for InterestWakerMap {
    fn push_interest(&mut self, interest: InterestType) {
        let mut state = self.state.lock().unwrap();
        if let Some(wakers) = state.wakers.remove(&interest) {
            for waker in wakers {
                waker.wake();
            }
        } else {
            state.triggered.insert(interest);
        }
    }

    fn pop_interest(&mut self, interest: InterestType) -> bool {
        let mut state = self.state.lock().unwrap();
        state.triggered.remove(&interest)
    }

    fn has_interest(&self, interest: InterestType) -> bool {
        let state = self.state.lock().unwrap();
        state.triggered.contains(&interest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    #[derive(Debug)]
    struct CountingHandler(Arc<AtomicUsize>);

    impl InterestHandler for CountingHandler {
        fn push_interest(&mut self, _interest: InterestType) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn pop_interest(&mut self, _interest: InterestType) -> bool {
            false
        }

        fn has_interest(&self, _interest: InterestType) -> bool {
            false
        }
    }

    #[test]
    fn fanout_removes_only_the_dropped_registration() {
        let mut fanout = InterestHandlerFanout::default();
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let first_registration = fanout.register(Box::new(CountingHandler(first.clone())));
        let _second_registration = fanout.register(Box::new(CountingHandler(second.clone())));

        fanout.push_interest(InterestType::Readable);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);

        drop(first_registration);
        fanout.push_interest(InterestType::Readable);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 2);
        assert_eq!(fanout.handler_count(), 1);
    }

    #[test]
    fn singleton_fanout_uses_allocation_free_snapshot_shape() {
        let fanout = InterestHandlerFanout::default();
        let _registration =
            fanout.register(Box::new(CountingHandler(Arc::new(AtomicUsize::new(0)))));
        assert!(matches!(fanout.snapshot(), InterestHandlerSnapshot::One(_)));
    }

    #[derive(Debug)]
    struct ReentrantDropHandler {
        fanout: InterestHandlerFanout,
        dropped: mpsc::Sender<()>,
    }

    impl InterestHandler for ReentrantDropHandler {
        fn push_interest(&mut self, _interest: InterestType) {}

        fn pop_interest(&mut self, _interest: InterestType) -> bool {
            false
        }

        fn has_interest(&self, _interest: InterestType) -> bool {
            false
        }
    }

    impl Drop for ReentrantDropHandler {
        fn drop(&mut self) {
            let transient = self
                .fanout
                .register(Box::new(CountingHandler(Arc::new(AtomicUsize::new(0)))));
            drop(transient);
            self.dropped.send(()).unwrap();
        }
    }

    #[test]
    fn registration_drop_releases_map_lock_before_handler_drop() {
        let fanout = InterestHandlerFanout::default();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let registration = fanout.register(Box::new(ReentrantDropHandler {
            fanout: fanout.clone(),
            dropped: dropped_tx,
        }));

        std::thread::spawn(move || drop(registration));
        dropped_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("handler drop should re-enter the fanout without deadlocking");
        assert_eq!(fanout.handler_count(), 0);
    }
}
