//! Epoll runtime implementation for WASIX.
//!
//! This module centralizes epoll internals behind a small crate-internal API used
//! by `epoll_create`, `epoll_ctl`, and `epoll_wait`.
//!
//! ## Architecture
//!
//! The implementation uses:
//! - `EpollState`: global state for one epoll fd (`subscriptions`, ready queue, notifier).
//! - `EpollSubState`: per-watched-fd state (`pending_bits`, `enqueued`, `generation`, metadata).
//! - `EpollHandler`: producer-side interest handler attached to socket/pipe/notification sources.
//!
//! ## Important flows
//!
//! ### Registration (`epoll_ctl` ADD/MOD/DEL)
//! 1. `epoll_ctl` creates/removes `EpollSubState` entries in `EpollState.subscriptions`.
//! 2. On ADD/MOD, `register_epoll_handler()` installs an `EpollHandler` on the target fd.
//! 3. Guard ownership is stored in `EpollSubState.joins`; dropping a subscription drops guards
//!    and unregisters handlers.
//!
//! ### Producer path (`EpollHandler::push_interest`)
//! 1. Convert `InterestType` to a readiness bit.
//! 2. Set `pending_bits` atomically.
//! 3. Enqueue exactly one `ReadyItem` per subscription while `enqueued == true`.
//! 4. Wake one waiter via `Notify`.
//!
//! ### Consumer path (`wait_for_ready_events` used by `epoll_wait`)
//! 1. Pop `ReadyItem` from the ready queue.
//! 2. Resolve the current subscription and drop stale/missing entries.
//! 3. Atomically take readiness bits, clear `enqueued`, and map bits to output events.
//! 4. Repair queue state if a race set new bits during draining.
//!
//! ## Correctness model
//!
//! - `pending_bits` is the source of truth for unread readiness.
//! - `enqueued` deduplicates queue presence per subscription.
//! - `generation` prevents stale queued entries from emitting after DEL/MOD.
//! - Consumer logic tolerates stale queue entries and must never await while holding locks.
//!
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex as StdMutex, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};

use fnv::FnvHashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use virtual_mio::{InterestHandler, InterestHandlerRegistration, InterestType};
use virtual_net::net_error_into_io_err;
use wasmer_wasix_types::wasi::{
    EpollEventCtl, EpollType, Errno, Eventtype, Fd as WasiFd, Rights, Subscription,
    SubscriptionFsReadwrite, SubscriptionUnion,
};

use crate::{
    fs::{EpollRegistrationGuard, Fd, InodeValFilePollGuard, InodeValFilePollGuardMode},
    state::{PollEvent, PollEventBuilder},
};

const READABLE_BIT: u8 = 1 << 0;
const WRITABLE_BIT: u8 = 1 << 1;
const HUP_BIT: u8 = 1 << 2;
const ERR_BIT: u8 = 1 << 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpollFd {
    /// Event mask configured by the caller (`epoll_ctl`).
    events: EpollType,
    /// Opaque pointer payload from the caller.
    ptr: u64,
    /// Watched file descriptor.
    fd: WasiFd,
    /// Additional user payload.
    data1: u32,
    /// Additional user payload.
    data2: u64,
}

impl EpollFd {
    /// Creates immutable metadata for one epoll subscription.
    pub fn new(events: EpollType, ptr: u64, fd: WasiFd, data1: u32, data2: u64) -> Self {
        Self {
            events,
            ptr,
            fd,
            data1,
            data2,
        }
    }

    /// Converts the syscall control payload into subscription metadata.
    pub fn from_event_ctl(fd: WasiFd, event: &EpollEventCtl) -> Self {
        Self::new(event.events, event.ptr, fd, event.data1, event.data2)
    }

    /// Returns the configured event mask for this subscription.
    pub fn events(&self) -> EpollType {
        self.events
    }

    /// Returns the caller-supplied pointer payload.
    pub fn ptr(&self) -> u64 {
        self.ptr
    }

    /// Returns the watched file descriptor.
    pub fn fd(&self) -> WasiFd {
        self.fd
    }

    /// Returns the first user payload value.
    pub fn data1(&self) -> u32 {
        self.data1
    }

    /// Returns the second user payload value.
    pub fn data2(&self) -> u64 {
        self.data2
    }
}

/// Linux identifies an epoll interest by the numeric fd used for ADD plus the
/// underlying open file description. The fd can later be closed and reused
/// while a dup/fork alias keeps the old description alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct EpollSubscriptionKey {
    fd: WasiFd,
    ofd_id: u64,
}

impl EpollSubscriptionKey {
    pub(crate) fn new(fd: WasiFd, ofd_id: u64) -> Self {
        Self { fd, ofd_id }
    }

    pub(crate) fn fd(self) -> WasiFd {
        self.fd
    }

    fn ofd_id(self) -> u64 {
        self.ofd_id
    }
}

#[derive(Debug)]
pub struct EpollJoinGuard {
    /// Underlying poll registration guard.
    fd_guard: InodeValFilePollGuard,
    /// Removes only this subscription's handler from the OFD fanout.
    _handler_registration: Option<InterestHandlerRegistration>,
}

impl EpollJoinGuard {
    fn new(
        fd_guard: InodeValFilePollGuard,
        handler_registration: Option<InterestHandlerRegistration>,
    ) -> Self {
        Self {
            fd_guard,
            _handler_registration: handler_registration,
        }
    }
}

#[derive(Debug)]
pub struct EpollState {
    /// Serializes the multi-step state/source transaction performed by
    /// epoll_ctl. Source registration can block or fail, so the subscription
    /// map alone cannot make ADD/MOD rollback atomic with another ctl call.
    ctl: StdMutex<()>,
    /// Active subscriptions keyed by the ADD fd and its open-file-description.
    subscriptions: StdMutex<FnvHashMap<EpollSubscriptionKey, Arc<EpollSubState>>>,
    /// Ready queue of subscriptions with potentially pending bits.
    ready: StdMutex<VecDeque<ReadyItem>>,
    /// Wake primitive for blocked `epoll_wait`.
    notify: Notify,
    /// Final close is idempotent and prevents new registrations.
    closed: AtomicBool,
    /// Never-reused identity for queued readiness and replacement detection.
    next_registration_id: AtomicU64,
}

impl Default for EpollState {
    fn default() -> Self {
        Self::new()
    }
}

impl EpollState {
    /// Creates a fresh epoll runtime state.
    pub fn new() -> Self {
        Self {
            ctl: StdMutex::new(()),
            subscriptions: StdMutex::new(FnvHashMap::default()),
            ready: StdMutex::new(VecDeque::new()),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            next_registration_id: AtomicU64::new(1),
        }
    }

    fn allocate_registration_id(&self) -> u64 {
        self.next_registration_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .expect("epoll registration identity space exhausted")
    }

    pub(crate) fn with_ctl_transaction<T>(&self, transaction: impl FnOnce() -> T) -> T {
        let _ctl = self.ctl.lock().unwrap();
        transaction()
    }

    #[cfg(test)]
    fn insert_subscription(&self, key: EpollSubscriptionKey, state: Arc<EpollSubState>) {
        self.subscriptions.lock().unwrap().insert(key, state);
    }

    fn subscription(&self, key: EpollSubscriptionKey) -> Option<Arc<EpollSubState>> {
        self.subscriptions.lock().unwrap().get(&key).cloned()
    }

    #[cfg(test)]
    pub(crate) fn contains_exact_subscription(
        &self,
        key: EpollSubscriptionKey,
        expected: &Arc<EpollSubState>,
    ) -> bool {
        self.subscription(key)
            .is_some_and(|current| Arc::ptr_eq(&current, expected))
    }

    #[cfg(test)]
    pub(crate) fn subscription_count(&self) -> usize {
        self.subscriptions.lock().unwrap().len()
    }

    fn enqueue_ready(&self, key: EpollSubscriptionKey, registration_id: u64) {
        let mut ready = self.ready.lock().unwrap();
        // Linearize enqueue against final close. If enqueue wins this lock,
        // close clears the item afterward; if close publishes first, no new
        // item may enter a permanently closed epoll queue.
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        ready.push_back(ReadyItem {
            key,
            registration_id,
        });
        drop(ready);
        self.notify.notify_one();
    }

    fn dequeue_ready(&self) -> Option<ReadyItem> {
        self.ready.lock().unwrap().pop_front()
    }

    fn ready_queue_snapshot(&self) -> Vec<ReadyItem> {
        self.ready.lock().unwrap().iter().copied().collect()
    }

    fn refresh_level_readiness(&self) -> bool {
        if self.is_closed() {
            return false;
        }
        let ready_items = self.ready_queue_snapshot();
        let refreshed_ready_queue = !ready_items.is_empty();
        let subscriptions: Vec<_> = {
            let subscriptions = self.subscriptions.lock().unwrap();
            if refreshed_ready_queue {
                ready_items
                    .iter()
                    .filter_map(|item| {
                        let sub_state = subscriptions.get(&item.key)?.clone();
                        (sub_state.registration_id() == item.registration_id)
                            .then_some((item.key, sub_state))
                    })
                    .collect()
            } else {
                subscriptions
                    .iter()
                    .map(|(&key, sub_state)| (key, sub_state.clone()))
                    .collect()
            }
        };
        for (key, sub_state) in subscriptions {
            let current_bits = if refreshed_ready_queue {
                let pending_bits = sub_state.pending_bits();
                if pending_bits != 0 {
                    pending_bits
                } else {
                    sub_state.poll_current_level_bits()
                }
            } else {
                sub_state.poll_current_level_bits()
            };
            if current_bits == 0 {
                continue;
            }

            sub_state
                .pending_bits
                .fetch_or(current_bits, Ordering::AcqRel);
            if sub_state.mark_enqueued() {
                self.enqueue_ready(key, sub_state.registration_id());
            }
        }
        refreshed_ready_queue
    }

    pub(crate) fn prepare_add(
        &self,
        key: EpollSubscriptionKey,
        event: &EpollEventCtl,
    ) -> Result<(EpollFd, Arc<EpollSubState>), Errno> {
        let mut subscriptions = self.subscriptions.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(Errno::Badf);
        }
        if subscriptions.contains_key(&key) {
            return Err(Errno::Exist);
        }

        let (epoll_fd, sub_state) = self.build_pending_subscription(key, event);
        subscriptions.insert(key, sub_state.clone());
        Ok((epoll_fd, sub_state))
    }

    pub(crate) fn prepare_mod(
        &self,
        key: EpollSubscriptionKey,
        event: &EpollEventCtl,
    ) -> Result<(EpollFd, Arc<EpollSubState>, Arc<EpollSubState>), Errno> {
        let mut subscriptions = self.subscriptions.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(Errno::Badf);
        }
        let Some(previous) = subscriptions.remove(&key) else {
            return Err(Errno::Noent);
        };
        tracing::trace!(fd = key.fd(), ofd_id = key.ofd_id(), "unregistering waker");

        let (epoll_fd, sub_state) = self.build_pending_subscription(key, event);
        subscriptions.insert(key, sub_state.clone());
        Ok((epoll_fd, sub_state, previous))
    }

    pub(crate) fn prepare_restore(
        &self,
        key: EpollSubscriptionKey,
        epoll_fd: EpollFd,
    ) -> Result<Arc<EpollSubState>, Errno> {
        let mut subscriptions = self.subscriptions.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(Errno::Badf);
        }
        if subscriptions.contains_key(&key) {
            return Err(Errno::Exist);
        }
        let registration_id = self.allocate_registration_id();
        let sub_state = Arc::new(EpollSubState::new(epoll_fd, registration_id));
        subscriptions.insert(key, sub_state.clone());
        Ok(sub_state)
    }

    pub(crate) fn apply_del(&self, key: EpollSubscriptionKey) -> Result<(), Errno> {
        let removed = self.subscriptions.lock().unwrap().remove(&key);
        let Some(removed) = removed else {
            return Err(Errno::Noent);
        };
        removed.deactivate_and_detach();
        Ok(())
    }

    pub(crate) fn rollback_registration(
        &self,
        key: EpollSubscriptionKey,
        expected: &Arc<EpollSubState>,
    ) -> bool {
        self.remove_if_same(key, expected)
    }

    fn build_pending_subscription(
        &self,
        key: EpollSubscriptionKey,
        event: &EpollEventCtl,
    ) -> (EpollFd, Arc<EpollSubState>) {
        let registration_id = self.allocate_registration_id();
        let epoll_fd = EpollFd::from_event_ctl(key.fd(), event);
        tracing::trace!(
            peb = ?event.events,
            ptr = ?event.ptr,
            data1 = event.data1,
            data2 = event.data2,
            fd = key.fd(),
            ofd_id = key.ofd_id(),
            "registering waker"
        );
        let sub_state = Arc::new(EpollSubState::new(epoll_fd.clone(), registration_id));
        (epoll_fd, sub_state)
    }

    pub(crate) fn remove_if_same(
        &self,
        key: EpollSubscriptionKey,
        expected: &Arc<EpollSubState>,
    ) -> bool {
        let removed = {
            let mut subscriptions = self.subscriptions.lock().unwrap();
            let is_same = subscriptions
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, expected));
            is_same.then(|| subscriptions.remove(&key)).flatten()
        };
        let Some(removed) = removed else {
            return false;
        };
        removed.deactivate_and_detach();
        true
    }

    /// Closes the epoll open file description. This is idempotent and drops
    /// subscription resources outside the state locks.
    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let subscriptions = {
            let mut subscriptions = self.subscriptions.lock().unwrap();
            subscriptions
                .drain()
                .map(|(_, sub)| sub)
                .collect::<Vec<_>>()
        };
        for subscription in subscriptions {
            subscription.deactivate_and_detach();
        }
        self.ready.lock().unwrap().clear();
        self.notify.notify_waiters();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub struct EpollSubState {
    /// Snapshot of user-visible metadata.
    fd_meta: StdMutex<EpollFd>,
    /// Lifecycle-owned resources. Active is checked under the same lock used
    /// to attach resources so final close cannot race in a dead handler.
    resources: StdMutex<EpollSubResources>,
    /// Atomic readiness bitset (EPOLLIN/OUT/HUP/ERR).
    pending_bits: AtomicU8,
    /// Queue dedupe flag: whether this sub already has a ready-queue entry.
    enqueued: AtomicBool,
    /// Never-reused identity used to invalidate stale queue entries.
    registration_id: AtomicU64,
}

#[derive(Debug)]
struct EpollSubResources {
    active: bool,
    joins: Vec<EpollJoinGuard>,
    close_registration: Option<EpollRegistrationGuard>,
}

impl EpollSubState {
    /// Creates a new subscription state with empty readiness and queue state.
    pub fn new(fd_meta: EpollFd, generation: u64) -> Self {
        Self {
            fd_meta: StdMutex::new(fd_meta),
            resources: StdMutex::new(EpollSubResources {
                active: true,
                joins: Vec::new(),
                close_registration: None,
            }),
            pending_bits: AtomicU8::new(0),
            enqueued: AtomicBool::new(false),
            registration_id: AtomicU64::new(generation),
        }
    }

    /// Adds a registration guard that will detach handlers when dropped.
    pub fn add_join(&self, join: EpollJoinGuard) -> Result<(), EpollJoinGuard> {
        let mut resources = self.resources.lock().unwrap();
        if !resources.active {
            return Err(join);
        }
        resources.joins.push(join);
        Ok(())
    }

    pub(crate) fn attach_close_registration(
        &self,
        registration: EpollRegistrationGuard,
    ) -> Result<(), EpollRegistrationGuard> {
        let mut resources = self.resources.lock().unwrap();
        if !resources.active {
            return Err(registration);
        }
        resources.close_registration = Some(registration);
        Ok(())
    }

    /// Marks this subscription inactive, extracts owned resources under the
    /// lifecycle lock, then drops them after releasing it.
    pub(crate) fn deactivate_and_detach(&self) {
        let (joins, close_registration) = {
            let mut resources = self.resources.lock().unwrap();
            if !resources.active && resources.joins.is_empty() {
                return;
            }
            resources.active = false;
            (
                std::mem::take(&mut resources.joins),
                resources.close_registration.take(),
            )
        };
        drop(joins);
        drop(close_registration);
    }

    pub(crate) fn is_active(&self) -> bool {
        self.resources.lock().unwrap().active
    }

    #[cfg(test)]
    fn join_count(&self) -> usize {
        self.resources.lock().unwrap().joins.len()
    }

    fn registration_id(&self) -> u64 {
        self.registration_id.load(Ordering::Acquire)
    }

    pub(crate) fn fd_meta(&self) -> EpollFd {
        self.fd_meta.lock().unwrap().clone()
    }

    fn set_pending(&self, bit: u8) -> bool {
        let old_bits = self.pending_bits.fetch_or(bit, Ordering::AcqRel);
        (old_bits & bit) == 0
    }

    fn take_pending_bits(&self) -> u8 {
        self.pending_bits.swap(0, Ordering::AcqRel)
    }

    fn pending_bits(&self) -> u8 {
        self.pending_bits.load(Ordering::Acquire)
    }

    fn mark_enqueued(&self) -> bool {
        self.enqueued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn clear_enqueued(&self) {
        self.enqueued.store(false, Ordering::Release);
    }

    fn poll_current_level_bits(&self) -> u8 {
        let event = self.fd_meta();
        let mask_bits = epoll_mask_to_pending_bits(event.events());
        let mut bits = 0;

        let resources = self.resources.lock().unwrap();
        for join in resources.joins.iter() {
            for readiness in join.fd_guard.poll_immediate_ready() {
                if let Some(bit) = epoll_type_to_pending_bit(readiness) {
                    bits |= bit;
                }
            }
        }

        bits & mask_bits
    }

    fn has_tcp_listener_join(&self) -> bool {
        self.resources.lock().unwrap().joins.iter().any(|join| {
            let InodeValFilePollGuardMode::Socket { inner } = &join.fd_guard.mode else {
                return false;
            };
            matches!(
                &inner.protected.read().unwrap().kind,
                crate::net::socket::InodeSocketKind::TcpListener { .. }
            )
        })
    }

    fn validate_current_level_bits(&self, bits: u8) -> u8 {
        if !self.has_tcp_listener_join() {
            return bits;
        }

        let current_bits = self.poll_current_level_bits();
        let edge_bits = bits & (HUP_BIT | ERR_BIT);
        (bits & current_bits) | edge_bits
    }
}

#[derive(Debug, Clone, Copy)]
struct ReadyItem {
    /// Exact subscription key used to resolve current state.
    key: EpollSubscriptionKey,
    /// Never-reused registration identity captured when enqueued.
    registration_id: u64,
}

/// Maps epoll readiness flags into internal pending-bit positions.
pub(crate) fn epoll_type_to_pending_bit(readiness: EpollType) -> Option<u8> {
    if readiness == EpollType::EPOLLIN {
        Some(READABLE_BIT)
    } else if readiness == EpollType::EPOLLOUT {
        Some(WRITABLE_BIT)
    } else if readiness == EpollType::EPOLLHUP {
        Some(HUP_BIT)
    } else if readiness == EpollType::EPOLLERR {
        Some(ERR_BIT)
    } else {
        None
    }
}

/// Maps a source interest callback variant into the internal pending-bit mask.
fn interest_to_pending_bit(interest: InterestType) -> u8 {
    match interest {
        InterestType::Readable => READABLE_BIT,
        InterestType::Writable => WRITABLE_BIT,
        InterestType::Closed => HUP_BIT,
        InterestType::Error => ERR_BIT,
    }
}

/// Converts consumed pending bits into caller-visible epoll events.
fn pending_bits_to_events(bits: u8, mask: EpollType) -> Vec<EpollType> {
    let mut events = Vec::with_capacity(4);
    if let Some(bit) = epoll_type_to_pending_bit(EpollType::EPOLLIN)
        && (bits & bit) != 0
        && mask.contains(EpollType::EPOLLIN)
    {
        events.push(EpollType::EPOLLIN);
    }
    if let Some(bit) = epoll_type_to_pending_bit(EpollType::EPOLLOUT)
        && (bits & bit) != 0
        && mask.contains(EpollType::EPOLLOUT)
    {
        events.push(EpollType::EPOLLOUT);
    }
    if let Some(bit) = epoll_type_to_pending_bit(EpollType::EPOLLHUP)
        && (bits & bit) != 0
    {
        events.push(EpollType::EPOLLHUP);
    }
    if let Some(bit) = epoll_type_to_pending_bit(EpollType::EPOLLERR)
        && (bits & bit) != 0
    {
        events.push(EpollType::EPOLLERR);
    }
    events
}

fn epoll_mask_to_pending_bits(mask: EpollType) -> u8 {
    let mut bits = 0;
    if mask.contains(EpollType::EPOLLIN) {
        bits |= READABLE_BIT;
    }
    if mask.contains(EpollType::EPOLLOUT) {
        bits |= WRITABLE_BIT;
    }
    // EPOLLHUP/EPOLLERR are always reported by epoll when present.
    bits |= HUP_BIT;
    bits |= ERR_BIT;
    bits
}

fn prime_immediate_writable_if_applicable(
    key: EpollSubscriptionKey,
    event: &EpollFd,
    fd_guard: &InodeValFilePollGuard,
    epoll_state: &Arc<EpollState>,
    sub_state: &Arc<EpollSubState>,
) {
    if !event.events().contains(EpollType::EPOLLOUT) {
        return;
    }

    // Some fd kinds are effectively writable immediately (for example eventfd-like
    // notifications and pipe write-ends), but may not emit a writable transition.
    // Prime EPOLLOUT once at registration so level-triggered epoll can observe them.
    let writable_now = matches!(
        fd_guard.mode,
        InodeValFilePollGuardMode::EventNotifications(_) | InodeValFilePollGuardMode::PipeTx { .. }
    );

    if !writable_now {
        return;
    }

    sub_state
        .pending_bits
        .fetch_or(WRITABLE_BIT, Ordering::AcqRel);
    if sub_state.mark_enqueued() {
        epoll_state.enqueue_ready(key, sub_state.registration_id());
    }
}

/// Re-enqueues a subscription if new pending bits arrived during/after consumer drain.
fn repair_ready_queue_after_drain(
    epoll_state: &Arc<EpollState>,
    key: EpollSubscriptionKey,
    sub_state: &Arc<EpollSubState>,
) {
    if sub_state.pending_bits() != 0 && sub_state.mark_enqueued() {
        epoll_state.enqueue_ready(key, sub_state.registration_id());
    }
}

/// Drains ready items into `(EpollFd, readiness)` events up to `maxevents`.
///
/// This is the consumer hot path used by `epoll_wait`. It is designed to be:
/// - O(number of dequeued ready items)
/// - tolerant of stale queue entries
/// - race-safe with producers setting bits concurrently
pub(crate) fn drain_ready_events(
    epoll_state: &Arc<EpollState>,
    maxevents: usize,
) -> Vec<(EpollFd, EpollType)> {
    let mut ret: Vec<(EpollFd, EpollType)> = Vec::new();
    while ret.len() < maxevents {
        let Some(item) = epoll_state.dequeue_ready() else {
            break;
        };
        let Some(sub_state) = epoll_state.subscription(item.key) else {
            continue;
        };

        if sub_state.registration_id() != item.registration_id {
            continue;
        }

        let bits = sub_state.take_pending_bits();
        sub_state.clear_enqueued();

        if bits == 0 {
            repair_ready_queue_after_drain(epoll_state, item.key, &sub_state);
            continue;
        }

        let bits = sub_state.validate_current_level_bits(bits);
        if bits == 0 {
            repair_ready_queue_after_drain(epoll_state, item.key, &sub_state);
            continue;
        }

        let event = sub_state.fd_meta();
        let mut undispatched_bits = bits & epoll_mask_to_pending_bits(event.events());
        for readiness in pending_bits_to_events(bits, event.events()) {
            if ret.len() >= maxevents {
                break;
            }
            ret.push((event.clone(), readiness));
            if let Some(bit) = epoll_type_to_pending_bit(readiness) {
                undispatched_bits &= !bit;
            }
        }

        if undispatched_bits != 0 {
            sub_state
                .pending_bits
                .fetch_or(undispatched_bits, Ordering::AcqRel);
        }
        repair_ready_queue_after_drain(epoll_state, item.key, &sub_state);

        if ret.len() >= maxevents {
            break;
        }
    }
    ret
}

/// Waits until at least one ready event can be drained.
///
/// `tokio::Notify` requires the waiter to be enabled before the queue is
/// checked. Otherwise a producer can enqueue readiness and call `notify_one`
/// after an empty drain but before the `Notified` future is registered.
pub(crate) async fn wait_for_ready_events(
    epoll_state: &Arc<EpollState>,
    maxevents: usize,
) -> Vec<(EpollFd, EpollType)> {
    loop {
        let notified = epoll_state.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let refreshed_ready_queue = epoll_state.refresh_level_readiness();
        let ret = drain_ready_events(epoll_state, maxevents);
        if !ret.is_empty() {
            return ret;
        }
        if refreshed_ready_queue {
            continue;
        }
        if epoll_state.is_closed() {
            return Vec::new();
        }

        notified.as_mut().await;
    }
}

#[derive(Debug)]
struct EpollHandler {
    /// Exact numeric-fd/open-file-description subscription identity.
    key: EpollSubscriptionKey,
    /// Parent epoll state for queueing and wakeups.
    epoll_state: Weak<EpollState>,
    /// Per-subscription state updated by interest callbacks.
    sub_state: Weak<EpollSubState>,
}

impl EpollHandler {
    fn new(
        key: EpollSubscriptionKey,
        epoll_state: &Arc<EpollState>,
        sub_state: &Arc<EpollSubState>,
    ) -> Box<Self> {
        Box::new(Self {
            key,
            epoll_state: Arc::downgrade(epoll_state),
            sub_state: Arc::downgrade(sub_state),
        })
    }
}

impl Drop for EpollHandler {
    fn drop(&mut self) {
        let Some(epoll_state) = self.epoll_state.upgrade() else {
            return;
        };
        let Some(sub_state) = self.sub_state.upgrade() else {
            return;
        };
        epoll_state.remove_if_same(self.key, &sub_state);
    }
}

impl InterestHandler for EpollHandler {
    /// Producer path:
    /// set pending bits, enqueue once, and wake one waiter.
    fn push_interest(&mut self, interest: InterestType) {
        let Some(sub_state) = self.sub_state.upgrade() else {
            return;
        };
        let Some(epoll_state) = self.epoll_state.upgrade() else {
            return;
        };
        if !sub_state.is_active() {
            return;
        }
        let bit = interest_to_pending_bit(interest);
        if !sub_state.set_pending(bit) {
            return;
        }

        if sub_state.mark_enqueued() {
            epoll_state.enqueue_ready(self.key, sub_state.registration_id());
        }
    }

    /// Clears one readiness bit from this subscription only.
    fn pop_interest(&mut self, interest: InterestType) -> bool {
        let Some(sub_state) = self.sub_state.upgrade() else {
            return false;
        };
        let bit = interest_to_pending_bit(interest);
        let old = sub_state.pending_bits.fetch_and(!bit, Ordering::AcqRel);
        (old & bit) != 0
    }

    /// Checks whether this subscription currently has a readiness bit set.
    fn has_interest(&self, interest: InterestType) -> bool {
        let Some(sub_state) = self.sub_state.upgrade() else {
            return false;
        };
        let bit = interest_to_pending_bit(interest);
        (sub_state.pending_bits() & bit) != 0
    }
}

/// Registers an epoll interest handler on the watched fd and returns a guard.
///
/// `None` means the fd kind does not support handler attachment for epoll.
pub(crate) fn register_epoll_handler(
    fd_entry: &Fd,
    key: EpollSubscriptionKey,
    event: &EpollFd,
    epoll_state: Arc<EpollState>,
    sub_state: Arc<EpollSubState>,
) -> Result<Option<EpollJoinGuard>, Errno> {
    let mut type_ = Eventtype::FdRead;
    let mut peb = PollEventBuilder::new();
    if event.events().contains(EpollType::EPOLLOUT) {
        type_ = Eventtype::FdWrite;
        peb = peb.add(PollEvent::PollOut);
    }
    if event.events().contains(EpollType::EPOLLIN) {
        type_ = Eventtype::FdRead;
        peb = peb.add(PollEvent::PollIn);
    }
    // EPOLLERR/EPOLLHUP are always delivered by epoll regardless of requested mask.
    peb = peb.add(PollEvent::PollError);
    peb = peb.add(PollEvent::PollHangUp);

    let s = Subscription {
        userdata: event.data2(),
        type_,
        data: SubscriptionUnion {
            fd_readwrite: SubscriptionFsReadwrite {
                file_descriptor: event.fd(),
            },
        },
    };

    let requires_access = match s.type_ {
        Eventtype::FdRead => Rights::FD_READ,
        Eventtype::FdWrite => Rights::FD_WRITE,
        _ => Rights::empty(),
    };
    if !(fd_entry.inner.rights.contains(Rights::POLL_FD_READWRITE)
        && fd_entry.inner.rights.contains(requires_access))
    {
        return Err(Errno::Access);
    }
    let fd_guard = {
        let guard = fd_entry.inode.read();
        InodeValFilePollGuard::new(event.fd(), peb.build(), s, &guard).ok_or(Errno::Badf)?
    };

    match &fd_guard.mode {
        InodeValFilePollGuardMode::File(_) => {
            // Intentionally ignored, epoll doesn't work with files
            return Ok(None);
        }
        InodeValFilePollGuardMode::PipeTx { .. } => {
            // The sending end of a pipe can't have an interest handler, since we
            // only support "readable" interest on pipes; they're considered to
            // always be writable.
            prime_immediate_writable_if_applicable(key, event, &fd_guard, &epoll_state, &sub_state);
            return Ok(Some(EpollJoinGuard::new(fd_guard, None)));
        }
        _ => {}
    }

    // One source may feed multiple epolls and multiple dup-backed numeric fds.
    // The OFD-owned fanout installs once on the source and gives this
    // subscription an independently removable handler token.
    let fanout = fd_entry.inner.ofd.interest_fanout();
    let handler_registration = fanout.register(EpollHandler::new(key, &epoll_state, &sub_state));
    match &fd_guard.mode {
        InodeValFilePollGuardMode::Socket { inner, .. } => {
            let mut inner = inner.protected.write().unwrap();
            inner
                .set_handler(Box::new(fanout.clone()))
                .map_err(net_error_into_io_err)?;
        }
        InodeValFilePollGuardMode::EventNotifications(inner) => {
            inner.set_interest_handler(Box::new(fanout.clone()));
        }
        InodeValFilePollGuardMode::DuplexPipe { pipe } => {
            let inner = pipe.write().unwrap();
            inner.set_interest_handler(Box::new(fanout.clone()));
        }
        InodeValFilePollGuardMode::PipeRx { rx } => {
            let inner = rx.write().unwrap();
            inner.set_interest_handler(Box::new(fanout.clone()));
        }
        InodeValFilePollGuardMode::File(_) | InodeValFilePollGuardMode::PipeTx { .. } => {
            unreachable!("non-handler fd kinds returned above")
        }
    }

    prime_immediate_writable_if_applicable(key, event, &fd_guard, &epoll_state, &sub_state);

    Ok(Some(EpollJoinGuard::new(
        fd_guard,
        Some(handler_registration),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::socket::{InodeSocket, InodeSocketKind};
    use std::{
        io::Write,
        net::{Ipv4Addr, SocketAddr},
        sync::{Barrier, RwLock},
        task::{Context, Poll},
        thread,
    };
    use virtual_fs::Pipe;
    use virtual_mio::InterestHandler;
    use virtual_net::{
        NetworkError, Result as NetResult, VirtualIoSource, VirtualTcpListener, VirtualTcpSocket,
    };

    #[derive(Debug)]
    struct PendingTcpListener;

    impl VirtualIoSource for PendingTcpListener {
        fn remove_handler(&mut self) {}

        fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<NetResult<usize>> {
            Poll::Pending
        }

        fn poll_write_ready(&mut self, _cx: &mut Context<'_>) -> Poll<NetResult<usize>> {
            Poll::Pending
        }
    }

    impl VirtualTcpListener for PendingTcpListener {
        fn try_accept(&mut self) -> NetResult<(Box<dyn VirtualTcpSocket + Sync>, SocketAddr)> {
            Err(NetworkError::WouldBlock)
        }

        fn set_handler(
            &mut self,
            _handler: Box<dyn InterestHandler + Send + Sync>,
        ) -> NetResult<()> {
            Ok(())
        }

        fn addr_local(&self) -> NetResult<SocketAddr> {
            Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        }

        fn set_ttl(&mut self, _ttl: u8) -> NetResult<()> {
            Ok(())
        }

        fn ttl(&self) -> NetResult<u8> {
            Ok(64)
        }
    }

    fn test_epoll_event_ctl(fd: WasiFd) -> EpollEventCtl {
        EpollEventCtl {
            events: EpollType::EPOLLIN,
            ptr: 77,
            fd,
            data1: 88,
            data2: 99,
        }
    }

    fn test_key(fd: WasiFd) -> EpollSubscriptionKey {
        EpollSubscriptionKey::new(fd, 10_000 + u64::from(fd))
    }

    fn test_epoll_handler(fd: WasiFd) -> (Arc<EpollState>, Arc<EpollSubState>, Box<EpollHandler>) {
        let epoll_state = Arc::new(EpollState::new());
        let sub_state = Arc::new(EpollSubState::new(
            EpollFd::new(
                EpollType::EPOLLIN
                    | EpollType::EPOLLOUT
                    | EpollType::EPOLLERR
                    | EpollType::EPOLLHUP,
                0,
                fd,
                0,
                0,
            ),
            1,
        ));
        let handler = EpollHandler::new(test_key(fd), &epoll_state, &sub_state);
        (epoll_state, sub_state, handler)
    }

    fn test_sub_state(fd: WasiFd, generation: u64) -> Arc<EpollSubState> {
        Arc::new(EpollSubState::new(
            EpollFd::new(
                EpollType::EPOLLIN
                    | EpollType::EPOLLOUT
                    | EpollType::EPOLLERR
                    | EpollType::EPOLLHUP,
                0,
                fd,
                0,
                0,
            ),
            generation,
        ))
    }

    fn test_pipe_tx_join(fd: WasiFd) -> EpollJoinGuard {
        let (tx, _rx) = Pipe::new().split();
        EpollJoinGuard::new(
            InodeValFilePollGuard {
                fd,
                peb: PollEventBuilder::new().build(),
                subscription: Subscription {
                    userdata: 0,
                    type_: Eventtype::FdRead,
                    data: SubscriptionUnion {
                        fd_readwrite: SubscriptionFsReadwrite {
                            file_descriptor: fd,
                        },
                    },
                },
                mode: InodeValFilePollGuardMode::PipeTx {
                    tx: Arc::new(RwLock::new(Box::new(tx))),
                },
            },
            None,
        )
    }

    #[test]
    fn epoll_fd_from_event_ctl_uses_explicit_fd() {
        let event = test_epoll_event_ctl(1234);
        let epoll_fd = EpollFd::from_event_ctl(5678, &event);
        assert_eq!(epoll_fd.fd(), 5678);
        assert_eq!(epoll_fd.ptr(), 77);
        assert_eq!(epoll_fd.data1(), 88);
        assert_eq!(epoll_fd.data2(), 99);
        assert_eq!(epoll_fd.events(), EpollType::EPOLLIN);
    }

    #[test]
    fn epoll_handler_pop_interest_is_scoped_to_fd() {
        let epoll_state = Arc::new(EpollState::new());
        let sub_state1 = Arc::new(EpollSubState::new(
            EpollFd::new(EpollType::EPOLLIN, 0, 10, 0, 0),
            1,
        ));
        let sub_state2 = Arc::new(EpollSubState::new(
            EpollFd::new(EpollType::EPOLLIN, 0, 11, 0, 0),
            1,
        ));
        let mut handler1 = EpollHandler::new(test_key(10), &epoll_state, &sub_state1);
        let mut handler2 = EpollHandler::new(test_key(11), &epoll_state, &sub_state2);

        handler1.push_interest(InterestType::Readable);
        handler2.push_interest(InterestType::Readable);

        assert!(handler1.has_interest(InterestType::Readable));
        assert!(handler2.has_interest(InterestType::Readable));

        assert!(handler1.pop_interest(InterestType::Readable));
        assert!(!handler1.has_interest(InterestType::Readable));
        assert!(
            handler2.has_interest(InterestType::Readable),
            "popping one fd interest must not clear another fd with the same readiness"
        );

        assert!(sub_state1.pending_bits() == 0);
        assert!(sub_state2.pending_bits() != 0);
        assert_eq!(epoll_state.ready.lock().unwrap().len(), 2);
    }

    #[test]
    fn epoll_handler_dedupes_queue_until_consumer_drains() {
        let (epoll_state, sub_state, mut handler) = test_epoll_handler(7);

        handler.push_interest(InterestType::Readable);
        handler.push_interest(InterestType::Readable);
        handler.push_interest(InterestType::Writable);

        assert_eq!(
            epoll_state.ready.lock().unwrap().len(),
            1,
            "multiple pushes while enqueued must keep a single queue entry"
        );
        assert!(handler.has_interest(InterestType::Readable));
        assert!(handler.has_interest(InterestType::Writable));

        epoll_state.ready.lock().unwrap().pop_front().unwrap();
        sub_state.take_pending_bits();
        sub_state.clear_enqueued();

        handler.push_interest(InterestType::Readable);
        assert_eq!(
            epoll_state.ready.lock().unwrap().len(),
            1,
            "after drain, a new event should enqueue again"
        );
    }

    #[test]
    fn epoll_handler_does_not_retain_closed_subscription_graph() {
        let (epoll_state, sub_state, mut handler) = test_epoll_handler(8);
        let epoll_state_weak = Arc::downgrade(&epoll_state);
        let sub_state_weak = Arc::downgrade(&sub_state);

        drop(epoll_state);
        drop(sub_state);

        assert!(epoll_state_weak.upgrade().is_none());
        assert!(sub_state_weak.upgrade().is_none());
        handler.push_interest(InterestType::Readable);
        assert!(!handler.has_interest(InterestType::Readable));
        assert!(!handler.pop_interest(InterestType::Readable));
    }

    #[test]
    fn epoll_type_to_pending_bit_has_stable_mapping() {
        assert_eq!(
            epoll_type_to_pending_bit(EpollType::EPOLLIN),
            Some(READABLE_BIT)
        );
        assert_eq!(
            epoll_type_to_pending_bit(EpollType::EPOLLOUT),
            Some(WRITABLE_BIT)
        );
        assert_eq!(
            epoll_type_to_pending_bit(EpollType::EPOLLHUP),
            Some(HUP_BIT)
        );
        assert_eq!(
            epoll_type_to_pending_bit(EpollType::EPOLLERR),
            Some(ERR_BIT)
        );
    }

    #[test]
    fn interest_to_pending_bit_has_stable_mapping() {
        assert_eq!(
            interest_to_pending_bit(InterestType::Readable),
            READABLE_BIT
        );
        assert_eq!(
            interest_to_pending_bit(InterestType::Writable),
            WRITABLE_BIT
        );
        assert_eq!(interest_to_pending_bit(InterestType::Closed), HUP_BIT);
        assert_eq!(interest_to_pending_bit(InterestType::Error), ERR_BIT);
    }

    #[test]
    fn pending_bits_to_events_always_includes_hup_and_err() {
        let events = pending_bits_to_events(HUP_BIT | ERR_BIT, EpollType::EPOLLIN);
        assert_eq!(events, vec![EpollType::EPOLLHUP, EpollType::EPOLLERR]);
    }

    #[test]
    fn epoll_mask_to_pending_bits_always_tracks_hup_and_err() {
        let bits = epoll_mask_to_pending_bits(EpollType::empty());
        assert_eq!(bits & HUP_BIT, HUP_BIT);
        assert_eq!(bits & ERR_BIT, ERR_BIT);
    }

    #[test]
    fn drain_ready_events_keeps_multi_fd_same_readiness_isolated() {
        let epoll_state = Arc::new(EpollState::new());

        let sub_a = test_sub_state(10, 1);
        let sub_b = test_sub_state(11, 1);
        let readable_bit = epoll_type_to_pending_bit(EpollType::EPOLLIN).unwrap();

        sub_a.pending_bits.store(readable_bit, Ordering::Release);
        sub_a.enqueued.store(true, Ordering::Release);
        sub_b.pending_bits.store(readable_bit, Ordering::Release);
        sub_b.enqueued.store(true, Ordering::Release);

        epoll_state.insert_subscription(test_key(10), sub_a);
        epoll_state.insert_subscription(test_key(11), sub_b);
        epoll_state.enqueue_ready(test_key(10), 1);
        epoll_state.enqueue_ready(test_key(11), 1);

        let events = drain_ready_events(&epoll_state, 8);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0.fd(), 10);
        assert_eq!(events[1].0.fd(), 11);
        assert_eq!(events[0].1, EpollType::EPOLLIN);
        assert_eq!(events[1].1, EpollType::EPOLLIN);
    }

    #[test]
    fn drain_ready_events_requeues_undispatched_bits_when_budget_exhausted() {
        let epoll_state = Arc::new(EpollState::new());
        let sub = Arc::new(EpollSubState::new(
            EpollFd::new(EpollType::EPOLLIN | EpollType::EPOLLOUT, 0, 90, 0, 0),
            1,
        ));

        sub.pending_bits
            .store(READABLE_BIT | WRITABLE_BIT, Ordering::Release);
        sub.enqueued.store(true, Ordering::Release);
        epoll_state.insert_subscription(test_key(90), sub.clone());
        epoll_state.enqueue_ready(test_key(90), 1);

        let first = drain_ready_events(&epoll_state, 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1, EpollType::EPOLLIN);
        assert_eq!(sub.pending_bits(), WRITABLE_BIT);
        assert!(sub.enqueued.load(Ordering::Acquire));
        assert_eq!(epoll_state.ready.lock().unwrap().len(), 1);

        let second = drain_ready_events(&epoll_state, 1);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].1, EpollType::EPOLLOUT);
        assert_eq!(sub.pending_bits(), 0);
        assert!(!sub.enqueued.load(Ordering::Acquire));
        assert_eq!(epoll_state.ready.lock().unwrap().len(), 0);
    }

    #[test]
    fn drain_ready_events_drops_stale_registration_items() {
        let epoll_state = Arc::new(EpollState::new());

        let sub = test_sub_state(22, 2);
        let readable_bit = epoll_type_to_pending_bit(EpollType::EPOLLIN).unwrap();
        sub.pending_bits.store(readable_bit, Ordering::Release);
        sub.enqueued.store(true, Ordering::Release);

        epoll_state.insert_subscription(test_key(22), sub.clone());
        epoll_state.enqueue_ready(test_key(22), 1);

        let events = drain_ready_events(&epoll_state, 8);
        assert!(
            events.is_empty(),
            "stale registration items must not emit events"
        );
        assert_eq!(
            sub.pending_bits.load(Ordering::Acquire),
            readable_bit,
            "stale dequeue must not clear pending bits for current registration"
        );
    }

    #[test]
    fn refresh_level_readiness_requeues_current_pipe_readiness() {
        let epoll_state = Arc::new(EpollState::new());
        let sub = Arc::new(EpollSubState::new(
            EpollFd::new(EpollType::EPOLLIN, 0, 77, 0, 0),
            1,
        ));
        epoll_state.insert_subscription(test_key(77), sub.clone());

        let (mut tx, rx) = Pipe::new().split();
        tx.write_all(b"ready").unwrap();
        sub.add_join(EpollJoinGuard::new(
            InodeValFilePollGuard {
                fd: 77,
                peb: PollEventBuilder::new()
                    .add(PollEvent::PollIn)
                    .add(PollEvent::PollError)
                    .add(PollEvent::PollHangUp)
                    .build(),
                subscription: Subscription {
                    userdata: 0,
                    type_: Eventtype::FdRead,
                    data: SubscriptionUnion {
                        fd_readwrite: SubscriptionFsReadwrite {
                            file_descriptor: 77,
                        },
                    },
                },
                mode: InodeValFilePollGuardMode::PipeRx {
                    rx: Arc::new(RwLock::new(Box::new(rx))),
                },
            },
            None,
        ))
        .unwrap();

        epoll_state.refresh_level_readiness();

        let events = drain_ready_events(&epoll_state, 8);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.fd(), 77);
        assert_eq!(events[0].1, EpollType::EPOLLIN);
    }

    #[test]
    fn drain_ready_events_drops_stale_tcp_listener_readiness() {
        let epoll_state = Arc::new(EpollState::new());
        let sub = Arc::new(EpollSubState::new(
            EpollFd::new(EpollType::EPOLLIN, 0, 78, 0, 0),
            1,
        ));
        epoll_state.insert_subscription(test_key(78), sub.clone());

        let listener = InodeSocket::new(InodeSocketKind::TcpListener {
            socket: Box::new(PendingTcpListener),
            accept_timeout: None,
        });
        sub.add_join(EpollJoinGuard::new(
            InodeValFilePollGuard {
                fd: 78,
                peb: PollEventBuilder::new()
                    .add(PollEvent::PollIn)
                    .add(PollEvent::PollError)
                    .add(PollEvent::PollHangUp)
                    .build(),
                subscription: Subscription {
                    userdata: 0,
                    type_: Eventtype::FdRead,
                    data: SubscriptionUnion {
                        fd_readwrite: SubscriptionFsReadwrite {
                            file_descriptor: 78,
                        },
                    },
                },
                mode: InodeValFilePollGuardMode::Socket {
                    inner: listener.inner.clone(),
                },
            },
            None,
        ))
        .unwrap();
        sub.pending_bits.store(READABLE_BIT, Ordering::Release);
        sub.enqueued.store(true, Ordering::Release);
        epoll_state.enqueue_ready(test_key(78), 1);

        let events = drain_ready_events(&epoll_state, 8);
        assert!(
            events.is_empty(),
            "stale producer readiness must not be dispatched after level revalidation"
        );
        assert_eq!(sub.pending_bits(), 0);
        assert!(!sub.enqueued.load(Ordering::Acquire));
        assert_eq!(epoll_state.ready.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn wait_for_ready_events_observes_async_producer() {
        let (epoll_state, sub_state, mut handler) = test_epoll_handler(33);
        epoll_state.insert_subscription(test_key(33), sub_state);

        let producer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            handler.push_interest(InterestType::Readable);
            handler
        });

        let events = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            wait_for_ready_events(&epoll_state, 8),
        )
        .await
        .expect("waiter should wake when the producer enqueues readiness");

        let _handler = producer.await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.fd(), 33);
        assert_eq!(events[0].1, EpollType::EPOLLIN);
    }

    #[test]
    fn repair_ready_queue_after_drain_requeues_when_new_bits_arrive() {
        let epoll_state = Arc::new(EpollState::new());
        let sub = test_sub_state(44, 3);
        let writable_bit = epoll_type_to_pending_bit(EpollType::EPOLLOUT).unwrap();
        sub.pending_bits.store(writable_bit, Ordering::Release);
        sub.enqueued.store(false, Ordering::Release);

        repair_ready_queue_after_drain(&epoll_state, test_key(44), &sub);

        assert!(sub.enqueued.load(Ordering::Acquire));
        let queued = epoll_state.ready.lock().unwrap().pop_front().unwrap();
        assert_eq!(queued.key.fd(), 44);
    }

    #[test]
    fn apply_del_detaches_joins_even_if_subscription_stays_alive() {
        let epoll_state = Arc::new(EpollState::new());
        let event = test_epoll_event_ctl(55);
        let sub = Arc::new(EpollSubState::new(EpollFd::from_event_ctl(55, &event), 1));
        epoll_state.insert_subscription(test_key(55), sub.clone());

        let (tx, _rx) = Pipe::new().split();
        sub.add_join(EpollJoinGuard::new(
            InodeValFilePollGuard {
                fd: 55,
                peb: PollEventBuilder::new().build(),
                subscription: Subscription {
                    userdata: 0,
                    type_: Eventtype::FdRead,
                    data: SubscriptionUnion {
                        fd_readwrite: SubscriptionFsReadwrite {
                            file_descriptor: 55,
                        },
                    },
                },
                mode: InodeValFilePollGuardMode::PipeTx {
                    tx: Arc::new(RwLock::new(Box::new(tx))),
                },
            },
            None,
        ))
        .unwrap();

        let leaked_ref = sub.clone();
        assert_eq!(leaked_ref.join_count(), 1);

        epoll_state.apply_del(test_key(55)).unwrap();

        assert_eq!(leaked_ref.join_count(), 0);
    }

    #[test]
    fn add_join_racing_epoll_final_close_cannot_retain_guard() {
        // Exercise both valid mutex orderings repeatedly: either ADD attaches
        // first and close drains it, or close wins and ADD rejects the guard.
        for iteration in 0..64 {
            let state = Arc::new(EpollState::new());
            let key = EpollSubscriptionKey::new(56, 50_000 + iteration);
            let (_, subscription) = state.prepare_add(key, &test_epoll_event_ctl(56)).unwrap();
            let barrier = Arc::new(Barrier::new(3));

            let add_subscription = subscription.clone();
            let add_barrier = barrier.clone();
            let add = thread::spawn(move || {
                add_barrier.wait();
                drop(add_subscription.add_join(test_pipe_tx_join(56)));
            });

            let close_state = state.clone();
            let close_barrier = barrier.clone();
            let close = thread::spawn(move || {
                close_barrier.wait();
                close_state.close();
            });

            barrier.wait();
            add.join().unwrap();
            close.join().unwrap();

            assert!(state.is_closed());
            assert!(!subscription.is_active());
            assert_eq!(subscription.join_count(), 0);
        }
    }

    #[test]
    fn readiness_enqueue_racing_epoll_final_close_leaves_queue_drained() {
        for iteration in 0..64 {
            let state = Arc::new(EpollState::new());
            let key = EpollSubscriptionKey::new(57, 60_000 + iteration);
            let (_, subscription) = state.prepare_add(key, &test_epoll_event_ctl(57)).unwrap();
            let mut handler = EpollHandler::new(key, &state, &subscription);
            let barrier = Arc::new(Barrier::new(3));

            let push_barrier = barrier.clone();
            let push = thread::spawn(move || {
                push_barrier.wait();
                handler.push_interest(InterestType::Readable);
                handler
            });

            let close_state = state.clone();
            let close_barrier = barrier.clone();
            let close = thread::spawn(move || {
                close_barrier.wait();
                close_state.close();
            });

            barrier.wait();
            let _handler = push.join().unwrap();
            close.join().unwrap();

            assert!(state.is_closed());
            assert!(state.ready.lock().unwrap().is_empty());
            assert_eq!(state.subscription_count(), 0);
            assert!(!subscription.is_active());
        }
    }

    #[test]
    fn ofd_aware_keys_allow_dup_backed_old_watch_and_reused_numeric_fd() {
        let state = Arc::new(EpollState::new());
        let old_key = EpollSubscriptionKey::new(5, 1001);
        let new_key = EpollSubscriptionKey::new(5, 1002);
        let mut old_event = test_epoll_event_ctl(5);
        old_event.data1 = 1;
        let mut new_event = test_epoll_event_ctl(5);
        new_event.data1 = 2;
        let (_, old_sub) = state.prepare_add(old_key, &old_event).unwrap();
        let (_, new_sub) = state.prepare_add(new_key, &new_event).unwrap();

        old_sub.pending_bits.store(READABLE_BIT, Ordering::Release);
        old_sub.enqueued.store(true, Ordering::Release);
        new_sub.pending_bits.store(READABLE_BIT, Ordering::Release);
        new_sub.enqueued.store(true, Ordering::Release);
        state.enqueue_ready(old_key, old_sub.registration_id());
        state.enqueue_ready(new_key, new_sub.registration_id());

        let events = drain_ready_events(&state, 8);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|(event, _)| event.fd() == 5));
        let payloads = events
            .iter()
            .map(|(event, _)| event.data1())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(payloads, std::collections::HashSet::from([1, 2]));
    }

    #[test]
    fn del_add_same_ofd_key_cannot_replay_stale_ready_item() {
        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(6, 2001);
        let mut old_event = test_epoll_event_ctl(6);
        old_event.data1 = 1;
        let (_, old_sub) = state.prepare_add(key, &old_event).unwrap();
        old_sub.pending_bits.store(READABLE_BIT, Ordering::Release);
        old_sub.enqueued.store(true, Ordering::Release);
        state.enqueue_ready(key, old_sub.registration_id());
        state.apply_del(key).unwrap();

        let mut new_event = test_epoll_event_ctl(6);
        new_event.data1 = 2;
        let (_, new_sub) = state.prepare_add(key, &new_event).unwrap();
        new_sub.pending_bits.store(READABLE_BIT, Ordering::Release);
        new_sub.enqueued.store(true, Ordering::Release);
        state.enqueue_ready(key, new_sub.registration_id());

        let events = drain_ready_events(&state, 8);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.data1(), 2);
    }

    #[test]
    fn delayed_old_handler_drop_cannot_remove_replacement_subscription() {
        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(7, 3001);
        let (_, old_sub) = state.prepare_add(key, &test_epoll_event_ctl(7)).unwrap();
        let old_handler = EpollHandler::new(key, &state, &old_sub);
        state.apply_del(key).unwrap();
        let (_, replacement) = state.prepare_add(key, &test_epoll_event_ctl(7)).unwrap();

        drop(old_handler);

        assert!(state.contains_exact_subscription(key, &replacement));
        assert!(replacement.is_active());
    }

    #[test]
    fn failed_older_mod_cannot_rollback_over_later_subscription() {
        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(71, 7001);
        let (_, original) = state.prepare_add(key, &test_epoll_event_ctl(71)).unwrap();
        let (_, first_provisional, replaced_original) =
            state.prepare_mod(key, &test_epoll_event_ctl(72)).unwrap();
        assert!(Arc::ptr_eq(&original, &replaced_original));

        // Force the exact historical interleave: an older MOD is between map
        // publication and source installation while a later MOD replaces it.
        let later_published = Arc::new(Barrier::new(2));
        let later_state = state.clone();
        let later_barrier = later_published.clone();
        let first_for_later = first_provisional.clone();
        let later = thread::spawn(move || {
            let (_, later_subscription, replaced_first) = later_state
                .prepare_mod(key, &test_epoll_event_ctl(73))
                .unwrap();
            assert!(Arc::ptr_eq(&replaced_first, &first_for_later));
            replaced_first.deactivate_and_detach();
            later_barrier.wait();
            later_subscription
        });

        later_published.wait();
        let later_subscription = later.join().unwrap();

        // The first operation now reports a source-install failure. Its
        // rollback must be conditional on exact identity and restoration must
        // not overwrite the later successful registration.
        assert!(!state.rollback_registration(key, &first_provisional));
        assert!(matches!(
            state.prepare_restore(key, replaced_original.fd_meta()),
            Err(Errno::Exist)
        ));
        assert!(state.contains_exact_subscription(key, &later_subscription));
        assert!(later_subscription.is_active());
    }

    #[test]
    fn fanout_delivers_to_two_epolls_and_removing_one_keeps_the_other() {
        let first_state = Arc::new(EpollState::new());
        let second_state = Arc::new(EpollState::new());
        let first_key = EpollSubscriptionKey::new(8, 4001);
        let second_key = EpollSubscriptionKey::new(9, 4001);
        let (_, first_sub) = first_state
            .prepare_add(first_key, &test_epoll_event_ctl(8))
            .unwrap();
        let (_, second_sub) = second_state
            .prepare_add(second_key, &test_epoll_event_ctl(9))
            .unwrap();
        let mut fanout = virtual_mio::InterestHandlerFanout::default();
        let first_registration =
            fanout.register(EpollHandler::new(first_key, &first_state, &first_sub));
        let _second_registration =
            fanout.register(EpollHandler::new(second_key, &second_state, &second_sub));

        fanout.push_interest(InterestType::Readable);
        assert_eq!(drain_ready_events(&first_state, 8).len(), 1);
        assert_eq!(drain_ready_events(&second_state, 8).len(), 1);

        drop(first_registration);
        assert_eq!(first_state.subscription_count(), 0);
        assert_eq!(fanout.handler_count(), 1);
        fanout.push_interest(InterestType::Readable);
        assert!(drain_ready_events(&first_state, 8).is_empty());
        assert_eq!(drain_ready_events(&second_state, 8).len(), 1);
    }
}
