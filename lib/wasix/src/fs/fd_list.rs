//! A very simple data structure for holding the FDs a WASI process is using.
//! Keeps track of the first unused (i.e. freed) FD, which is slightly faster
//! than doing a linear search of the entire array each time.
//! Note, The Unix spec requires newly allocated FDs to always be the
//! lowest-numbered FD available.

use super::fd::{Fd, FdInner};
use wasmer_wasix_types::wasi::Fd as WasiFd;

#[derive(Debug)]
pub struct FdList {
    fds: Vec<Option<Fd>>,
    first_free: Option<usize>,
}

pub struct FdListIterator<'a> {
    fds_iterator: core::slice::Iter<'a, Option<Fd>>,
    idx: usize,
}

pub struct FdListIteratorMut<'a> {
    fds_iterator: core::slice::IterMut<'a, Option<Fd>>,
    idx: usize,
}

impl Default for FdList {
    fn default() -> Self {
        Self::new()
    }
}

// TODO: rename all functions to something more sensible after all code is migrated
impl FdList {
    pub fn new() -> Self {
        Self {
            fds: vec![],
            first_free: None,
        }
    }

    pub fn next_free_fd(&self) -> WasiFd {
        match self.first_free {
            Some(i) => i as WasiFd,
            None => self.last_fd().map(|i| i + 1).unwrap_or(0),
        }
    }

    pub fn last_fd(&self) -> Option<WasiFd> {
        self.fds
            .iter()
            .rev()
            .position(|fd| fd.is_some())
            .map(|idx| (self.fds.len() - idx - 1) as WasiFd)
    }

    pub fn get(&self, idx: WasiFd) -> Option<&Fd> {
        self.fds.get(idx as usize).and_then(|x| x.as_ref())
    }

    pub fn get_mut(&mut self, idx: WasiFd) -> Option<&mut FdInner> {
        self.fds
            .get_mut(idx as usize)
            .and_then(|x| x.as_mut())
            .map(|x| &mut x.inner)
    }

    pub fn insert_first_free(&mut self, fd: Fd) -> WasiFd {
        fd.acquire_descriptor();
        match self.first_free {
            Some(free) => {
                assert!(self.fds[free].is_none());

                self.fds[free] = Some(fd);

                self.first_free = self.first_free_after(free as WasiFd + 1);

                free as WasiFd
            }
            None => {
                self.fds.push(Some(fd));
                (self.fds.len() - 1) as WasiFd
            }
        }
    }

    pub fn insert_first_free_after(&mut self, fd: Fd, after_or_equal: WasiFd) -> WasiFd {
        match self.first_free {
            // We're shorter than `after`, need to extend the list regardless of whether we have holes
            _ if self.fds.len() < after_or_equal as usize => {
                if !self.insert(true, after_or_equal, fd) {
                    panic!(
                        "Internal error in FdList - expected {after_or_equal} to be unoccupied since the list wasn't long enough"
                    );
                }
                after_or_equal
            }

            // First free hole is suitable, we can insert there
            Some(free) if free >= after_or_equal as usize => self.insert_first_free(fd),

            // No holes, and we're longer than `after`, so insert at the end
            None if self.fds.len() >= after_or_equal as usize => self.insert_first_free(fd),

            // Keeping the compiler happy
            None => unreachable!("Both None cases were handled before"),

            // If there's a hole but its index is too low, we need to search
            Some(_) => {
                // This is handled by insert or insert_first_free in every other case, but not this one
                fd.acquire_descriptor();

                match self.first_free_after(after_or_equal) {
                    // Found a suitable hole, and it's guaranteed to not be the first since
                    // that's checked in the previous Some case, so filling it has no effect
                    // on self.first_free
                    Some(free) => {
                        self.fds[free] = Some(fd);
                        free as WasiFd
                    }

                    // No holes - insert at the end
                    None => {
                        self.fds.push(Some(fd));
                        (self.fds.len() - 1) as WasiFd
                    }
                }
            }
        }
    }

    fn first_free_after(&self, after_or_equal: WasiFd) -> Option<usize> {
        let skip = after_or_equal as usize;
        self.fds
            .iter()
            .skip(skip)
            .position(|fd| fd.is_none())
            .map(|idx| idx + skip)
    }

    pub fn insert(&mut self, exclusive: bool, idx: WasiFd, fd: Fd) -> bool {
        match self.insert_deferred(exclusive, idx, fd) {
            Ok(displaced) => {
                if let Some(displaced) = displaced {
                    displaced.release_descriptor();
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Inserts without finalizing a displaced descriptor. Callers holding the
    /// outer fd-map lock must drop that lock before releasing the returned fd.
    pub(crate) fn insert_deferred(
        &mut self,
        exclusive: bool,
        idx: WasiFd,
        fd: Fd,
    ) -> Result<Option<Fd>, Fd> {
        let idx = idx as usize;

        if self.fds.len() <= idx {
            if
            // if we have a first_free, it has to be before the end of the list, so
            // the only way for this to update first_free is if we don't have one at all
            self.first_free.is_none() &&
                // The target index must be at least len() + 1. If it's exactly len(),
                // it won't create a hole
                idx > self.fds.len()
            {
                self.first_free = Some(self.fds.len());
            }

            self.fds.resize(idx + 1, None);
        }

        if self.fds[idx].is_some() && exclusive {
            return Err(fd);
        }

        let displaced = self.fds[idx].take();
        fd.acquire_descriptor();
        self.fds[idx] = Some(fd);

        if self.first_free == Some(idx) {
            self.first_free = self.first_free_after(idx as WasiFd + 1);
        }

        Ok(displaced)
    }

    pub fn remove(&mut self, idx: WasiFd) -> Option<Fd> {
        let result = self.remove_deferred(idx);
        if let Some(fd) = result.as_ref() {
            fd.release_descriptor();
        }
        result
    }

    /// Removes without running last-descriptor callbacks under an outer
    /// fd-map lock.
    pub(crate) fn remove_deferred(&mut self, idx: WasiFd) -> Option<Fd> {
        let idx = idx as usize;

        let result = self.fds.get_mut(idx).and_then(|fd| fd.take());

        if result.is_some() {
            match self.first_free {
                None => self.first_free = Some(idx),
                Some(x) if x > idx => self.first_free = Some(idx),
                _ => (),
            }
        }

        result
    }

    /// Atomically moves `from` to `to` without changing the moved open-file
    /// description's descriptor count. The displaced target is returned so
    /// its final-close callbacks can run after the caller releases the outer
    /// fd-map lock.
    ///
    /// Unlike remove followed by a normal insert, this deliberately does not
    /// release and reacquire the source descriptor. That preserves both WASI
    /// renumber semantics and OFD lifetime across the move.
    pub(crate) fn renumber_deferred(&mut self, from: WasiFd, to: WasiFd) -> Result<Option<Fd>, ()> {
        if from == to {
            return self.get(from).map(|_| None).ok_or(());
        }

        let moved = self.remove_deferred(from).ok_or(())?;
        let displaced = self.remove_deferred(to);
        self.insert_moved(to, moved);
        Ok(displaced)
    }

    /// Inserts an fd whose descriptor ownership is already accounted for.
    fn insert_moved(&mut self, idx: WasiFd, fd: Fd) {
        let idx = idx as usize;
        if self.fds.len() <= idx {
            self.fds.resize(idx + 1, None);
        }
        debug_assert!(self.fds[idx].is_none());
        self.fds[idx] = Some(fd);

        if self.first_free == Some(idx) {
            self.first_free = self.first_free_after(idx as WasiFd + 1);
        }
    }

    pub fn clear(&mut self) {
        for fd in self.drain_deferred() {
            fd.release_descriptor();
        }
    }

    /// Drains the map without finalizing descriptor lifecycles.
    pub(crate) fn drain_deferred(&mut self) -> Vec<Fd> {
        let drained = self.fds.iter_mut().filter_map(Option::take).collect();
        self.fds.clear();
        self.first_free = None;
        drained
    }

    pub fn iter(&self) -> FdListIterator<'_> {
        FdListIterator {
            fds_iterator: self.fds.iter(),
            idx: 0,
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = WasiFd> + '_ {
        self.iter().map(|(key, _)| key)
    }

    pub fn iter_mut(&mut self) -> FdListIteratorMut<'_> {
        FdListIteratorMut {
            fds_iterator: self.fds.iter_mut(),
            idx: 0,
        }
    }
}

impl Clone for FdList {
    fn clone(&self) -> Self {
        for fd in &self.fds {
            if let Some(fd) = fd.as_ref() {
                fd.acquire_descriptor();
            }
        }

        Self {
            fds: self.fds.clone(),
            first_free: self.first_free,
        }
    }
}

impl Drop for FdList {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<'a> Iterator for FdListIterator<'a> {
    type Item = (WasiFd, &'a Fd);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.fds_iterator.next() {
                None => return None,

                Some(None) => {
                    self.idx += 1;
                    continue;
                }

                Some(Some(fd)) => {
                    let wasi_fd = self.idx as WasiFd;
                    self.idx += 1;
                    return Some((wasi_fd, fd));
                }
            }
        }
    }
}

impl<'a> Iterator for FdListIteratorMut<'a> {
    type Item = (WasiFd, &'a mut FdInner);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.fds_iterator.next() {
                None => return None,

                Some(None) => {
                    self.idx += 1;
                    continue;
                }

                Some(Some(fd)) => {
                    let wasi_fd = self.idx as WasiFd;
                    self.idx += 1;
                    return Some((wasi_fd, &mut fd.inner));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        borrow::Cow,
        io,
        sync::{
            Arc, RwLock,
            atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
        },
    };

    use assert_panic::assert_panic;
    use wasmer_wasix_types::wasi::{EpollEventCtl, EpollType, Fdflags, Fdflagsext, Rights};

    use crate::fs::{
        Inode, InodeGuard, InodeVal, Kind,
        fd::{DirectorySyncHandle, FdInner, OpenFileDescription},
    };
    use crate::os::epoll::{EpollState, EpollSubscriptionKey};

    use super::{Fd, FdList, WasiFd};
    use virtual_fs::VirtualDirectory;

    #[derive(Debug)]
    struct CountingDirectory {
        syncs: Arc<AtomicUsize>,
    }

    impl VirtualDirectory for CountingDirectory {
        fn has_blocking_sync_all_to_disk(&self) -> bool {
            true
        }

        fn sync_all_to_disk_blocking(&self) -> io::Result<()> {
            self.syncs.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn useless_fd(n: u16) -> Fd {
        fd_with_kind(n, Kind::Buffer { buffer: vec![] })
    }

    fn fd_with_kind(n: u16, kind: Kind) -> Fd {
        Fd {
            open_flags: 0,
            inode: InodeGuard {
                ino: Inode(0),
                inner: Arc::new(InodeVal {
                    is_preopened: false,
                    kind: RwLock::new(kind),
                    name: RwLock::new(Cow::Borrowed("")),
                    stat: RwLock::new(Default::default()),
                }),
                open_handles: Arc::new(AtomicI32::new(0)),
            },
            is_stdio: false,
            inner: FdInner {
                offset: Arc::new(AtomicU64::new(0)),
                ofd: OpenFileDescription::new(),
                rights: Rights::empty(),
                rights_inheriting: Rights::empty(),
                flags: Fdflags::from_bits_preserve(n),
                readdir_cache: Default::default(),
                fd_flags: Fdflagsext::empty(),
            },
        }
    }

    fn is_useless_fd(fd: &Fd, n: u16) -> bool {
        fd.inner.flags.bits() == n
    }

    fn is_useless_fd_inner(fd_inner: &FdInner, n: u16) -> bool {
        fd_inner.flags.bits() == n
    }

    fn assert_fds_match(l: &FdList, expected: &[(WasiFd, u16)]) {
        let mut i = l.iter();

        for e in expected {
            let next = i.next().expect("Should have a next element");
            assert_eq!(next.0, e.0);
            assert!(is_useless_fd(next.1, e.1));
        }

        assert!(i.next().is_none());
    }

    #[test]
    fn can_append_fds() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));

        assert_fds_match(&l, &[(0, 0), (1, 1)]);
    }

    #[test]
    fn can_append_in_holes() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.remove(1);
        l.remove(2);
        l.insert_first_free(useless_fd(4));

        assert_fds_match(&l, &[(0, 0), (1, 4), (3, 3)]);
    }

    #[test]
    fn can_have_holes_in_different_places() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.insert_first_free(useless_fd(4));
        l.remove(1);
        l.remove(3);
        l.insert_first_free(useless_fd(5));
        l.insert_first_free(useless_fd(6));

        assert_fds_match(&l, &[(0, 0), (1, 5), (2, 2), (3, 6), (4, 4)]);
    }

    #[test]
    fn hole_moves_back_correctly() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.remove(3);
        assert_eq!(l.first_free, Some(3));
        l.remove(1);
        assert_eq!(l.first_free, Some(1));
        l.insert_first_free(useless_fd(4));

        assert_fds_match(&l, &[(0, 0), (1, 4), (2, 2)]);
    }

    #[test]
    fn insert_at_first_free_updates_first_free() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.remove(1);
        l.remove(2);
        assert!(l.insert(true, 1, useless_fd(4)));
        assert_eq!(l.first_free, Some(2));

        assert_fds_match(&l, &[(0, 0), (1, 4), (3, 3)]);
    }

    #[test]
    fn next_and_last_fd_reported_correctly() {
        let mut l = FdList::new();

        assert_eq!(l.next_free_fd(), 0);
        assert_eq!(l.last_fd(), None);

        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));

        assert_eq!(l.next_free_fd(), 2);
        assert_eq!(l.last_fd(), Some(1));

        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));

        assert_eq!(l.next_free_fd(), 4);
        assert_eq!(l.last_fd(), Some(3));

        l.remove(3);

        assert_eq!(l.next_free_fd(), 3);
        assert_eq!(l.last_fd(), Some(2));

        l.remove(1);

        assert_eq!(l.next_free_fd(), 1);
        assert_eq!(l.last_fd(), Some(2));
    }

    #[test]
    fn get_works() {
        let mut l = FdList::new();

        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.insert_first_free(useless_fd(4));
        l.remove(1);
        l.remove(3);

        assert!(l.get(1).is_none());
        assert!(is_useless_fd(l.get(2).unwrap(), 2));

        let at_4 = l.get_mut(4).unwrap();
        assert!(is_useless_fd_inner(at_4, 4));
        at_4.flags = Fdflags::from_bits_preserve(5); // Update the "useless FD" number without changing the InodeGuard
        assert!(is_useless_fd(l.get(4).unwrap(), 5));

        assert!(l.get(10).is_none());
        assert!(l.get_mut(10).is_none());
    }

    #[test]
    fn insert_at_works() {
        let mut l = FdList::new();

        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.remove(1);

        assert!(l.insert(false, 2, useless_fd(3)));
        assert!(is_useless_fd(l.get(2).unwrap(), 3));

        assert!(!l.insert(true, 2, useless_fd(4)));
        assert!(is_useless_fd(l.get(2).unwrap(), 3));

        assert!(l.insert(true, 1, useless_fd(5)));
        assert!(is_useless_fd(l.get(1).unwrap(), 5));
    }

    #[test]
    fn insert_at_can_insert_beyond_end_of_list() {
        let mut l = FdList::new();

        l.insert_first_free(useless_fd(0));

        assert!(l.insert(false, 1, useless_fd(1)));
        assert!(is_useless_fd(l.get(1).unwrap(), 1));

        // Extending by exactly one element shouldn't change first_free
        assert_eq!(l.last_fd(), Some(1));
        assert_eq!(l.next_free_fd(), 2);
        assert!(l.first_free.is_none());

        // Now create a hole
        assert!(l.insert(false, 5, useless_fd(5)));
        assert!(is_useless_fd(l.get(5).unwrap(), 5));

        for i in 2..=4 {
            assert!(l.get(i).is_none());
        }

        // Creating a hole should update first_free
        assert_eq!(l.last_fd(), Some(5));
        assert_eq!(l.next_free_fd(), 2);
        assert_eq!(l.first_free, Some(2));
    }

    #[test]
    fn insert_first_free_after_beyond_end_of_empty_list() {
        let mut l = FdList::new();
        assert_eq!(l.insert_first_free_after(useless_fd(1), 5), 5);
        assert!(is_useless_fd(l.get(5).unwrap(), 1));
    }

    #[test]
    fn insert_first_free_after_beyond_end_of_non_empty_list() {
        let mut l = FdList::new();
        l.insert(false, 0, useless_fd(0));
        assert_eq!(l.insert_first_free_after(useless_fd(1), 5), 5);
        assert!(is_useless_fd(l.get(5).unwrap(), 1));
    }

    #[test]
    fn insert_first_free_after_beyond_end_of_non_empty_list_with_hole() {
        let mut l = FdList::new();
        l.insert(false, 0, useless_fd(0));
        l.insert(false, 2, useless_fd(2));
        assert_eq!(l.insert_first_free_after(useless_fd(1), 5), 5);
        assert!(is_useless_fd(l.get(5).unwrap(), 1));
    }

    #[test]
    fn insert_first_free_after_behind_hole() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.remove(2).unwrap();
        assert_eq!(l.insert_first_free_after(useless_fd(5), 1), 2);
        assert!(is_useless_fd(l.get(2).unwrap(), 5));
    }

    #[test]
    fn insert_first_free_after_behind_end_without_hole() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        assert_eq!(l.insert_first_free_after(useless_fd(5), 2), 4);
        assert!(is_useless_fd(l.get(4).unwrap(), 5));
    }

    #[test]
    fn insert_first_free_after_between_hole_and_end_without_other_hole() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.insert_first_free(useless_fd(4));
        l.remove(1).unwrap();
        assert_eq!(l.insert_first_free_after(useless_fd(5), 2), 5);
        assert!(is_useless_fd(l.get(5).unwrap(), 5));
    }

    #[test]
    fn insert_first_free_after_between_hole_and_end_with_other_hole() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.insert_first_free(useless_fd(3));
        l.insert_first_free(useless_fd(4));
        l.remove(1).unwrap();
        l.remove(3).unwrap();
        assert_eq!(l.insert_first_free_after(useless_fd(5), 2), 3);
        assert!(is_useless_fd(l.get(3).unwrap(), 5));
    }

    #[test]
    fn remove_works() {
        let mut l = FdList::new();

        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));

        assert!(is_useless_fd(&l.remove(1).unwrap(), 1));
        assert!(l.remove(1).is_none());
        assert!(l.remove(100000).is_none());
    }

    #[test]
    fn clear_works() {
        let mut l = FdList::new();

        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));
        l.insert_first_free(useless_fd(2));
        l.remove(1);

        l.clear();

        assert_eq!(l.next_free_fd(), 0);
        assert!(l.last_fd().is_none());
        assert_eq!(l.fds.len(), 0);
        assert!(l.first_free.is_none());
    }

    #[test]
    fn iter_mut_works() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));

        let mut i = l.iter_mut();

        let next = i.next().unwrap();
        assert_eq!(next.0, 0);
        assert!(is_useless_fd_inner(next.1, 0));
        next.1.flags = Fdflags::from_bits_preserve(2); // Update the "useless FD" number without changing the InodeGuard

        let next = i.next().unwrap();
        assert_eq!(next.0, 1);
        assert!(is_useless_fd_inner(next.1, 1));

        assert!(i.next().is_none());

        assert_fds_match(&l, &[(0, 2), (1, 1)]);
    }

    #[test]
    fn open_handles_are_updated_correctly() {
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));
        l.insert_first_free(useless_fd(1));

        let fd0 = l.get(0).unwrap().clone();
        assert_eq!(fd0.inode.handle_count(), 1);

        // Try removing an FD, should drop the handle
        let fd1 = l.get(1).unwrap().clone();
        assert_eq!(fd1.inode.handle_count(), 1);
        l.remove(1).unwrap();
        assert_eq!(fd1.inode.handle_count(), 0);

        // Existing FDs should get a new handle when cloning the list
        let mut l2 = l.clone();
        assert_eq!(fd0.inode.handle_count(), 2);

        {
            // Dropping the list should drop open handles
            let l3 = l2.clone();
            assert_eq!(fd0.inode.handle_count(), 3);
            drop(l3);
            assert_eq!(fd0.inode.handle_count(), 2);
        }

        // Clearing the list should drop open handles
        l.clear();
        assert_eq!(fd0.inode.handle_count(), 1);

        // Clear the last handle, should go back to zero
        l2.clear();
        assert_eq!(fd0.inode.handle_count(), 0);

        // The descriptor now retains a trait-object directory handle.  That
        // handle deliberately makes the full descriptor conservative across
        // unwind boundaries; this test is explicitly exercising a poisoned
        // accounting invariant, so acknowledge the boundary locally instead
        // of asserting an unwind-safety contract for every filesystem.
        let fd0 = std::panic::AssertUnwindSafe(fd0);
        assert_panic!(
            fd0.0.inode.drop_one_handle(),
            &str,
            "InodeGuard handle dropped too many times"
        );

        assert_panic!(drop(fd0.0.inode.write()), String, contains "PoisonError");
    }

    #[test]
    fn untouched_open_file_description_does_not_initialize_interest_fanout() {
        let mut list = FdList::new();
        let fd = useless_fd(0);
        let description = fd.inner.ofd.clone();

        assert!(!description.interest_fanout_initialized());
        list.insert_first_free(fd);
        assert!(!description.interest_fanout_initialized());
        list.remove(0).unwrap();
        assert!(!description.interest_fanout_initialized());
    }

    #[test]
    fn remove_deferred_postpones_descriptor_finalization() {
        let mut list = FdList::new();
        let fd = useless_fd(0);
        let description = fd.inner.ofd.clone();
        list.insert_first_free(fd);
        assert_eq!(description.descriptor_count(), 1);

        let removed = list.remove_deferred(0).unwrap();
        assert_eq!(
            description.descriptor_count(),
            1,
            "fd-map mutation must not run lifecycle callbacks while its outer lock is held"
        );
        removed.release_descriptor();
        assert_eq!(description.descriptor_count(), 0);
    }

    #[test]
    fn renumber_is_an_atomic_move_and_preserves_source_descriptor_ownership() {
        let mut list = FdList::new();
        let source = useless_fd(10);
        let source_description = source.inner.ofd.clone();
        let target = useless_fd(20);
        let target_description = target.inner.ofd.clone();
        assert!(list.insert(true, 3, source));
        assert!(list.insert(true, 8, target));
        assert_eq!(source_description.descriptor_count(), 1);
        assert_eq!(target_description.descriptor_count(), 1);

        let displaced = list.renumber_deferred(3, 8).unwrap().unwrap();

        assert!(list.get(3).is_none());
        assert!(is_useless_fd(list.get(8).unwrap(), 10));
        assert_eq!(source_description.descriptor_count(), 1);
        assert_eq!(target_description.descriptor_count(), 1);
        displaced.release_descriptor();
        assert_eq!(target_description.descriptor_count(), 0);
    }

    #[test]
    fn renumber_invalid_and_same_fd_leave_the_table_unchanged() {
        let mut list = FdList::new();
        let fd = useless_fd(30);
        let description = fd.inner.ofd.clone();
        assert!(list.insert(true, 4, fd));

        assert!(list.renumber_deferred(99, 4).is_err());
        assert!(is_useless_fd(list.get(4).unwrap(), 30));
        assert_eq!(description.descriptor_count(), 1);

        assert!(list.renumber_deferred(4, 4).unwrap().is_none());
        assert!(is_useless_fd(list.get(4).unwrap(), 30));
        assert_eq!(description.descriptor_count(), 1);
        assert!(list.renumber_deferred(99, 99).is_err());
    }

    #[test]
    fn directory_sync_handle_survives_fork_clone_renumber_and_nonfinal_close() {
        let syncs = Arc::new(AtomicUsize::new(0));
        let directory = Arc::new(CountingDirectory {
            syncs: syncs.clone(),
        });
        let weak_directory = Arc::downgrade(&directory);
        let handle: DirectorySyncHandle = directory;

        let mut fd = useless_fd(50);
        fd.inner.ofd = OpenFileDescription::new_with_directory_sync(Some(Ok(handle)));
        let description = fd.inner.ofd.clone();
        let mut parent = FdList::new();
        assert!(parent.insert(true, 4, fd));
        let mut child = parent.clone();
        assert_eq!(description.descriptor_count(), 2);

        {
            let parent_handle = parent
                .get(4)
                .unwrap()
                .inner
                .ofd
                .directory_sync()
                .unwrap()
                .unwrap();
            parent_handle.sync_all_to_disk_blocking().unwrap();
        }
        assert!(child.renumber_deferred(4, 9).unwrap().is_none());
        parent.remove(4).unwrap();
        assert_eq!(description.descriptor_count(), 1);

        {
            let moved_handle = child
                .get(9)
                .unwrap()
                .inner
                .ofd
                .directory_sync()
                .unwrap()
                .unwrap();
            moved_handle.sync_all_to_disk_blocking().unwrap();
        }
        assert_eq!(syncs.load(Ordering::Relaxed), 2);

        child.remove(9).unwrap();
        assert_eq!(description.descriptor_count(), 0);
        assert!(weak_directory.upgrade().is_some());
        drop(description);
        assert!(weak_directory.upgrade().is_none());
    }

    #[test]
    fn renumber_keeps_epoll_watch_until_moved_descriptor_final_close() {
        let mut list = FdList::new();
        let fd = useless_fd(40);
        let description = fd.inner.ofd.clone();
        assert!(list.insert(true, 5, fd));

        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(5, description.id());
        let (_, subscription) = state.prepare_add(key, &readable_event(5)).unwrap();
        let registration = description
            .register_epoll(&state, &subscription, key)
            .unwrap();
        subscription
            .attach_close_registration(registration)
            .unwrap();

        assert!(list.renumber_deferred(5, 9).unwrap().is_none());
        assert!(list.get(5).is_none());
        assert!(list.get(9).is_some());
        assert_eq!(description.descriptor_count(), 1);
        assert!(state.contains_exact_subscription(key, &subscription));

        list.remove(9).unwrap();
        assert_eq!(description.descriptor_count(), 0);
        assert!(!state.contains_exact_subscription(key, &subscription));
        assert!(!subscription.is_active());
    }

    fn readable_event(fd: WasiFd) -> EpollEventCtl {
        EpollEventCtl {
            events: EpollType::EPOLLIN,
            ptr: 0,
            fd,
            data1: 0,
            data2: 0,
        }
    }

    #[test]
    fn epoll_watch_survives_nonfinal_dup_close_and_detaches_on_final_close() {
        let mut parent = FdList::new();
        let fd = useless_fd(0);
        let description = fd.inner.ofd.clone();
        parent.insert_first_free(fd);
        let mut child = parent.clone();
        assert_eq!(description.descriptor_count(), 2);

        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(0, description.id());
        let (_, subscription) = state.prepare_add(key, &readable_event(0)).unwrap();
        let registration = description
            .register_epoll(&state, &subscription, key)
            .unwrap();
        subscription
            .attach_close_registration(registration)
            .unwrap();

        parent.remove(0).unwrap();
        assert_eq!(description.descriptor_count(), 1);
        assert!(state.contains_exact_subscription(key, &subscription));
        assert!(subscription.is_active());

        child.remove(0).unwrap();
        assert_eq!(description.descriptor_count(), 0);
        assert!(!state.contains_exact_subscription(key, &subscription));
        assert!(!subscription.is_active());
        assert_eq!(description.epoll_registration_count(), 0);
    }

    #[test]
    fn final_close_between_reverse_registration_and_attach_rejects_add() {
        let mut list = FdList::new();
        let fd = useless_fd(0);
        let description = fd.inner.ofd.clone();
        list.insert_first_free(fd);

        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(0, description.id());
        let (_, subscription) = state.prepare_add(key, &readable_event(0)).unwrap();
        let registration = description
            .register_epoll(&state, &subscription, key)
            .unwrap();

        // This is the ADD/final-close race window: reverse registration won
        // the OFD mutex, then the last descriptor closes before ADD can attach
        // the ownership guard to the subscription.
        list.remove(0).unwrap();
        assert_eq!(description.descriptor_count(), 0);
        assert!(!state.contains_exact_subscription(key, &subscription));
        assert!(!subscription.is_active());
        assert_eq!(description.epoll_registration_count(), 0);

        assert!(
            subscription
                .attach_close_registration(registration)
                .is_err(),
            "a final-close winner must make a late ADD attachment fail"
        );
        assert_eq!(description.epoll_registration_count(), 0);
    }

    #[test]
    fn reused_fd_final_old_alias_close_removes_only_old_ofd_watch() {
        let mut old_primary = FdList::new();
        let old_fd = useless_fd(0);
        let old_description = old_fd.inner.ofd.clone();
        assert!(old_primary.insert(true, 5, old_fd));
        let mut old_alias = old_primary.clone();

        let state = Arc::new(EpollState::new());
        let old_key = EpollSubscriptionKey::new(5, old_description.id());
        let (_, old_subscription) = state.prepare_add(old_key, &readable_event(5)).unwrap();
        let old_registration = old_description
            .register_epoll(&state, &old_subscription, old_key)
            .unwrap();
        old_subscription
            .attach_close_registration(old_registration)
            .unwrap();

        old_primary.remove(5).unwrap();
        assert_eq!(old_description.descriptor_count(), 1);

        let mut reused_table = FdList::new();
        let new_fd = useless_fd(1);
        let new_description = new_fd.inner.ofd.clone();
        assert!(reused_table.insert(true, 5, new_fd));
        let new_key = EpollSubscriptionKey::new(5, new_description.id());
        let (_, new_subscription) = state.prepare_add(new_key, &readable_event(5)).unwrap();
        let new_registration = new_description
            .register_epoll(&state, &new_subscription, new_key)
            .unwrap();
        new_subscription
            .attach_close_registration(new_registration)
            .unwrap();

        assert_eq!(state.subscription_count(), 2);
        old_alias.remove(5).unwrap();

        assert_eq!(old_description.descriptor_count(), 0);
        assert!(!state.contains_exact_subscription(old_key, &old_subscription));
        assert!(!old_subscription.is_active());
        assert!(state.contains_exact_subscription(new_key, &new_subscription));
        assert!(new_subscription.is_active());
        assert_eq!(new_description.epoll_registration_count(), 1);

        state.apply_del(new_key).unwrap();
        assert_eq!(new_description.epoll_registration_count(), 0);
        assert!(!new_subscription.is_active());
        assert_eq!(new_description.descriptor_count(), 1);

        reused_table.remove(5).unwrap();
        assert_eq!(new_description.descriptor_count(), 0);
    }

    #[test]
    fn epoll_ofd_close_is_idempotent_and_waits_for_final_alias() {
        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(44, 4044);
        let (_, subscription) = state.prepare_add(key, &readable_event(44)).unwrap();
        let mut first = FdList::new();
        first.insert_first_free(fd_with_kind(
            0,
            Kind::Epoll {
                state: state.clone(),
            },
        ));
        let mut alias = first.clone();

        first.remove(0).unwrap();
        assert!(!state.is_closed());
        assert!(state.contains_exact_subscription(key, &subscription));

        alias.remove(0).unwrap();
        assert!(state.is_closed());
        assert_eq!(state.subscription_count(), 0);
        assert!(!subscription.is_active());
        state.close();
        assert!(state.is_closed());
    }

    #[test]
    fn closing_epoll_does_not_close_watched_open_file_description() {
        let mut watched = FdList::new();
        let watched_fd = useless_fd(0);
        let watched_description = watched_fd.inner.ofd.clone();
        watched.insert_first_free(watched_fd);

        let state = Arc::new(EpollState::new());
        let key = EpollSubscriptionKey::new(0, watched_description.id());
        let (_, subscription) = state.prepare_add(key, &readable_event(0)).unwrap();
        let registration = watched_description
            .register_epoll(&state, &subscription, key)
            .unwrap();
        subscription
            .attach_close_registration(registration)
            .unwrap();

        let mut epoll_fds = FdList::new();
        epoll_fds.insert_first_free(fd_with_kind(
            1,
            Kind::Epoll {
                state: state.clone(),
            },
        ));
        epoll_fds.remove(0).unwrap();

        assert!(state.is_closed());
        assert_eq!(watched_description.descriptor_count(), 1);
        assert_eq!(watched_description.epoll_registration_count(), 0);
        assert!(watched.get(0).is_some());
    }

    #[test]
    fn messing_with_inode_causes_panic() {
        // We want to pin this behavior down, as not causing a panic
        // can lead to inconsistencies
        let mut l = FdList::new();
        l.insert_first_free(useless_fd(0));

        let fd = l.get(0).unwrap();
        fd.inode.drop_one_handle();

        // See `open_handles_are_updated_correctly`: only this deliberate
        // invariant-panic test crosses the unwind boundary.
        let l = std::panic::AssertUnwindSafe(l);
        assert_panic!(drop(l), &str, "InodeGuard handle dropped too many times");
    }
}
