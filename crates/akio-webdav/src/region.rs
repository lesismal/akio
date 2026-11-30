//! Region locks: what a request reads and changes, held while it checks and acts, so requests
//! on unrelated parts of the tree run at once and requests that touch the same part run one
//! after the other.
//!
//! A region is a path, alone or with everything below it, taken shared or exclusive. Two
//! regions conflict when they overlap and either is exclusive. A request takes all its regions
//! in one step (it waits until none conflicts with a region another request holds), so two
//! requests can never each hold what the other waits for.

use std::sync::{Condvar, Mutex, MutexGuard};

use crate::path::DavPath;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Region {
    path: DavPath,
    deep: bool,
    exclusive: bool,
}

impl Region {
    /// `path` itself, shared.
    pub(crate) fn read(path: &DavPath) -> Region {
        Region {
            path: path.clone(),
            deep: false,
            exclusive: false,
        }
    }

    /// `path` and everything below it, shared.
    pub(crate) fn read_tree(path: &DavPath) -> Region {
        Region {
            deep: true,
            ..Region::read(path)
        }
    }

    /// `path` itself, exclusive.
    pub(crate) fn write(path: &DavPath) -> Region {
        Region {
            exclusive: true,
            ..Region::read(path)
        }
    }

    /// `path` and everything below it, exclusive.
    pub(crate) fn write_tree(path: &DavPath) -> Region {
        Region {
            deep: true,
            exclusive: true,
            ..Region::read(path)
        }
    }

    fn conflicts(&self, o: &Region) -> bool {
        if !(self.exclusive || o.exclusive) {
            return false;
        }
        self.path == o.path
            || (self.deep && self.path.contains(&o.path))
            || (o.deep && o.path.contains(&self.path))
    }
}

#[derive(Debug, Default)]
pub(crate) struct Regions {
    held: Mutex<Vec<(u64, Vec<Region>)>>,
    freed: Condvar,
    next: Mutex<u64>,
}

/// Regions held until dropped.
#[derive(Debug)]
pub(crate) struct Held<'a> {
    owner: &'a Regions,
    id: u64,
}

impl Regions {
    fn table(&self) -> MutexGuard<'_, Vec<(u64, Vec<Region>)>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes `want`, waiting (on a condition variable, woken when regions are let go) while
    /// any of them conflicts with a region held by another request.
    pub(crate) fn take(&self, want: Vec<Region>) -> Held<'_> {
        let id = {
            let mut n = self
                .next
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *n += 1;
            *n
        };
        let mut t = self.table();
        while t
            .iter()
            .any(|(_, held)| held.iter().any(|h| want.iter().any(|w| w.conflicts(h))))
        {
            t = self
                .freed
                .wait(t)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        t.push((id, want));
        Held { owner: self, id }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut t = self.owner.table();
        t.retain(|(id, _)| *id != self.id);
        drop(t);
        self.owner.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    #[test]
    fn conflicts() {
        let w = Region::write(&p("/a"));
        assert!(w.conflicts(&Region::read(&p("/a"))));
        assert!(!w.conflicts(&Region::read(&p("/a/b"))));
        assert!(!w.conflicts(&Region::write(&p("/b"))));
        assert!(Region::write_tree(&p("/a")).conflicts(&Region::read(&p("/a/b/c"))));
        assert!(Region::read_tree(&p("/")).conflicts(&Region::write(&p("/x"))));
        assert!(!Region::read_tree(&p("/")).conflicts(&Region::read_tree(&p("/x"))));
        assert!(!Region::write_tree(&p("/a")).conflicts(&Region::read(&p("/ab"))));
    }

    #[test]
    fn waits_for_a_conflicting_holder_only() {
        let r = Arc::new(Regions::default());
        let held = r.take(vec![Region::write_tree(&p("/a"))]);
        // An unrelated region is taken at once.
        drop(r.take(vec![Region::write(&p("/b"))]));
        let done = Arc::new(AtomicBool::new(false));
        let t = {
            let (r, done) = (r.clone(), done.clone());
            std::thread::spawn(move || {
                let _g = r.take(vec![Region::read(&p("/a/x"))]);
                done.store(true, Ordering::SeqCst);
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!done.load(Ordering::SeqCst));
        drop(held);
        t.join().unwrap();
        assert!(done.load(Ordering::SeqCst));
    }
}
