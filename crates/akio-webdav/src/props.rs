//! Dead properties (RFC 4918 section 4): the ones `PROPPATCH` sets, kept in memory by path.
//! `COPY` copies them, `MOVE` moves them and `DELETE` drops them along with their resources.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use crate::path::DavPath;
use crate::xml::{Element, Name, Node};

/// Most dead properties kept on one resource.
pub(crate) const MAX_PROPS_PER_RESOURCE: usize = 128;
/// Most property operations (set or remove) one `PROPPATCH` may carry. A resource
/// holds at most [`MAX_PROPS_PER_RESOURCE`] properties, so a request with more
/// operations than this is abuse; bounding it keeps the work `patch` does under the
/// store lock linear in the request instead of quadratic in it.
pub(crate) const MAX_PROPPATCH_OPS: usize = 1024;
/// Most bytes of dead properties kept on one resource.
pub(crate) const MAX_PROP_BYTES_PER_RESOURCE: usize = 64 << 10;
/// Most bytes of dead properties kept across the whole server.
pub(crate) const MAX_TOTAL_PROP_BYTES: usize = 16 << 20;

#[derive(Debug, Default)]
struct InnerProps {
    map: BTreeMap<DavPath, Vec<Element>>,
    total_bytes: usize,
}

#[derive(Debug, Default)]
pub(crate) struct PropStore {
    inner: Mutex<InnerProps>,
}

fn element_bytes(el: &Element) -> usize {
    let mut n = el.name.ns.len().saturating_add(el.name.local.len());
    for (k, v) in &el.attrs {
        n = n
            .saturating_add(k.ns.len())
            .saturating_add(k.local.len())
            .saturating_add(v.len());
    }
    for c in &el.children {
        match c {
            Node::Text(t) => n = n.saturating_add(t.len()),
            Node::Element(e) => n = n.saturating_add(element_bytes(e)),
        }
    }
    n
}

fn list_bytes(els: &[Element]) -> usize {
    els.iter()
        .fold(0usize, |acc, el| acc.saturating_add(element_bytes(el)))
}

/// One instruction of a `PROPPATCH`.
#[derive(Debug)]
pub(crate) enum Patch {
    Set(Element),
    Remove(Name),
}

impl PropStore {
    fn inner(&self) -> MutexGuard<'_, InnerProps> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn get(&self, path: &DavPath) -> Vec<Element> {
        self.inner().map.get(path).cloned().unwrap_or_default()
    }

    /// Applies the instructions atomically, enforcing the per-resource and server-wide
    /// dead-property limits. Returns `Err(())` without mutating when a limit would be exceeded.
    pub(crate) fn patch(&self, path: &DavPath, ops: Vec<Patch>) -> Result<(), ()> {
        let mut st = self.inner();
        let has_set = ops.iter().any(|op| matches!(op, Patch::Set(_)));
        let old_bytes = st.map.get(path).map_or(0, |v| list_bytes(v));
        let mut next = st.map.get(path).cloned().unwrap_or_default();
        for op in ops {
            match op {
                Patch::Set(el) => {
                    if let Some(p) = next.iter_mut().find(|p| p.name == el.name) {
                        *p = el;
                    } else {
                        next.push(el);
                        // Enforce the per-resource cap while the lock is held: every
                        // later operation's lookup scans `next`, so bounding it here
                        // keeps `patch` linear in the operation count instead of
                        // quadratic (audit finding X-ef7d550f58).
                        if next.len() > MAX_PROPS_PER_RESOURCE {
                            return Err(());
                        }
                    }
                }
                Patch::Remove(n) => next.retain(|p| p.name != n),
            }
        }
        let new_bytes = list_bytes(&next);
        let next_total = st
            .total_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        if has_set
            && (next.len() > MAX_PROPS_PER_RESOURCE
                || new_bytes > MAX_PROP_BYTES_PER_RESOURCE
                || next_total > MAX_TOTAL_PROP_BYTES)
        {
            return Err(());
        }
        st.total_bytes = next_total;
        if next.is_empty() {
            st.map.remove(path);
        } else {
            st.map.insert(path.clone(), next);
        }
        Ok(())
    }

    fn under(m: &BTreeMap<DavPath, Vec<Element>>, path: &DavPath) -> Vec<DavPath> {
        m.range(path.clone()..)
            .map(|(k, _)| k)
            .filter(|k| path.contains(k))
            .cloned()
            .collect()
    }

    pub(crate) fn remove_tree(&self, path: &DavPath) {
        let mut st = self.inner();
        for k in Self::under(&st.map, path) {
            if let Some(old) = st.map.remove(&k) {
                st.total_bytes = st.total_bytes.saturating_sub(list_bytes(&old));
            }
        }
    }

    /// Copies `from`'s properties (and, with `deep`, those of everything below it) to `to`.
    pub(crate) fn copy_tree(&self, from: &DavPath, to: &DavPath, deep: bool) {
        let mut st = self.inner();
        let keys = if deep {
            Self::under(&st.map, from)
        } else {
            st.map
                .contains_key(from)
                .then(|| from.clone())
                .into_iter()
                .collect()
        };
        for k in keys {
            if let (Some(v), Some(nk)) = (st.map.get(&k).cloned(), from.rebase(&k, to)) {
                let add = list_bytes(&v);
                let replaced = st.map.get(&nk).map_or(0, |old| list_bytes(old));
                let next_total = st
                    .total_bytes
                    .saturating_sub(replaced)
                    .saturating_add(add);
                if next_total > MAX_TOTAL_PROP_BYTES {
                    continue;
                }
                st.total_bytes = next_total;
                st.map.insert(nk, v);
            }
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<(DavPath, Vec<Element>)> {
        self.inner()
            .map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub(crate) fn restore(&self, saved: Vec<(DavPath, Vec<Element>)>) {
        let mut st = self.inner();
        for (k, v) in saved {
            let add = list_bytes(&v);
            let replaced = st.map.insert(k, v).map_or(0, |old| list_bytes(&old));
            st.total_bytes = st
                .total_bytes
                .saturating_sub(replaced)
                .saturating_add(add);
        }
    }

    pub(crate) fn move_tree(&self, from: &DavPath, to: &DavPath) {
        let mut st = self.inner();
        for k in Self::under(&st.map, from) {
            if let (Some(v), Some(nk)) = (st.map.remove(&k), from.rebase(&k, to)) {
                if let Some(old) = st.map.insert(nk, v) {
                    st.total_bytes = st.total_bytes.saturating_sub(list_bytes(&old));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    fn el(local: &str, text: &str) -> Element {
        let mut e = Element::new(Name::new("urn:t", local));
        e.children.push(Node::Text(text.to_owned()));
        e
    }

    #[test]
    fn patch_copy_move_remove() {
        let s = PropStore::default();
        s.patch(
            &p("/a"),
            vec![Patch::Set(el("x", "1")), Patch::Set(el("y", "2"))],
        )
        .unwrap();
        s.patch(&p("/a/b"), vec![Patch::Set(el("z", "3"))]).unwrap();
        s.patch(&p("/ab"), vec![Patch::Set(el("w", "4"))]).unwrap();
        s.patch(
            &p("/a"),
            vec![
                Patch::Set(el("x", "5")),
                Patch::Remove(Name::new("urn:t", "y")),
            ],
        )
        .unwrap();
        assert_eq!(s.get(&p("/a")), vec![el("x", "5")]);
        s.copy_tree(&p("/a"), &p("/c"), false);
        assert_eq!(s.get(&p("/c")), vec![el("x", "5")]);
        assert!(s.get(&p("/c/b")).is_empty());
        s.copy_tree(&p("/a"), &p("/d"), true);
        assert_eq!(s.get(&p("/d/b")), vec![el("z", "3")]);
        s.move_tree(&p("/a"), &p("/e"));
        assert!(s.get(&p("/a")).is_empty());
        assert_eq!(s.get(&p("/e/b")), vec![el("z", "3")]);
        assert_eq!(s.get(&p("/ab")), vec![el("w", "4")]);
        s.remove_tree(&p("/e"));
        assert!(s.get(&p("/e")).is_empty() && s.get(&p("/e/b")).is_empty());
        s.patch(&p("/c"), vec![Patch::Remove(Name::new("urn:t", "x"))])
            .unwrap();
        assert!(s.inner().map.get(&p("/c")).is_none());
    }

    #[test]
    fn dead_properties_are_bounded_per_resource() {
        let s = PropStore::default();
        for i in 0..MAX_PROPS_PER_RESOURCE {
            s.patch(&p("/a"), vec![Patch::Set(el(&format!("p{i}"), "v"))])
                .unwrap();
        }
        assert!(
            s.patch(&p("/a"), vec![Patch::Set(el("overflow", "v"))])
                .is_err()
        );
        assert_eq!(s.get(&p("/a")).len(), MAX_PROPS_PER_RESOURCE);

        // Replacing an existing property still succeeds.
        s.patch(&p("/a"), vec![Patch::Set(el("p0", "updated"))])
            .unwrap();

        // Exceeding the per-resource byte cap fails atomically.
        let big = "x".repeat(MAX_PROP_BYTES_PER_RESOURCE + 1);
        assert!(s.patch(&p("/b"), vec![Patch::Set(el("big", &big))]).is_err());
        assert!(s.get(&p("/b")).is_empty());
    }

    /// One `PROPPATCH` carrying more sets than the per-resource cap fails while the
    /// store lock is held (X-ef7d550f58): the list never grows past the cap, so the
    /// lookups of the remaining operations stay bounded instead of quadratic.
    #[test]
    fn one_patch_beyond_the_per_resource_cap_fails_atomically() {
        let s = PropStore::default();
        let ops: Vec<Patch> = (0..=MAX_PROPS_PER_RESOURCE)
            .map(|i| Patch::Set(el(&format!("p{i}"), "v")))
            .collect();
        assert!(s.patch(&p("/a"), ops).is_err());
        assert!(s.get(&p("/a")).is_empty());
        // The store still serves later, within-cap patches.
        s.patch(&p("/a"), vec![Patch::Set(el("ok", "v"))]).unwrap();
        assert_eq!(s.get(&p("/a")), vec![el("ok", "v")]);
    }
}
