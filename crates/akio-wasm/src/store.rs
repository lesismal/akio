//! A store: instances of modules and what they own, the host's functions and state, and the
//! calls into them.

use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use crate::{
    budget::{Budget, InstanceLimits, Meter},
    exec::{Exit, HostCall},
    instr::Instr,
    module::{ConstExpr, Module, SegmentMode},
    trap::Trap,
    types::{
        ExportKind, ExternType, FuncType, GlobalType, Limits, MemoryType, RefType, TableType,
        ValType,
    },
    value::{Extern, Func, Global, Instance, Memory, Table, Value},
};

pub(crate) const PAGE: usize = 65_536;

/// How deep host functions may call back into the guest, one inside another. Each level is a
/// native call of the interpreter's loop, so this bounds the native stack.
pub(crate) const MAX_REENTRY: u32 = 64;

/// A host function over values: called with the caller, its arguments, and its results to fill
/// (each already holding its type's zero).
pub(crate) type ValuesFn<S> =
    Arc<dyn Fn(&mut Caller<'_, S>, &[Value], &mut [Value]) -> Result<(), Trap> + Send + Sync>;

/// A typed host function (`Linker::func_wrap`) over slots: its arguments in the first slots,
/// replaced by its results, each of its type by construction (checked when it was linked).
pub(crate) type SlotsFn<S> =
    Arc<dyn Fn(&mut Caller<'_, S>, &mut [u64]) -> Result<(), Trap> + Send + Sync>;

/// The most arguments or results a typed host function has (`WasmParams`' tuples).
const MAX_TYPED: usize = 12;

/// A host function.
pub(crate) enum HostFn<S> {
    Values(ValuesFn<S>),
    Slots(SlotsFn<S>),
}

impl<S> Clone for HostFn<S> {
    fn clone(&self) -> Self {
        match self {
            Self::Values(f) => Self::Values(Arc::clone(f)),
            Self::Slots(f) => Self::Slots(Arc::clone(f)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum FuncKind {
    /// Defined function `def` of instance `inst`.
    Wasm { inst: u32, def: u32 },
    /// The host's function `n`.
    Host(u32),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FuncEntity {
    /// The store's type id.
    pub(crate) ty: u32,
    pub(crate) kind: FuncKind,
}

/// An instance's indices into the store.
#[derive(Debug)]
pub(crate) struct InstanceData {
    pub(crate) module: Arc<Module>,
    pub(crate) funcs: Box<[u32]>,
    pub(crate) tables: Box<[u32]>,
    pub(crate) memory: Option<u32>,
    pub(crate) globals: Box<[u32]>,
    /// The store's type id of each of the module's types.
    pub(crate) types: Box<[u32]>,
}

/// An instance's segments: element segments' references (empty once dropped), and whether each
/// data segment was dropped.
#[derive(Debug, Default)]
pub(crate) struct Segments {
    pub(crate) elems: Vec<Box<[u64]>>,
    pub(crate) data_dropped: Vec<bool>,
}

#[derive(Debug, Default)]
pub(crate) struct MemoryEntity {
    pub(crate) data: Vec<u8>,
    /// The most pages it may grow to: its declared maximum and the store's limit.
    pub(crate) max_pages: u32,
    pub(crate) declared_max: Option<u32>,
}

#[derive(Debug)]
pub(crate) struct TableEntity {
    pub(crate) elems: Vec<u64>,
    pub(crate) max: u32,
    pub(crate) declared_max: Option<u32>,
    pub(crate) elem: RefType,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GlobalEntity {
    pub(crate) value: u64,
    pub(crate) ty: GlobalType,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame {
    pub(crate) inst: u32,
    /// The defined function's index in its module.
    pub(crate) func: u32,
    /// Where it goes on (saved when it calls).
    pub(crate) pc: u32,
    /// Its first slot in the value stack.
    pub(crate) base: u32,
}

/// The store without its host parts: what the interpreter works on.
#[derive(Debug)]
pub(crate) struct Runtime {
    pub(crate) id: u64,
    pub(crate) limits: InstanceLimits,
    pub(crate) total_table_elements: u64,
    pub(crate) total_elem_items: u64,
    pub(crate) types: Vec<FuncType>,
    type_ids: HashMap<FuncType, u32>,
    pub(crate) funcs: Vec<FuncEntity>,
    pub(crate) instances: Vec<InstanceData>,
    pub(crate) segments: Vec<Segments>,
    pub(crate) memories: Vec<MemoryEntity>,
    pub(crate) tables: Vec<TableEntity>,
    pub(crate) globals: Vec<GlobalEntity>,
    pub(crate) stack: Vec<u64>,
    pub(crate) frames: Vec<Frame>,
}

impl Runtime {
    fn intern(&mut self, t: &FuncType) -> u32 {
        if let Some(&id) = self.type_ids.get(t) {
            return id;
        }
        let id = self.types.len() as u32;
        self.types.push(t.clone());
        self.type_ids.insert(t.clone(), id);
        id
    }

    /// The slot value of a constant expression of instance `inst`'s module.
    fn eval(&self, e: &ConstExpr, funcs: &[u32], globals: &[u32]) -> u64 {
        match *e {
            ConstExpr::I32(v) => u64::from(v as u32),
            ConstExpr::I64(v) => v as u64,
            ConstExpr::F32(b) => u64::from(b),
            ConstExpr::F64(b) => b,
            ConstExpr::RefNull(_) => 0,
            ConstExpr::RefFunc(f) => u64::from(funcs[f as usize]) + 1,
            ConstExpr::GlobalGet(g) => self.globals[globals[g as usize] as usize].value,
        }
    }

    fn max_pages(&self) -> u32 {
        (self.limits.max_memory / PAGE).min(65_536) as u32
    }
}

/// Why [`Store::instantiate`] did not make an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstantiateError {
    /// Import `index` does not fit what the module declares: `"incompatible import type"`,
    /// `"wrong number of imports"`, or `"import from another store"`.
    Unlinkable {
        /// The import's index in the module.
        index: usize,
        /// Why.
        message: &'static str,
    },
    /// The instance would pass one of the store's [`InstanceLimits`]: its field's name.
    Limit(&'static str),
    /// Initializing it trapped: a segment out of bounds, or the start function. What the
    /// segments before it wrote stays written (in tables and memories it imported too), and the
    /// store has ended, as after any trap.
    Trap(Trap),
    /// Import `index`, `module`.`name`, is not something the [`Linker`](crate::Linker)
    /// defines (and is not a function it was told to trap for, with
    /// [`Linker::trap_unresolved`](crate::Linker::trap_unresolved)).
    UnknownImport {
        /// The import's index in the module.
        index: usize,
        /// The module name it imports from.
        module: Box<str>,
        /// The name it imports.
        name: Box<str>,
    },
}

impl fmt::Display for InstantiateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlinkable { index, message } => write!(f, "import {index}: {message}"),
            Self::Limit(l) => write!(f, "over the store's limit InstanceLimits::{l}"),
            Self::Trap(t) => write!(f, "instantiation trapped: {t}"),
            Self::UnknownImport {
                index,
                module,
                name,
            } => write!(f, "import {index}: unknown import {module}.{name}"),
        }
    }
}

impl std::error::Error for InstantiateError {}

/// Read-only call-scoped references shared across `invoke`, `run`, `call_host`, and [`Caller`]
/// as a single pointer, avoiding stack spills and `Arc` clones on host calls.
struct CallCtx<'a, S> {
    hosts: &'a [HostFn<S>],
    interrupt: Option<&'a AtomicBool>,
}

/// The caller of a host function: the store's state, the calling instance's memory and exports,
/// and the call's budget.
///
/// A host function reads and writes the guest's memory through bounds-checked views only
/// ([`read`](Self::read), [`write`](Self::write) ...): a pointer and a length from the guest
/// that do not fit in its memory fail with [`Trap::MemoryOutOfBounds`], never reach outside it.
/// It may call back into the guest ([`call`](Self::call)), to have it allocate memory for a
/// result, for one, as Proxy-Wasm's hosts do.
pub struct Caller<'a, S> {
    store: &'a mut StoreInner<S>,
    ctx: &'a CallCtx<'a, S>,
    instance: Option<u32>,
    meter: &'a mut Meter,
}

impl<S> fmt::Debug for Caller<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Caller")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

impl<S> Caller<'_, S> {
    /// The store's state.
    #[must_use]
    pub fn state(&self) -> &S {
        &self.store.state
    }

    /// The store's state, to change.
    pub fn state_mut(&mut self) -> &mut S {
        &mut self.store.state
    }

    /// The calling instance; `None` when the host called the function itself, through
    /// [`Store::call`].
    #[must_use]
    pub const fn instance(&self) -> Option<Instance> {
        match self.instance {
            Some(index) => Some(Instance {
                store: self.store.rt.id,
                index,
            }),
            None => None,
        }
    }

    /// The calling instance's export `name`.
    #[must_use]
    pub fn export(&self, name: &str) -> Option<Extern> {
        self.store.export(self.instance()?, name)
    }

    /// The type of a function of the store (one the calling instance exports, for one).
    ///
    /// # Panics
    ///
    /// If `f` belongs to another store.
    #[must_use]
    pub fn func_type(&self, f: Func) -> &FuncType {
        self.store.func_type(f)
    }

    fn memory_index(&self) -> Option<usize> {
        let i = self.instance?;
        self.store.rt.instances[i as usize]
            .memory
            .map(|m| m as usize)
    }

    /// The calling instance's memory, if it has one (none when the host called the function).
    #[must_use]
    pub fn memory(&self) -> Option<&[u8]> {
        let m = self.memory_index()?;
        Some(&self.store.rt.memories[m].data)
    }

    /// The calling instance's memory, to change.
    pub fn memory_mut(&mut self) -> Option<&mut [u8]> {
        let m = self.memory_index()?;
        Some(&mut self.store.rt.memories[m].data)
    }

    /// `len` bytes of the calling instance's memory at `ptr`.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if they are not all in its memory, or it has none.
    pub fn read(&self, ptr: u32, len: u32) -> Result<&[u8], Trap> {
        let mem = self.memory().ok_or(Trap::MemoryOutOfBounds)?;
        let (start, end) = range(ptr, len, mem.len())?;
        Ok(&mem[start..end])
    }

    /// `len` bytes of the calling instance's memory at `ptr`, to change.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if they are not all in its memory, or it has none.
    pub fn read_mut(&mut self, ptr: u32, len: u32) -> Result<&mut [u8], Trap> {
        let mem = self.memory_mut().ok_or(Trap::MemoryOutOfBounds)?;
        let (start, end) = range(ptr, len, mem.len())?;
        Ok(&mut mem[start..end])
    }

    /// Writes `bytes` to the calling instance's memory at `ptr`.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if they do not all fit in its memory (nothing is written
    /// then), or it has none.
    pub fn write(&mut self, ptr: u32, bytes: &[u8]) -> Result<(), Trap> {
        let len = u32::try_from(bytes.len()).map_err(|_| Trap::MemoryOutOfBounds)?;
        self.read_mut(ptr, len)?.copy_from_slice(bytes);
        Ok(())
    }

    /// The little-endian `u32` at `ptr`.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if it is not in the calling instance's memory.
    pub fn read_u32(&self, ptr: u32) -> Result<u32, Trap> {
        let mut b = [0; 4];
        b.copy_from_slice(self.read(ptr, 4)?);
        Ok(u32::from_le_bytes(b))
    }

    /// The little-endian `u64` at `ptr`.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if it is not in the calling instance's memory.
    pub fn read_u64(&self, ptr: u32) -> Result<u64, Trap> {
        let mut b = [0; 8];
        b.copy_from_slice(self.read(ptr, 8)?);
        Ok(u64::from_le_bytes(b))
    }

    /// Writes `v` at `ptr`, little-endian.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if it does not fit in the calling instance's memory.
    pub fn write_u32(&mut self, ptr: u32, v: u32) -> Result<(), Trap> {
        self.write(ptr, &v.to_le_bytes())
    }

    /// Writes `v` at `ptr`, little-endian.
    ///
    /// # Errors
    ///
    /// [`Trap::MemoryOutOfBounds`] if it does not fit in the calling instance's memory.
    pub fn write_u64(&mut self, ptr: u32, v: u64) -> Result<(), Trap> {
        self.write(ptr, &v.to_le_bytes())
    }

    /// The deadline of the call this function serves, if its [`Budget`] has one. A host
    /// function that waits (WASI's `poll_oneoff`) waits no later than this.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.meter.deadline()
    }

    /// Whether the call's [`InterruptHandle`](crate::InterruptHandle) is raised. The guest
    /// stops at its next check after the host function returns; a host function that waits
    /// stops waiting.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        self.ctx
            .interrupt
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }

    /// Charges the call `units` of fuel, as for that many WebAssembly instructions: what a host
    /// function does for the guest counts against the call's [`Budget`] (WASI's functions
    /// charge one unit per 64 bytes they copy). It checks the deadline and the interrupt too,
    /// when it starts a new slice.
    ///
    /// # Errors
    ///
    /// [`Trap::OutOfFuel`], [`Trap::Deadline`] or [`Trap::Interrupted`] if the budget does not
    /// allow it; the host function should return it, ending the call.
    pub fn consume_fuel(&mut self, units: u64) -> Result<(), Trap> {
        self.meter.take(units, self.ctx.interrupt)
    }

    /// Calls `f` (a function of the store: the calling instance's export, for one) from this
    /// host function, under the same call's budget, writing its results to `results`.
    ///
    /// The guest runs on top of the frames that called this host function, which go on when it
    /// returns. Calls nest, host into guest into host, at most 64 deep, and count against
    /// [`InstanceLimits::max_call_depth`](crate::InstanceLimits::max_call_depth) and
    /// `max_value_stack` with the frames below them.
    ///
    /// # Errors
    ///
    /// The trap that stopped `f`; it ends the outer call too, with that trap, whatever the
    /// host function then returns. [`Trap::BadCall`] (nothing run) if `args` or `results` do
    /// not fit `f`'s type, or `f` belongs to another store; [`Trap::CallStackExhausted`] past
    /// 64 nested calls.
    pub fn call(&mut self, f: Func, args: &[Value], results: &mut [Value]) -> Result<(), Trap> {
        if f.store != self.store.rt.id {
            return Err(Trap::BadCall("a function of another store"));
        }
        if self.store.reentry >= MAX_REENTRY {
            return self.store.fail(Trap::CallStackExhausted);
        }
        self.store.reentry += 1;
        let r = self
            .store
            .invoke(self.ctx, f.index, args, results, self.meter);
        self.store.reentry -= 1;
        match r {
            Err(t) if t.ends_store() => self.store.fail(t),
            r => r,
        }
    }
}

/// The range `ptr..ptr + len` of a memory of `size` bytes.
fn range(ptr: u32, len: u32, size: usize) -> Result<(usize, usize), Trap> {
    let start = ptr as usize;
    let end = start
        .checked_add(len as usize)
        .filter(|&e| e <= size)
        .ok_or(Trap::MemoryOutOfBounds)?;
    Ok((start, end))
}

static NEXT_STORE: AtomicU64 = AtomicU64::new(1);

/// The mutable part of a [`Store`], split from its immutable-during-calls `hosts` table so
/// host calls borrow `&[HostFn<S>]` across `Caller` without cloning an `Arc`.
struct StoreInner<S> {
    rt: Runtime,
    state: S,
    ended: bool,
    /// The trap that ended the store.
    ended_by: Option<Trap>,
    trap_ends: bool,
    fuel_used: u64,
    /// Host functions running guest code, one inside another (`Caller::call`).
    reentry: u32,
    /// A trap in a call a host function made: it ends the outer call too.
    pending: Option<Trap>,
    /// Reused for host calls' arguments and results.
    args: Vec<Value>,
    results: Vec<Value>,
}

/// Where instances live: their memories, tables, globals and functions, the host's functions,
/// and a state `S` for the host functions to use (ADR-125, section 3).
///
/// A store is `Send` (when `S` is), not `Sync`: one thread runs it at a time; a host function
/// reaches it only through its [`Caller`], and calls back into the guest on top of the frames
/// that called it ([`Caller::call`]). Several instances
/// may live in one store and import from each other; a plugin's store usually holds one.
///
/// **A trap ends the store**: its memory may be half-updated, so later calls return
/// [`Trap::Ended`]; drop it and make another (as fit does). [`Store::set_trap_ends`] turns this
/// off, for tests that follow the specification, where a trap leaves the store as it was.
///
/// Handles ([`Func`], [`Memory`] ...) belong to the store that made them; the accessors below
/// panic when given another store's handle, and calls refuse one with [`Trap::BadCall`].
pub struct Store<S> {
    inner: StoreInner<S>,
    hosts: Vec<HostFn<S>>,
}

impl<S> fmt::Debug for Store<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("instances", &self.inner.rt.instances.len())
            .field("funcs", &self.inner.rt.funcs.len())
            .field("memories", &self.inner.rt.memories.len())
            .field("tables", &self.inner.rt.tables.len())
            .field("globals", &self.inner.rt.globals.len())
            .field("ended", &self.inner.ended)
            .finish_non_exhaustive()
    }
}

/// Whether limits `actual` (an extern's current size and declared maximum) fit `want` (an
/// import's): at least its minimum, and a maximum no larger than its maximum if it has one.
const fn limits_fit(size: u32, max: Option<u32>, want: Limits) -> bool {
    if size < want.min {
        return false;
    }
    match (want.max, max) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(w), Some(m)) => m <= w,
    }
}

impl<S> Store<S> {
    /// An empty store, with the host's state and the limits on running.
    #[must_use]
    pub fn new(state: S, limits: InstanceLimits) -> Self {
        Self {
            inner: StoreInner {
                rt: Runtime {
                    id: NEXT_STORE.fetch_add(1, Ordering::Relaxed),
                    limits,
                    total_table_elements: 0,
                    total_elem_items: 0,
                    types: Vec::new(),
                    type_ids: HashMap::new(),
                    funcs: Vec::new(),
                    instances: Vec::new(),
                    segments: Vec::new(),
                    memories: Vec::new(),
                    tables: Vec::new(),
                    globals: Vec::new(),
                    stack: Vec::new(),
                    frames: Vec::new(),
                },
                state,
                ended: false,
                ended_by: None,
                trap_ends: true,
                fuel_used: 0,
                reentry: 0,
                pending: None,
                args: Vec::new(),
                results: Vec::new(),
            },
            hosts: Vec::new(),
        }
    }

    /// The host's state.
    #[must_use]
    pub const fn state(&self) -> &S {
        &self.inner.state
    }

    /// The host's state, to change.
    pub fn state_mut(&mut self) -> &mut S {
        &mut self.inner.state
    }

    /// The host's state, the store dropped.
    #[must_use]
    pub fn into_state(self) -> S {
        self.inner.state
    }

    /// The limits on running.
    #[must_use]
    pub const fn limits(&self) -> &InstanceLimits {
        &self.inner.rt.limits
    }

    /// Whether a trap ended the store.
    #[must_use]
    pub const fn ended(&self) -> bool {
        self.inner.ended
    }

    /// The trap that ended the store, if one did: what an owner that finds it
    /// [`ended`](Self::ended) counts or logs.
    #[must_use]
    pub const fn trap(&self) -> Option<&Trap> {
        self.inner.ended_by.as_ref()
    }

    /// Whether a trap ends the store (by default it does). Off, a trap leaves the store usable
    /// with whatever its memories, tables and globals then hold: the specification's semantics,
    /// for its tests.
    pub fn set_trap_ends(&mut self, ends: bool) {
        self.inner.trap_ends = ends;
    }

    /// The fuel the last call took, finished or not: its WebAssembly instructions, and the bulk
    /// instructions' bytes (see [`Budget`]).
    #[must_use]
    pub const fn fuel_used(&self) -> u64 {
        self.inner.fuel_used
    }

    /// A host function of type `ty`.
    pub fn func_new(
        &mut self,
        ty: FuncType,
        f: impl Fn(&mut Caller<'_, S>, &[Value], &mut [Value]) -> Result<(), Trap>
        + Send
        + Sync
        + 'static,
    ) -> Func {
        self.func_arc(&ty, HostFn::Values(Arc::new(f)))
    }

    /// A host function of type `ty`, shared (a [`Linker`](crate::Linker)'s).
    pub(crate) fn func_arc(&mut self, ty: &FuncType, f: HostFn<S>) -> Func {
        let ty = self.inner.rt.intern(ty);
        let h = self.hosts.len() as u32;
        self.hosts.push(f);
        let index = self.inner.rt.funcs.len() as u32;
        self.inner.rt.funcs.push(FuncEntity {
            ty,
            kind: FuncKind::Host(h),
        });
        Func {
            store: self.inner.rt.id,
            index,
        }
    }

    /// A global of type `ty` holding `value`, for instances to import.
    ///
    /// # Errors
    ///
    /// [`Trap::BadCall`] if `value` is not of `ty`'s type.
    pub fn global_new(&mut self, ty: GlobalType, value: Value) -> Result<Global, Trap> {
        if value.ty() != ty.val {
            return Err(Trap::BadCall("value of the wrong type"));
        }
        let value = value
            .to_slot(self.inner.rt.id)
            .ok_or(Trap::BadCall("a function of another store"))?;
        let index = self.inner.rt.globals.len() as u32;
        self.inner.rt.globals.push(GlobalEntity { value, ty });
        Ok(Global {
            store: self.inner.rt.id,
            index,
        })
    }

    /// A table of type `ty`, every element `init`, for instances to import.
    ///
    /// # Errors
    ///
    /// [`Trap::BadCall`] if `init` is not of the table's element type or its size is over
    /// [`InstanceLimits::max_table_elements`].
    pub fn table_new(&mut self, ty: TableType, init: Value) -> Result<Table, Trap> {
        if init.ty() != ValType::from(ty.elem) {
            return Err(Trap::BadCall("value of the wrong type"));
        }
        if ty.limits.min > self.inner.rt.limits.max_table_elements {
            return Err(Trap::BadCall(
                "table over InstanceLimits::max_table_elements",
            ));
        }
        if self
            .inner
            .rt
            .total_table_elements
            .checked_add(u64::from(ty.limits.min))
            .is_none_or(|n| n > self.inner.rt.limits.max_total_table_elements)
        {
            return Err(Trap::BadCall(
                "tables over InstanceLimits::max_total_table_elements",
            ));
        }
        let init = init
            .to_slot(self.inner.rt.id)
            .ok_or(Trap::BadCall("a function of another store"))?;
        Ok(self.add_table(ty, init))
    }

    fn add_table(&mut self, ty: TableType, init: u64) -> Table {
        let index = self.inner.rt.tables.len() as u32;
        self.inner.rt.tables.push(TableEntity {
            elems: vec![init; ty.limits.min as usize],
            max: ty
                .limits
                .max
                .unwrap_or(u32::MAX)
                .min(self.inner.rt.limits.max_table_elements),
            declared_max: ty.limits.max,
            elem: ty.elem,
        });
        self.inner.rt.total_table_elements += u64::from(ty.limits.min);
        Table {
            store: self.inner.rt.id,
            index,
        }
    }

    /// A memory of type `ty`, zeroed, for instances to import.
    ///
    /// # Errors
    ///
    /// [`Trap::BadCall`] if its initial size is over [`InstanceLimits::max_memory`].
    pub fn memory_new(&mut self, ty: MemoryType) -> Result<Memory, Trap> {
        if ty.limits.min > self.inner.rt.max_pages() {
            return Err(Trap::BadCall("memory over InstanceLimits::max_memory"));
        }
        Ok(self.add_memory(ty))
    }

    fn add_memory(&mut self, ty: MemoryType) -> Memory {
        let index = self.inner.rt.memories.len() as u32;
        let max_pages = ty
            .limits
            .max
            .unwrap_or(65_536)
            .min(self.inner.rt.max_pages());
        self.inner.rt.memories.push(MemoryEntity {
            data: vec![0; ty.limits.min as usize * PAGE],
            max_pages,
            declared_max: ty.limits.max,
        });
        Memory {
            store: self.inner.rt.id,
            index,
        }
    }

    /// The type of a function.
    ///
    /// # Panics
    ///
    /// If `f` belongs to another store.
    #[must_use]
    pub fn func_type(&self, f: Func) -> &FuncType {
        self.inner.func_type(f)
    }

    /// A global's type.
    ///
    /// # Panics
    ///
    /// If `g` belongs to another store.
    #[must_use]
    pub fn global_type(&self, g: Global) -> GlobalType {
        self.inner.own(g.store);
        self.inner.rt.globals[g.index as usize].ty
    }

    /// A global's value.
    ///
    /// # Panics
    ///
    /// If `g` belongs to another store.
    #[must_use]
    pub fn global_get(&self, g: Global) -> Value {
        self.inner.own(g.store);
        let e = self.inner.rt.globals[g.index as usize];
        Value::from_slot(e.value, e.ty.val, self.inner.rt.id)
    }

    /// Sets a mutable global.
    ///
    /// # Errors
    ///
    /// [`Trap::BadCall`] if the global is immutable or `value` of the wrong type.
    ///
    /// # Panics
    ///
    /// If `g` belongs to another store.
    pub fn global_set(&mut self, g: Global, value: Value) -> Result<(), Trap> {
        self.inner.own(g.store);
        let id = self.inner.rt.id;
        let e = &mut self.inner.rt.globals[g.index as usize];
        if !e.ty.mutable {
            return Err(Trap::BadCall("global is immutable"));
        }
        if value.ty() != e.ty.val {
            return Err(Trap::BadCall("value of the wrong type"));
        }
        e.value = value
            .to_slot(id)
            .ok_or(Trap::BadCall("a function of another store"))?;
        Ok(())
    }

    /// A memory's bytes.
    ///
    /// # Panics
    ///
    /// If `m` belongs to another store.
    #[must_use]
    pub fn memory_data(&self, m: Memory) -> &[u8] {
        self.inner.own(m.store);
        &self.inner.rt.memories[m.index as usize].data
    }

    /// A memory's bytes, to change.
    ///
    /// # Panics
    ///
    /// If `m` belongs to another store.
    pub fn memory_data_mut(&mut self, m: Memory) -> &mut [u8] {
        self.inner.own(m.store);
        &mut self.inner.rt.memories[m.index as usize].data
    }

    /// A table's size, in elements.
    ///
    /// # Panics
    ///
    /// If `t` belongs to another store.
    #[must_use]
    pub fn table_size(&self, t: Table) -> u32 {
        self.inner.own(t.store);
        self.inner.rt.tables[t.index as usize].elems.len() as u32
    }

    /// A table's element, `None` past its end.
    ///
    /// # Panics
    ///
    /// If `t` belongs to another store.
    #[must_use]
    pub fn table_get(&self, t: Table, i: u32) -> Option<Value> {
        self.inner.own(t.store);
        let e = &self.inner.rt.tables[t.index as usize];
        let v = *e.elems.get(i as usize)?;
        Some(Value::from_slot(v, e.elem.into(), self.inner.rt.id))
    }

    /// The export `name` of an instance.
    ///
    /// # Panics
    ///
    /// If `inst` belongs to another store.
    #[must_use]
    pub fn export(&self, inst: Instance, name: &str) -> Option<Extern> {
        self.inner.export(inst, name)
    }

    /// The exported function `name` of an instance.
    ///
    /// # Panics
    ///
    /// If `inst` belongs to another store.
    #[must_use]
    pub fn export_func(&self, inst: Instance, name: &str) -> Option<Func> {
        self.export(inst, name)?.func()
    }

    /// The module an instance was made from.
    ///
    /// # Panics
    ///
    /// If `inst` belongs to another store.
    #[must_use]
    pub fn module(&self, inst: Instance) -> &Arc<Module> {
        self.inner.own(inst.store);
        &self.inner.rt.instances[inst.index as usize].module
    }

    /// Instantiates `module` with `imports` (one for each of its imports, in order): allocates
    /// its functions, tables, memory and globals, initializes the active segments, and runs its
    /// start function under `budget`.
    ///
    /// # Errors
    ///
    /// An import that does not fit, an instance over the store's limits, or a trap while
    /// initializing (see [`InstantiateError`]); [`Trap::Ended`] if the store has ended.
    pub fn instantiate(
        &mut self,
        module: &Arc<Module>,
        imports: &[Extern],
        budget: &Budget,
    ) -> Result<Instance, InstantiateError> {
        if self.inner.ended {
            return Err(InstantiateError::Trap(Trap::Ended));
        }
        let m = &**module;
        if imports.len() != m.imports.len() {
            return Err(InstantiateError::Unlinkable {
                index: imports.len().min(m.imports.len()),
                message: "wrong number of imports",
            });
        }
        let id = self.inner.rt.id;
        let mut funcs = Vec::with_capacity(m.funcs.len());
        let mut tables = Vec::with_capacity(m.tables.len());
        let mut memory = None;
        let mut globals = Vec::with_capacity(m.globals.len());
        for (index, (imp, ext)) in m.imports.iter().zip(imports).enumerate() {
            let bad = |message| InstantiateError::Unlinkable { index, message };
            let (store, fits) = match (&imp.ty, *ext) {
                (ExternType::Func(ft), Extern::Func(f)) => {
                    let ok = f.store == id
                        && self.inner.rt.types[self.inner.rt.funcs[f.index as usize].ty as usize]
                            == *ft;
                    funcs.push(f.index);
                    (f.store, ok)
                }
                (ExternType::Table(tt), Extern::Table(t)) => {
                    let ok = t.store == id && {
                        let e = &self.inner.rt.tables[t.index as usize];
                        e.elem == tt.elem
                            && limits_fit(e.elems.len() as u32, e.declared_max, tt.limits)
                    };
                    tables.push(t.index);
                    (t.store, ok)
                }
                (ExternType::Memory(mt), Extern::Memory(mm)) => {
                    let ok = mm.store == id && {
                        let e = &self.inner.rt.memories[mm.index as usize];
                        limits_fit((e.data.len() / PAGE) as u32, e.declared_max, mt.limits)
                    };
                    memory = Some(mm.index);
                    (mm.store, ok)
                }
                (ExternType::Global(gt), Extern::Global(g)) => {
                    let ok = g.store == id && self.inner.rt.globals[g.index as usize].ty == *gt;
                    globals.push(g.index);
                    (g.store, ok)
                }
                _ => (id, false),
            };
            if store != id {
                return Err(bad("import from another store"));
            }
            if !fits {
                return Err(bad("incompatible import type"));
            }
        }
        // Over a limit is checked before anything is allocated.
        for t in &m.tables[m.imported_tables as usize..] {
            if t.limits.min > self.inner.rt.limits.max_table_elements {
                return Err(InstantiateError::Limit("max_table_elements"));
            }
        }
        let new_tables = m.tables[m.imported_tables as usize..]
            .iter()
            .try_fold(0u64, |n, t| n.checked_add(u64::from(t.limits.min)))
            .ok_or(InstantiateError::Limit("max_total_table_elements"))?;
        if self
            .inner
            .rt
            .total_table_elements
            .checked_add(new_tables)
            .is_none_or(|n| n > self.inner.rt.limits.max_total_table_elements)
        {
            return Err(InstantiateError::Limit("max_total_table_elements"));
        }
        if let (Some(mt), false) = (m.memory, m.memory_imported) {
            if mt.limits.min > self.inner.rt.max_pages() {
                return Err(InstantiateError::Limit("max_memory"));
            }
        }
        let new_elem_items = m
            .elems
            .iter()
            .try_fold(0u64, |n, e| n.checked_add(e.items.len() as u64))
            .ok_or(InstantiateError::Limit("max_total_elem_items"))?;
        if self
            .inner
            .rt
            .total_elem_items
            .checked_add(new_elem_items)
            .is_none_or(|n| n > self.inner.rt.limits.max_total_elem_items)
        {
            return Err(InstantiateError::Limit("max_total_elem_items"));
        }
        // Pre-reserve segment storage before mutating store state so allocation failure returns
        // an error rather than aborting.
        let mut elem_bufs: Vec<Vec<u64>> = Vec::new();
        elem_bufs
            .try_reserve_exact(m.elems.len())
            .map_err(|_| InstantiateError::Limit("max_total_elem_items"))?;
        for e in &m.elems {
            let mut buf = Vec::new();
            buf.try_reserve_exact(e.items.len())
                .map_err(|_| InstantiateError::Limit("max_total_elem_items"))?;
            elem_bufs.push(buf);
        }
        let inst = self.inner.rt.instances.len() as u32;
        let types: Box<[u32]> = m.types.iter().map(|t| self.inner.rt.intern(t)).collect();
        for (def, &ty) in m.funcs[m.imported_funcs as usize..].iter().enumerate() {
            funcs.push(self.inner.rt.funcs.len() as u32);
            self.inner.rt.funcs.push(FuncEntity {
                ty: types[ty as usize],
                kind: FuncKind::Wasm {
                    inst,
                    def: def as u32,
                },
            });
        }
        for &t in &m.tables[m.imported_tables as usize..] {
            tables.push(self.add_table(t, 0).index);
        }
        if let (Some(mt), false) = (m.memory, m.memory_imported) {
            memory = Some(self.add_memory(mt).index);
        }
        for (k, &ty) in m.globals[m.imported_globals as usize..].iter().enumerate() {
            let value = self.inner.rt.eval(&m.global_inits[k], &funcs, &globals);
            globals.push(self.inner.rt.globals.len() as u32);
            self.inner.rt.globals.push(GlobalEntity { value, ty });
        }
        let elems = m
            .elems
            .iter()
            .zip(elem_bufs)
            .map(|(e, mut buf)| {
                for x in &e.items {
                    buf.push(self.inner.rt.eval(x, &funcs, &globals));
                }
                buf.into_boxed_slice()
            })
            .collect();
        self.inner.rt.total_elem_items += new_elem_items;
        self.inner.rt.segments.push(Segments {
            elems,
            data_dropped: vec![false; m.datas.len()],
        });
        self.inner.rt.instances.push(InstanceData {
            module: Arc::clone(module),
            funcs: funcs.into(),
            tables: tables.into(),
            memory,
            globals: globals.into(),
            types,
        });
        if let Err(t) = self.init_segments(inst, budget) {
            self.inner.end_on(&t);
            return Err(InstantiateError::Trap(t));
        }
        Ok(Instance {
            store: id,
            index: inst,
        })
    }

    /// The active segments, in order, then the start function.
    fn init_segments(&mut self, inst: u32, budget: &Budget) -> Result<(), Trap> {
        let module = Arc::clone(&self.inner.rt.instances[inst as usize].module);
        let d = &self.inner.rt.instances[inst as usize];
        let (tables, memory) = (d.tables.clone(), d.memory);
        let globals = d.globals.clone();
        let funcs = d.funcs.clone();
        for (k, seg) in module.elems.iter().enumerate() {
            match &seg.mode {
                SegmentMode::Passive => continue,
                SegmentMode::Declared => {}
                SegmentMode::Active { index, offset } => {
                    let off = self.inner.rt.eval(offset, &funcs, &globals) as u32 as usize;
                    let items = &self.inner.rt.segments[inst as usize].elems[k];
                    let t = &mut self.inner.rt.tables[tables[*index as usize] as usize];
                    let end = off
                        .checked_add(items.len())
                        .filter(|&e| e <= t.elems.len())
                        .ok_or(Trap::TableOutOfBounds)?;
                    t.elems[off..end].copy_from_slice(items);
                }
            }
            let dropped = self.inner.rt.segments[inst as usize].elems[k].len() as u64;
            self.inner.rt.segments[inst as usize].elems[k] = Box::default();
            self.inner.rt.total_elem_items =
                self.inner.rt.total_elem_items.saturating_sub(dropped);
        }
        for (k, seg) in module.datas.iter().enumerate() {
            let SegmentMode::Active { offset, .. } = &seg.mode else {
                continue;
            };
            let off = self.inner.rt.eval(offset, &funcs, &globals) as u32 as usize;
            let mem = match memory {
                Some(mm) => &mut self.inner.rt.memories[mm as usize].data,
                None => return Err(Trap::MemoryOutOfBounds),
            };
            let end = off
                .checked_add(seg.bytes.len())
                .filter(|&e| e <= mem.len())
                .ok_or(Trap::MemoryOutOfBounds)?;
            mem[off..end].copy_from_slice(&seg.bytes);
            self.inner.rt.segments[inst as usize].data_dropped[k] = true;
        }
        if let Some(f) = module.start {
            let f = funcs[f as usize];
            self.inner.pending = None;
            let mut meter = Meter::new(budget);
            let ctx = CallCtx {
                hosts: &self.hosts,
                interrupt: budget.interrupt_flag(),
            };
            let r = self.inner.invoke(&ctx, f, &[], &mut [], &mut meter);
            self.inner.fuel_used = meter.used();
            r?;
        }
        Ok(())
    }

    /// Initializes a WASI reactor: calls the instance's export `_initialize`, a function
    /// taking and returning nothing, under `budget`, if it has one, and says whether it did. A
    /// reactor (Go's `-buildmode=c-shared`, TinyGo's, a Rust `cdylib`) is initialized once,
    /// before any other of its exports is called.
    ///
    /// # Errors
    ///
    /// The trap that stopped it, which ends the store, as [`Store::call`]; [`Trap::BadCall`]
    /// if `_initialize` is not a function of type `(func)`.
    ///
    /// # Panics
    ///
    /// If `inst` belongs to another store.
    pub fn initialize_reactor(&mut self, inst: Instance, budget: &Budget) -> Result<bool, Trap> {
        let Some(ext) = self.export(inst, "_initialize") else {
            return Ok(false);
        };
        let f = ext
            .func()
            .ok_or(Trap::BadCall("_initialize is not a function"))?;
        self.call(f, &[], &mut [], budget)?;
        Ok(true)
    }

    /// Calls `f` with `args`, writing its results to `results`, under `budget`.
    ///
    /// # Errors
    ///
    /// The [`Trap`] that stopped it, which ends the store; [`Trap::Ended`] if the store has
    /// ended; [`Trap::BadCall`] (nothing run, the store goes on) if `args` or `results` do not
    /// fit the function's type or `f` belongs to another store.
    pub fn call(
        &mut self,
        f: Func,
        args: &[Value],
        results: &mut [Value],
        budget: &Budget,
    ) -> Result<(), Trap> {
        if self.inner.ended {
            return Err(Trap::Ended);
        }
        if f.store != self.inner.rt.id {
            return Err(Trap::BadCall("a function of another store"));
        }
        self.inner.pending = None;
        let mut meter = Meter::new(budget);
        let ctx = CallCtx {
            hosts: &self.hosts,
            interrupt: budget.interrupt_flag(),
        };
        let r = self.inner.invoke(&ctx, f.index, args, results, &mut meter);
        self.inner.fuel_used = meter.used();
        if let Err(t) = &r {
            self.inner.end_on(t);
        }
        r
    }
}

impl<S> StoreInner<S> {
    fn own(&self, store: u64) {
        assert!(store == self.rt.id, "a handle of another store");
    }

    fn func_type(&self, f: Func) -> &FuncType {
        self.own(f.store);
        &self.rt.types[self.rt.funcs[f.index as usize].ty as usize]
    }

    fn export(&self, inst: Instance, name: &str) -> Option<Extern> {
        self.own(inst.store);
        let d = &self.rt.instances[inst.index as usize];
        let e = d.module.export(name)?;
        let store = self.rt.id;
        let i = e.index as usize;
        Some(match e.kind {
            ExportKind::Func => Extern::Func(Func {
                store,
                index: d.funcs[i],
            }),
            ExportKind::Table => Extern::Table(Table {
                store,
                index: d.tables[i],
            }),
            ExportKind::Memory => Extern::Memory(Memory {
                store,
                index: d.memory?,
            }),
            ExportKind::Global => Extern::Global(Global {
                store,
                index: d.globals[i],
            }),
        })
    }

    fn end_on(&mut self, t: &Trap) {
        if t.ends_store() && self.trap_ends && !self.ended {
            self.ended = true;
            self.ended_by = Some(t.clone());
        }
    }

    /// Records `t`, a trap in a call a host function made, to end the outer call with.
    fn fail(&mut self, t: Trap) -> Result<(), Trap> {
        if self.pending.is_none() {
            self.pending = Some(t.clone());
        }
        Err(t)
    }

    /// The first slot above the frames on the stack: where a call a host function makes starts.
    fn stack_top(&self) -> usize {
        self.rt.frames.last().map_or(0, |fr| {
            let c = &self.rt.instances[fr.inst as usize].module.compiled[fr.func as usize];
            fr.base as usize + c.frame as usize
        })
    }

    /// Runs `f` on top of the frames already on the stack (none, unless a host function called
    /// it), under `meter`.
    fn invoke(
        &mut self,
        ctx: &CallCtx<'_, S>,
        f: u32,
        args: &[Value],
        results: &mut [Value],
        meter: &mut Meter,
    ) -> Result<(), Trap> {
        let fe = self.rt.funcs[f as usize];
        let ty = &self.rt.types[fe.ty as usize];
        if args.len() != ty.params().len()
            || results.len() != ty.results().len()
            || args.iter().zip(ty.params()).any(|(a, &t)| a.ty() != t)
        {
            return Err(Trap::BadCall(
                "arguments or results do not fit the function's type",
            ));
        }
        match fe.kind {
            FuncKind::Host(h) => {
                for (r, &t) in results.iter_mut().zip(ty.results()) {
                    *r = Value::default_of(t);
                }
                let id = self.rt.id;
                let mut caller = Caller {
                    store: self,
                    ctx,
                    instance: None,
                    meter,
                };
                let r = match &ctx.hosts[h as usize] {
                    HostFn::Values(f) => f(&mut caller, args, results),
                    HostFn::Slots(f) => {
                        let mut slots = [0u64; MAX_TYPED];
                        let n = args.len().max(results.len()).min(MAX_TYPED);
                        for (s, a) in slots.iter_mut().zip(args) {
                            *s = a.to_slot(id).unwrap_or(0);
                        }
                        let r = f(&mut caller, &mut slots[..n]);
                        let ty = &caller.store.rt.types[fe.ty as usize];
                        for ((r, &s), &t) in results.iter_mut().zip(&slots).zip(ty.results()) {
                            *r = Value::from_slot(s, t, id);
                        }
                        r
                    }
                };
                if let Some(t) = self.pending.take() {
                    return Err(t);
                }
                r?;
                let ty = &self.rt.types[fe.ty as usize];
                if results.iter().zip(ty.results()).any(|(r, &t)| r.ty() != t) {
                    return Err(Trap::Host(
                        "a host function's result of the wrong type".into(),
                    ));
                }
                Ok(())
            }
            FuncKind::Wasm { inst, def } => {
                let base = self.stack_top();
                let floor = self.rt.frames.len();
                let module = &self.rt.instances[inst as usize].module;
                let c = &module.compiled[def as usize];
                let (frame, params, locals) =
                    (c.frame as usize, c.params as usize, c.locals as usize);
                let end = base + frame;
                if end > self.rt.limits.max_value_stack as usize {
                    return Err(Trap::ValueStackExhausted);
                }
                if floor >= self.rt.limits.max_call_depth as usize {
                    return Err(Trap::CallStackExhausted);
                }
                let entry_fuel = match c.code.first() {
                    Some(&Instr::Fuel { n }) => Some(u64::from(n)),
                    _ => None,
                };
                if self.rt.stack.len() < end {
                    self.rt.stack.resize(end, 0);
                }
                for (k, a) in args.iter().enumerate() {
                    self.rt.stack[base + k] = a
                        .to_slot(self.rt.id)
                        .ok_or(Trap::BadCall("a function of another store"))?;
                }
                self.rt.stack[base + params..base + locals].fill(0);
                let pc = match entry_fuel {
                    Some(n) => {
                        meter.take(n, ctx.interrupt)?;
                        1
                    }
                    None => 0,
                };
                self.rt.frames.push(Frame {
                    inst,
                    func: def,
                    pc,
                    base: base as u32,
                });
                let r = self.run(ctx, meter, floor);
                self.rt.frames.truncate(floor);
                r?;
                let ty = &self.rt.types[fe.ty as usize];
                for (k, (r, &t)) in results.iter_mut().zip(ty.results()).enumerate() {
                    *r = Value::from_slot(self.rt.stack[base + k], t, self.rt.id);
                }
                Ok(())
            }
        }
    }

    /// Runs the frames on the stack, calling host functions as they come.
    fn run(&mut self, ctx: &CallCtx<'_, S>, meter: &mut Meter, floor: usize) -> Result<(), Trap> {
        loop {
            match self.rt.run(meter, ctx.interrupt, floor)? {
                Exit::Done => return Ok(()),
                Exit::Host(call) => self.call_host(ctx, meter, call)?,
            }
        }
    }

    fn call_host(
        &mut self,
        ctx: &CallCtx<'_, S>,
        meter: &mut Meter,
        call: HostCall,
    ) -> Result<(), Trap> {
        let f = match &ctx.hosts[call.host as usize] {
            HostFn::Slots(f) => f,
            HostFn::Values(f) => {
                return self.call_host_values(ctx, f, meter, call);
            }
        };
        // A typed host function: its arguments' slots in, its results' slots out, no values.
        let base = call.base as usize;
        let (np, nr) = {
            let t = &self.rt.types[call.ty as usize];
            (t.params().len(), t.results().len())
        };
        let n = np.max(nr);
        if n > MAX_TYPED {
            return Err(Trap::Host(
                "a typed host function of too many values".into(),
            ));
        }
        let mut slots = [0u64; MAX_TYPED];
        slots[..np].copy_from_slice(&self.rt.stack[base..base + np]);
        let mut caller = Caller {
            store: self,
            ctx,
            instance: Some(call.inst),
            meter,
        };
        let r = f(&mut caller, &mut slots[..n]);
        if let Some(t) = self.pending.take() {
            return Err(t);
        }
        r?;
        self.rt.stack[base..base + nr].copy_from_slice(&slots[..nr]);
        Ok(())
    }

    /// `call_host` for a host function over values.
    fn call_host_values(
        &mut self,
        ctx: &CallCtx<'_, S>,
        host: &ValuesFn<S>,
        meter: &mut Meter,
        call: HostCall,
    ) -> Result<(), Trap> {
        let base = call.base as usize;
        let mut args = std::mem::take(&mut self.args);
        let mut results = std::mem::take(&mut self.results);
        args.clear();
        results.clear();
        let id = self.rt.id;
        let t = &self.rt.types[call.ty as usize];
        args.extend(
            t.params()
                .iter()
                .enumerate()
                .map(|(k, &t)| Value::from_slot(self.rt.stack[base + k], t, id)),
        );
        results.extend(t.results().iter().map(|&t| Value::default_of(t)));
        let mut caller = Caller {
            store: self,
            ctx,
            instance: Some(call.inst),
            meter,
        };
        let r = host(&mut caller, &args, &mut results);
        let r = match self.pending.take() {
            Some(t) => Err(t),
            None => r,
        };
        let r = r.and_then(|()| {
            let ty = &self.rt.types[call.ty as usize];
            for (k, (v, &t)) in results.iter().zip(ty.results()).enumerate() {
                if v.ty() != t {
                    return Err(Trap::Host(
                        "a host function's result of the wrong type".into(),
                    ));
                }
                self.rt.stack[base + k] = v.to_slot(id).ok_or_else(|| {
                    Trap::Host("a host function's result from another store".into())
                })?;
            }
            Ok(())
        });
        self.args = args;
        self.results = results;
        r
    }
}
