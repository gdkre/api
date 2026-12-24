//! Native C ABI (`v1`) for GDK debugger engine plugins.
//!
//! No Rust memory layouts, trait objects, allocators, or unwinds cross this boundary.
//! Structured metadata, commands, and events are encoded as UTF-8 JSON written into
//! host-owned [`GdkDebugByteSink`] callbacks, while bulk virtual/physical memory
//! reads and writes use raw caller-provided byte buffers.

use super::error::{DebugError, DebugResult, status};
use super::types::{
    DebugCommand, DebugEvent, DebugLogLevel, DebugOutput, MemoryAddressSpace, TargetConfig,
};
use super::{DebugEngine, DebugEventSink, DebugSession, dispatch_session_command};
use serde::Serialize;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

/// Current C ABI version for native [`DebugEngine`] plugins.
pub const DEBUGGER_ENGINE_ABI_VERSION: u32 = 1;

/// Exported symbol returning [`DEBUGGER_ENGINE_ABI_VERSION`].
pub const SYMBOL_ENGINE_ABI_VERSION: &[u8] = b"gdk_debugger_engine_abi_version\0";

/// Exported symbol returning `*const GdkDebugEngineVTable`.
pub const SYMBOL_ENGINE_VTABLE_V1: &[u8] = b"gdk_debugger_engine_vtable_v1\0";

/// Virtual memory address space discriminant for fast FFI memory operations.
pub const MEMORY_SPACE_VIRTUAL: u32 = 0;

/// Physical memory address space discriminant for fast FFI memory operations.
pub const MEMORY_SPACE_PHYSICAL: u32 = 1;

/// Host-owned byte sink so plugins never allocate memory that the host must free.
#[repr(C)]
pub struct GdkDebugByteSink {
    pub user_data: *mut c_void,
    pub write: unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize) -> i32,
}

/// Host-owned byte buffer producing a [`GdkDebugByteSink`].
pub struct ByteSinkBuffer {
    bytes: Vec<u8>,
}

impl ByteSinkBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Borrow a [`GdkDebugByteSink`] writing into this buffer.
    pub fn as_ffi(&mut self) -> GdkDebugByteSink {
        GdkDebugByteSink {
            user_data: (&mut self.bytes as *mut Vec<u8>).cast::<c_void>(),
            write: vec_byte_sink_write,
        }
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    #[must_use]
    pub fn into_string_lossy(self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

impl Default for ByteSinkBuffer {
    fn default() -> Self {
        Self::new()
    }
}

unsafe extern "C" fn vec_byte_sink_write(
    user_data: *mut c_void,
    data: *const u8,
    len: usize,
) -> i32 {
    if user_data.is_null() {
        return status::INVALID_ARGUMENT;
    }
    if len == 0 {
        return status::OK;
    }
    if data.is_null() {
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: `user_data` points to the live `Vec<u8>` created by `ByteSinkBuffer::as_ffi`,
    // and `data` is readable for `len` bytes during this synchronous callback.
    let target = unsafe { &mut *user_data.cast::<Vec<u8>>() };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    target.extend_from_slice(slice);
    status::OK
}

/// Write bytes into an optional host-provided [`GdkDebugByteSink`].
///
/// # Safety
/// If `sink` is non-null, it must point to a valid [`GdkDebugByteSink`].
pub unsafe fn write_sink(sink: *mut GdkDebugByteSink, bytes: &[u8]) -> i32 {
    if sink.is_null() {
        return status::OK;
    }
    // SAFETY: Caller guarantees `sink` is valid for the duration of this call.
    let sink_ref = unsafe { &*sink };
    unsafe { (sink_ref.write)(sink_ref.user_data, bytes.as_ptr(), bytes.len()) }
}

/// Host callbacks passed to [`GdkDebugEngineVTable::connect`] for live events, output, and logs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GdkDebugEventCallbacks {
    pub abi_version: u32,
    pub struct_size: usize,
    pub user_data: *mut c_void,
    /// Called with UTF-8 JSON encoding of [`DebugEvent`].
    pub emit_event:
        Option<unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize)>,
    /// Called with UTF-8 JSON encoding of [`DebugOutput`].
    pub emit_output:
        Option<unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize)>,
    /// Called with diagnostic log lines (`level` matches [`DebugLogLevel`]).
    pub log: Option<
        unsafe extern "C" fn(user_data: *mut c_void, level: u32, data: *const u8, len: usize),
    >,
}

// SAFETY: The ABI contract requires host event callbacks to be thread-safe (`Send + Sync`)
// and remain valid until after `destroy_session` returns.
unsafe impl Send for GdkDebugEventCallbacks {}
unsafe impl Sync for GdkDebugEventCallbacks {}

struct FfiEventSink {
    callbacks: GdkDebugEventCallbacks,
}

impl DebugEventSink for FfiEventSink {
    fn emit_event(&self, event: DebugEvent) {
        let Some(callback) = self.callbacks.emit_event else {
            return;
        };
        if let Ok(bytes) = serde_json::to_vec(&event) {
            // SAFETY: Host guarantees `callbacks` remain valid until `destroy_session` returns.
            unsafe { callback(self.callbacks.user_data, bytes.as_ptr(), bytes.len()) };
        }
    }

    fn emit_output(&self, output: DebugOutput) {
        if let Some(callback) = self.callbacks.emit_output {
            if let Ok(bytes) = serde_json::to_vec(&output) {
                // SAFETY: Host guarantees `callbacks` remain valid until `destroy_session` returns.
                unsafe { callback(self.callbacks.user_data, bytes.as_ptr(), bytes.len()) };
            }
            return;
        }
        self.emit_event(DebugEvent::Output { output });
    }

    fn log(&self, level: DebugLogLevel, message: &str) {
        let Some(callback) = self.callbacks.log else {
            return;
        };
        // SAFETY: Host guarantees `callbacks` remain valid until `destroy_session` returns.
        unsafe {
            callback(
                self.callbacks.user_data,
                level as u32,
                message.as_ptr(),
                message.len(),
            );
        }
    }
}

/// Fast binary memory read slot over FFI.
pub type FastReadMemoryFn = unsafe extern "C" fn(
    session: *mut c_void,
    address_space: u32,
    address: u64,
    buffer: *mut u8,
    size: usize,
    bytes_read: *mut usize,
    err_sink: *mut GdkDebugByteSink,
) -> i32;

/// Fast binary memory write slot over FFI.
pub type FastWriteMemoryFn = unsafe extern "C" fn(
    session: *mut c_void,
    address_space: u32,
    address: u64,
    buffer: *const u8,
    size: usize,
    bytes_written: *mut usize,
    err_sink: *mut GdkDebugByteSink,
) -> i32;

/// C ABI v1 vtable exported by a native GDK debugger engine plugin.
#[repr(C)]
pub struct GdkDebugEngineVTable {
    pub abi_version: u32,
    pub vtable_size: usize,
    /// Allocate an engine instance. Returns null on failure after writing UTF-8 error text to `err_sink`.
    pub create_engine: unsafe extern "C" fn(err_sink: *mut GdkDebugByteSink) -> *mut c_void,
    /// Destroy an engine instance returned by `create_engine`.
    pub destroy_engine: unsafe extern "C" fn(engine: *mut c_void),
    /// Write UTF-8 JSON [`super::EngineMetadata`] into `out_sink`.
    pub metadata: unsafe extern "C" fn(
        engine: *mut c_void,
        out_sink: *mut GdkDebugByteSink,
        err_sink: *mut GdkDebugByteSink,
    ) -> i32,
    /// Open a [`DebugSession`] for a UTF-8 JSON [`TargetConfig`].
    pub connect: unsafe extern "C" fn(
        engine: *mut c_void,
        target_json: *const u8,
        target_len: usize,
        callbacks: *const GdkDebugEventCallbacks,
        out_session: *mut *mut c_void,
        err_sink: *mut GdkDebugByteSink,
    ) -> i32,
    /// Destroy a session handle returned by `connect`.
    pub destroy_session: unsafe extern "C" fn(session: *mut c_void),
    /// Dispatch a UTF-8 JSON [`DebugCommand`] on a live session, writing JSON result to `out_sink`.
    pub dispatch_session: unsafe extern "C" fn(
        session: *mut c_void,
        command_json: *const u8,
        command_len: usize,
        out_sink: *mut GdkDebugByteSink,
        err_sink: *mut GdkDebugByteSink,
    ) -> i32,
    /// Optional fast binary virtual/physical memory read slot.
    pub read_memory: Option<FastReadMemoryFn>,
    /// Optional fast binary virtual/physical memory write slot.
    pub write_memory: Option<FastWriteMemoryFn>,
}

struct SessionBox {
    session: Box<dyn DebugSession>,
}

unsafe fn write_json_result<R: Serialize>(
    result: DebugResult<R>,
    out_sink: *mut GdkDebugByteSink,
    err_sink: *mut GdkDebugByteSink,
) -> i32 {
    match result {
        Ok(value) => match serde_json::to_vec(&value) {
            Ok(bytes) => unsafe { write_sink(out_sink, &bytes) },
            Err(error) => {
                let message = format!("Failed to serialize debugger response: {error}");
                let _ = unsafe { write_sink(err_sink, message.as_bytes()) };
                status::INTERNAL
            }
        },
        Err(error) => {
            let _ = unsafe { write_sink(err_sink, error.message.as_bytes()) };
            error.code.to_status()
        }
    }
}

unsafe extern "C" fn trampoline_create_default<E: DebugEngine + Default + 'static>(
    err_sink: *mut GdkDebugByteSink,
) -> *mut c_void {
    let created = catch_unwind(AssertUnwindSafe(E::default));
    match created {
        Ok(engine) => Box::into_raw(Box::new(engine)).cast::<c_void>(),
        Err(_) => {
            let _ = unsafe { write_sink(err_sink, b"Debugger engine constructor panicked") };
            std::ptr::null_mut()
        }
    }
}

unsafe extern "C" fn trampoline_destroy_engine<E: DebugEngine + 'static>(engine: *mut c_void) {
    if engine.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `engine` was created by `Box::into_raw(Box::new(engine))` in `create_engine`.
        unsafe { drop(Box::from_raw(engine.cast::<E>())) };
    }));
}

unsafe extern "C" fn trampoline_metadata<E: DebugEngine + 'static>(
    engine: *mut c_void,
    out_sink: *mut GdkDebugByteSink,
    err_sink: *mut GdkDebugByteSink,
) -> i32 {
    if engine.is_null() {
        let _ = unsafe { write_sink(err_sink, b"Null debugger engine handle") };
        return status::INVALID_ARGUMENT;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `engine` is a live `E` created by `create_engine`.
        let engine_ref = unsafe { &*engine.cast::<E>() };
        Ok(engine_ref.metadata())
    }));
    match outcome {
        Ok(result) => unsafe { write_json_result(result, out_sink, err_sink) },
        Err(_) => {
            let _ = unsafe { write_sink(err_sink, b"Debugger engine metadata() panicked") };
            status::INTERNAL
        }
    }
}

unsafe extern "C" fn trampoline_connect<E: DebugEngine + 'static>(
    engine: *mut c_void,
    target_json: *const u8,
    target_len: usize,
    callbacks: *const GdkDebugEventCallbacks,
    out_session: *mut *mut c_void,
    err_sink: *mut GdkDebugByteSink,
) -> i32 {
    if engine.is_null() || out_session.is_null() || (target_len > 0 && target_json.is_null()) {
        let _ = unsafe { write_sink(err_sink, b"Invalid connect arguments") };
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: `out_session` is verified non-null.
    unsafe { *out_session = std::ptr::null_mut() };

    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `engine` is a live `E` created by `create_engine`.
        let engine_ref = unsafe { &*engine.cast::<E>() };
        let slice = if target_len == 0 {
            &[][..]
        } else {
            // SAFETY: Host supplies readable `target_json` slice of `target_len` bytes.
            unsafe { std::slice::from_raw_parts(target_json, target_len) }
        };
        let target: TargetConfig = serde_json::from_slice(slice).map_err(|error| {
            DebugError::invalid_argument(format!("Invalid TargetConfig JSON: {error}"))
        })?;
        let sink: Arc<dyn DebugEventSink> = if callbacks.is_null() {
            Arc::new(super::NoopDebugEventSink)
        } else {
            // SAFETY: `callbacks` is verified non-null and valid for the session lifetime.
            let cb = unsafe { *callbacks };
            Arc::new(FfiEventSink { callbacks: cb })
        };
        engine_ref.connect(target, sink)
    }));

    match outcome {
        Ok(Ok(session)) => {
            let boxed = Box::into_raw(Box::new(SessionBox { session })).cast::<c_void>();
            // SAFETY: `out_session` is verified non-null.
            unsafe { *out_session = boxed };
            status::OK
        }
        Ok(Err(error)) => {
            let _ = unsafe { write_sink(err_sink, error.message.as_bytes()) };
            error.code.to_status()
        }
        Err(_) => {
            let _ = unsafe { write_sink(err_sink, b"Debugger engine connect() panicked") };
            status::INTERNAL
        }
    }
}

unsafe extern "C" fn trampoline_destroy_session(session: *mut c_void) {
    if session.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `session` was created by `Box::into_raw(Box::new(SessionBox { .. }))`.
        unsafe { drop(Box::from_raw(session.cast::<SessionBox>())) };
    }));
}

unsafe extern "C" fn trampoline_dispatch_session(
    session: *mut c_void,
    command_json: *const u8,
    command_len: usize,
    out_sink: *mut GdkDebugByteSink,
    err_sink: *mut GdkDebugByteSink,
) -> i32 {
    if session.is_null() || (command_len > 0 && command_json.is_null()) {
        let _ = unsafe { write_sink(err_sink, b"Invalid dispatch_session arguments") };
        return status::INVALID_ARGUMENT;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `session` is a live `SessionBox` created by `trampoline_connect`.
        let session_box = unsafe { &*session.cast::<SessionBox>() };
        let slice = if command_len == 0 {
            &[][..]
        } else {
            // SAFETY: Host supplies readable `command_json` slice of `command_len` bytes.
            unsafe { std::slice::from_raw_parts(command_json, command_len) }
        };
        let command: DebugCommand = serde_json::from_slice(slice).map_err(|error| {
            DebugError::invalid_argument(format!("Invalid DebugCommand JSON: {error}"))
        })?;
        dispatch_session_command(session_box.session.as_ref(), command)
    }));
    match outcome {
        Ok(result) => unsafe { write_json_result(result, out_sink, err_sink) },
        Err(_) => {
            let _ = unsafe { write_sink(err_sink, b"Debugger session dispatch panicked") };
            status::INTERNAL
        }
    }
}

fn decode_address_space(raw: u32) -> DebugResult<MemoryAddressSpace> {
    match raw {
        MEMORY_SPACE_VIRTUAL => Ok(MemoryAddressSpace::Virtual),
        MEMORY_SPACE_PHYSICAL => Ok(MemoryAddressSpace::Physical),
        other => Err(DebugError::invalid_argument(format!(
            "Unknown memory address space discriminant: {other}"
        ))),
    }
}

unsafe extern "C" fn trampoline_read_memory(
    session: *mut c_void,
    address_space: u32,
    address: u64,
    buffer: *mut u8,
    size: usize,
    bytes_read: *mut usize,
    err_sink: *mut GdkDebugByteSink,
) -> i32 {
    if session.is_null() || bytes_read.is_null() || (size > 0 && buffer.is_null()) {
        let _ = unsafe { write_sink(err_sink, b"Invalid read_memory arguments") };
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: `bytes_read` is non-null.
    unsafe { *bytes_read = 0 };
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let space = decode_address_space(address_space)?;
        // SAFETY: `session` is a live `SessionBox`.
        let session_box = unsafe { &*session.cast::<SessionBox>() };
        match space {
            MemoryAddressSpace::Virtual => session_box.session.read_memory(address, size),
            MemoryAddressSpace::Physical => session_box.session.read_physical_memory(address, size),
        }
    }));
    match outcome {
        Ok(Ok(result)) => {
            let copy_len = result.bytes.len().min(size);
            if copy_len > 0 {
                // SAFETY: `buffer` has at least `size >= copy_len` writable bytes.
                unsafe { std::ptr::copy_nonoverlapping(result.bytes.as_ptr(), buffer, copy_len) };
            }
            // SAFETY: `bytes_read` is non-null.
            unsafe { *bytes_read = copy_len };
            status::OK
        }
        Ok(Err(error)) => {
            let _ = unsafe { write_sink(err_sink, error.message.as_bytes()) };
            error.code.to_status()
        }
        Err(_) => {
            let _ = unsafe { write_sink(err_sink, b"Debugger session read_memory panicked") };
            status::INTERNAL
        }
    }
}

unsafe extern "C" fn trampoline_write_memory(
    session: *mut c_void,
    address_space: u32,
    address: u64,
    buffer: *const u8,
    size: usize,
    bytes_written: *mut usize,
    err_sink: *mut GdkDebugByteSink,
) -> i32 {
    if session.is_null() || bytes_written.is_null() || (size > 0 && buffer.is_null()) {
        let _ = unsafe { write_sink(err_sink, b"Invalid write_memory arguments") };
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: `bytes_written` is non-null.
    unsafe { *bytes_written = 0 };
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let space = decode_address_space(address_space)?;
        // SAFETY: `session` is a live `SessionBox`.
        let session_box = unsafe { &*session.cast::<SessionBox>() };
        let data = if size == 0 {
            &[][..]
        } else {
            // SAFETY: `buffer` is valid for `size` readable bytes.
            unsafe { std::slice::from_raw_parts(buffer, size) }
        };
        match space {
            MemoryAddressSpace::Virtual => session_box.session.write_memory(address, data),
            MemoryAddressSpace::Physical => {
                session_box.session.write_physical_memory(address, data)
            }
        }
    }));
    match outcome {
        Ok(Ok(written)) => {
            // SAFETY: `bytes_written` is non-null.
            unsafe { *bytes_written = written };
            status::OK
        }
        Ok(Err(error)) => {
            let _ = unsafe { write_sink(err_sink, error.message.as_bytes()) };
            error.code.to_status()
        }
        Err(_) => {
            let _ = unsafe { write_sink(err_sink, b"Debugger session write_memory panicked") };
            status::INTERNAL
        }
    }
}

/// Construct a static [`GdkDebugEngineVTable`] for any [`DebugEngine`] implementing [`Default`].
#[must_use]
pub const fn vtable_for<E: DebugEngine + Default + 'static>() -> GdkDebugEngineVTable {
    GdkDebugEngineVTable {
        abi_version: DEBUGGER_ENGINE_ABI_VERSION,
        vtable_size: std::mem::size_of::<GdkDebugEngineVTable>(),
        create_engine: trampoline_create_default::<E>,
        destroy_engine: trampoline_destroy_engine::<E>,
        metadata: trampoline_metadata::<E>,
        connect: trampoline_connect::<E>,
        destroy_session: trampoline_destroy_session,
        dispatch_session: trampoline_dispatch_session,
        read_memory: Some(trampoline_read_memory),
        write_memory: Some(trampoline_write_memory),
    }
}

/// Construct a [`GdkDebugEngineVTable`] using a custom `create_engine` trampoline.
#[must_use]
pub const fn vtable_with_factory<E: DebugEngine + 'static>(
    create_engine: unsafe extern "C" fn(err_sink: *mut GdkDebugByteSink) -> *mut c_void,
) -> GdkDebugEngineVTable {
    GdkDebugEngineVTable {
        abi_version: DEBUGGER_ENGINE_ABI_VERSION,
        vtable_size: std::mem::size_of::<GdkDebugEngineVTable>(),
        create_engine,
        destroy_engine: trampoline_destroy_engine::<E>,
        metadata: trampoline_metadata::<E>,
        connect: trampoline_connect::<E>,
        destroy_session: trampoline_destroy_session,
        dispatch_session: trampoline_dispatch_session,
        read_memory: Some(trampoline_read_memory),
        write_memory: Some(trampoline_write_memory),
    }
}

/// Export a Rust [`DebugEngine`] implementation as a native GDK debugger plugin (`cdylib`).
///
/// The exported DLL/shared library exposes `gdk_debugger_engine_abi_version` and
/// `gdk_debugger_engine_vtable_v1`, which GDK's `PluginHost` discovers automatically
/// when the plugin is enabled via `plugin.json` (`"runtime": "native"`).
///
/// ```no_run
/// # use gdk_api::debugger::{DebugEngine, DebugEventSink, DebugResult, DebugSession, EngineMetadata, TargetConfig};
/// # use std::sync::Arc;
/// #[derive(Default)]
/// struct MyEngine;
/// # impl DebugEngine for MyEngine {
/// #     fn metadata(&self) -> EngineMetadata { unimplemented!() }
/// #     fn connect(&self, _: TargetConfig, _: Arc<dyn DebugEventSink>) -> DebugResult<Box<dyn DebugSession>> { unimplemented!() }
/// # }
/// gdk_api::export_debugger_engine!(MyEngine);
/// ```
#[macro_export]
macro_rules! export_debugger_engine {
    ($engine:ty) => {
        static __GDK_DEBUGGER_ENGINE_VTABLE: $crate::debugger::ffi::GdkDebugEngineVTable =
            $crate::debugger::ffi::vtable_for::<$engine>();

        #[unsafe(no_mangle)]
        pub extern "C" fn gdk_debugger_engine_abi_version() -> u32 {
            $crate::debugger::ffi::DEBUGGER_ENGINE_ABI_VERSION
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn gdk_debugger_engine_vtable_v1()
        -> *const $crate::debugger::ffi::GdkDebugEngineVTable {
            &__GDK_DEBUGGER_ENGINE_VTABLE
        }
    };
    ($engine:ty, $factory:path) => {
        unsafe extern "C" fn __gdk_debugger_engine_create(
            err_sink: *mut $crate::debugger::ffi::GdkDebugByteSink,
        ) -> *mut ::std::ffi::c_void {
            let outcome = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe($factory));
            match outcome {
                Ok(Ok(engine)) => {
                    let boxed: ::std::boxed::Box<$engine> = ::std::boxed::Box::new(engine);
                    ::std::boxed::Box::into_raw(boxed).cast::<::std::ffi::c_void>()
                }
                Ok(Err(error)) => {
                    let _ = unsafe {
                        $crate::debugger::ffi::write_sink(err_sink, error.message.as_bytes())
                    };
                    ::std::ptr::null_mut()
                }
                Err(_) => {
                    let _ = unsafe {
                        $crate::debugger::ffi::write_sink(
                            err_sink,
                            b"Debugger engine factory panicked",
                        )
                    };
                    ::std::ptr::null_mut()
                }
            }
        }

        static __GDK_DEBUGGER_ENGINE_VTABLE: $crate::debugger::ffi::GdkDebugEngineVTable =
            $crate::debugger::ffi::vtable_with_factory::<$engine>(__gdk_debugger_engine_create);

        #[unsafe(no_mangle)]
        pub extern "C" fn gdk_debugger_engine_abi_version() -> u32 {
            $crate::debugger::ffi::DEBUGGER_ENGINE_ABI_VERSION
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn gdk_debugger_engine_vtable_v1()
        -> *const $crate::debugger::ffi::GdkDebugEngineVTable {
            &__GDK_DEBUGGER_ENGINE_VTABLE
        }
    };
}
