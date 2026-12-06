use super::*;
use crate::state::{WasiSharedMemoryMapOrigin, WasiSharedMemoryRuntimePlacement};
use crate::syscalls::*;

const PROT_READ: u32 = 0x01;
const PROT_WRITE: u32 = 0x02;
const PROT_ALLOWED: u32 = PROT_READ | PROT_WRITE;

const MAP_SHARED: u32 = 0x01;
const MAP_PRIVATE: u32 = 0x02;
const MAP_TYPE: u32 = 0x0f;
const MAP_FIXED: u32 = 0x10;
const MAP_ANON: u32 = 0x20;
const MAP_ALLOWED: u32 = MAP_TYPE | MAP_FIXED;
const WASM_PAGE_SIZE: usize = 65_536;

const MS_ASYNC: u32 = 0x01;
const MS_INVALIDATE: u32 = 0x02;
const MS_SYNC: u32 = 0x04;

/// ### `mem_mmap()`
///
/// Remaps a guest memory range to a host file-backed shared mapping.
///
/// File-backed `MAP_SHARED` supports both runtime-selected and fixed mappings.
/// A non-fixed request atomically claims new WebAssembly pages using the old
/// size returned by memory.grow, so it cannot race a concurrent sbrk. A fixed
/// request may replace only a fully tracked active mapping or an exact inherited
/// exec reservation whose range, offset, and backing identity all match.
#[instrument(
    level = "trace",
    skip_all,
    fields(%addr, %len, %prot, %flags, %fd, %offset, ret_addr = field::Empty),
    ret
)]
pub fn mem_mmap<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    addr: M::Offset,
    len: M::Offset,
    prot: u32,
    flags: u32,
    fd: WasiFd,
    offset: Filesize,
    ret_addr: WasmPtr<M::Offset, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    let requested_addr = wasi_try_ok!(from_offset::<M>(addr));
    let len = wasi_try_ok!(from_offset::<M>(len));
    let file_offset = wasi_try_ok!(offset.try_into().map_err(|_| Errno::Overflow));
    let page_size = host_page_size();
    let mapped_len = wasi_try_ok!(round_up_to_page(len, page_size));

    // The sys backend currently installs a read/write host map. Enforce that
    // exact contract at the ABI boundary too: callers may import mem_mmap
    // directly and bypass wasix-libc's validation.
    if len == 0 || prot != PROT_ALLOWED {
        return Ok(Errno::Inval);
    }
    if file_offset & (page_size - 1) != 0 {
        return Ok(Errno::Inval);
    }

    if (flags & !MAP_ALLOWED) != 0 {
        return Ok(Errno::Notsup);
    }

    if (flags & MAP_TYPE) != MAP_SHARED || (flags & MAP_PRIVATE) != 0 {
        return Ok(Errno::Notsup);
    }

    if (flags & MAP_ANON) != 0 {
        return Ok(Errno::Notsup);
    }
    let fixed = (flags & MAP_FIXED) != 0;
    if fixed && requested_addr & (page_size - 1) != 0 {
        return Ok(Errno::Inval);
    }

    // Validate the result slot before memory.grow or a host remap. Linear
    // memory never shrinks, so a pointer readable now remains writable at the
    // final publication point; a bad pointer cannot strand a live mapping.
    {
        let memory_view = unsafe { ctx.data().memory_view(&ctx) };
        wasi_try_mem_ok!(ret_addr.read(&memory_view));
    }

    let memory = {
        let env = ctx.data();
        env.inner().main_module_instance_handles().memory_clone()
    };
    // Reject before fd/registry mutation and, critically, before the
    // runtime-selected path uses memory.grow as its reservation primitive.
    if !memory.supports_persistent_shared_fixed_remap(&ctx.as_store_ref()) {
        return Ok(Errno::Notsup);
    }

    let file = Arc::new(wasi_try_ok!(mappable_file(&ctx, fd, prot)));
    let futexs = wasi_try_ok!(
        ctx.data()
            .state()
            .futex_registry_for_shared_file(file.clone())
    );

    let state = ctx.data().state.clone();
    let mapped_addr = if fixed {
        let mapped_end = wasi_try_ok!(
            requested_addr
                .checked_add(mapped_len)
                .ok_or(Errno::Overflow)
        );
        let mapping = WasiSharedMemoryMapping {
            start: requested_addr as u64,
            len: mapped_len as u64,
            file: file.clone(),
            file_offset: offset,
            futexs,
        };
        wasi_try_ok!(state.install_shared_memory_mapping(
            mapping,
            WasiSharedMemoryMapOrigin::GuestFixed,
            || {
                // Validation happens before this closure. Rejected fixed
                // requests therefore cannot grow or otherwise mutate memory.
                memory
                    .grow_at_least(&mut ctx.as_store_mut(), mapped_end as u64)
                    .map_err(|err| {
                        tracing::warn!(
                            error = &err as &dyn std::error::Error,
                            mapped_end,
                            "failed to grow guest memory for fixed shared mapping"
                        );
                        Errno::Nomem
                    })?;
                // SAFETY: the process execution lease admits only this continuation for the
                // image, every temporary MemoryView was dropped before entering the mapping
                // registry lock, and the registry retains the backing file. WASIX truncation
                // paths reject shrinking an inode while its shared registry is live; the sealed
                // runtime additionally owns its HostFS mount for the mapping lifetime.
                unsafe {
                    memory.remap_shared_file_fixed(
                        &mut ctx.as_store_mut(),
                        requested_addr,
                        mapped_len,
                        &file,
                        file_offset,
                    )
                }
                .map_err(|err| {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        "failed to remap guest memory to shared file backing"
                    );
                    Errno::Inval
                })
            }
        ));
        requested_addr
    } else {
        let delta_pages = wasi_try_ok!(
            mapped_len
                .checked_add(WASM_PAGE_SIZE - 1)
                .ok_or(Errno::Overflow)
                .and_then(|bytes| {
                    u32::try_from(bytes / WASM_PAGE_SIZE).map_err(|_| Errno::Overflow)
                })
        );
        let selected = wasi_try_ok!(state.install_runtime_selected_shared_memory_mapping(
            mapped_len as u64,
            file.clone(),
            offset,
            futexs,
            |placement| {
                let (selected, selected_end) = match placement {
                    WasiSharedMemoryRuntimePlacement::Fresh { minimum_start } => {
                        // memory.grow is the reservation primitive: its returned old
                        // page count is unique with respect to concurrent guest growth.
                        let old_pages =
                            memory
                                .grow(&mut ctx.as_store_mut(), delta_pages)
                                .map_err(|err| {
                                    tracing::warn!(
                                        error = &err as &dyn std::error::Error,
                                        delta_pages,
                                        "failed to reserve guest pages for shared mapping"
                                    );
                                    Errno::Nomem
                                })?;
                        let selected = u64::from(old_pages.0)
                            .checked_mul(WASM_PAGE_SIZE as u64)
                            .ok_or(Errno::Overflow)?;
                        let selected_end = selected
                            .checked_add(mapped_len as u64)
                            .ok_or(Errno::Overflow)?;
                        if selected < minimum_start {
                            tracing::error!(
                                selected,
                                selected_end,
                                minimum_start,
                                "WebAssembly memory end is below tracked shared mappings"
                            );
                            return Err(Errno::Inval);
                        }
                        (selected, selected_end)
                    }
                    WasiSharedMemoryRuntimePlacement::Inherited { start } => {
                        let selected_end = start
                            .checked_add(mapped_len as u64)
                            .ok_or(Errno::Overflow)?;
                        memory
                            .grow_at_least(&mut ctx.as_store_mut(), selected_end)
                            .map_err(|err| {
                                tracing::warn!(
                                    error = &err as &dyn std::error::Error,
                                    selected_end,
                                    "failed to cover inherited shared mapping reservation"
                                );
                                Errno::Nomem
                            })?;
                        (start, selected_end)
                    }
                };
                let selected_usize: usize = selected.try_into().map_err(|_| Errno::Overflow)?;
                // SAFETY: memory.grow reserved this unique range for the currently leased
                // continuation, no MemoryView is live, and the mapping registry retains the file
                // and prevents guest-visible truncation while the mapping exists.
                unsafe {
                    memory.remap_shared_file_fixed(
                        &mut ctx.as_store_mut(),
                        selected_usize,
                        mapped_len,
                        &file,
                        file_offset,
                    )
                }
                .map_err(|err| {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        selected,
                        selected_end,
                        "failed to install runtime-selected shared mapping"
                    );
                    Errno::Inval
                })?;
                Ok(selected)
            }
        ));
        wasi_try_ok!(selected.try_into().map_err(|_| Errno::Overflow))
    };

    let memory_view = unsafe { ctx.data().memory_view(&ctx) };
    let addr_ret = wasi_try_ok!(to_offset::<M>(mapped_addr));
    wasi_try_mem_ok!(ret_addr.write(&memory_view, addr_ret));
    Span::current().record("ret_addr", mapped_addr);

    Ok(Errno::Success)
}

/// ### `mem_munmap()`
///
/// Replaces a guest shared file mapping with private zero-filled memory and
/// removes it from the fork replay registry.
#[instrument(
    level = "trace",
    skip_all,
    fields(%addr, %len),
    ret
)]
pub fn mem_munmap<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    addr: M::Offset,
    len: M::Offset,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    let addr = wasi_try_ok!(from_offset::<M>(addr));
    let len = wasi_try_ok!(from_offset::<M>(len));
    let page_size = host_page_size();
    let mapped_len = wasi_try_ok!(round_up_to_page(len, page_size));

    if len == 0 {
        return Ok(Errno::Inval);
    }

    let memory = {
        let env = ctx.data();
        env.inner().main_module_instance_handles().memory_clone()
    };

    let state = ctx.data().state.clone();
    wasi_try_ok!(state.remove_shared_memory_mapping(
        addr as u64,
        len as u64,
        mapped_len as u64,
        || {
            // SAFETY: the process execution lease excludes another continuation, no MemoryView
            // is live, and the mapping registry lock validates and owns the complete range until
            // the fixed replacement succeeds.
            unsafe { memory.remap_private_fixed(&mut ctx.as_store_mut(), addr, mapped_len) }
                .map_err(|err| {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        "failed to restore private guest memory over shared mapping"
                    );
                    Errno::Inval
                })
        }
    ));

    Ok(Errno::Success)
}

/// ### `mem_msync()`
///
/// Synchronizes a shared guest mapping with its host file backing.
#[instrument(
    level = "trace",
    skip_all,
    fields(%addr, %len, %flags),
    ret
)]
pub fn mem_msync<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    addr: M::Offset,
    len: M::Offset,
    flags: u32,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    if (flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC)) != 0
        || (flags & MS_ASYNC) != 0 && (flags & MS_SYNC) != 0
    {
        return Ok(Errno::Inval);
    }

    let addr = wasi_try_ok!(from_offset::<M>(addr));
    let len = wasi_try_ok!(from_offset::<M>(len));
    let page_size = host_page_size();
    let mapped_len = wasi_try_ok!(round_up_to_page(len, page_size));

    if len == 0 {
        return Ok(Errno::Success);
    }

    let host_flags = host_msync_flags(flags);
    let memory = {
        let env = ctx.data();
        env.inner().main_module_instance_handles().memory_clone()
    };
    let state = ctx.data().state.clone();
    wasi_try_ok!(state.with_active_shared_memory_mapping(
        addr as u64,
        len as u64,
        mapped_len as u64,
        || {
            memory
                .msync(&ctx.as_store_ref(), addr, mapped_len, host_flags)
                .map_err(|err| {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        "failed to synchronize shared guest memory mapping"
                    );
                    Errno::Inval
                })
        },
    ));

    Ok(Errno::Success)
}

fn round_up_to_page(len: usize, page_size: usize) -> Result<usize, Errno> {
    debug_assert!(page_size.is_power_of_two());
    len.checked_add(page_size - 1)
        .map(|value| value & !(page_size - 1))
        .ok_or(Errno::Overflow)
}

fn host_page_size() -> usize {
    #[cfg(not(target_os = "windows"))]
    {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size > 0 {
            return page_size as usize;
        }
    }

    65536
}

fn host_msync_flags(flags: u32) -> i32 {
    #[cfg(not(target_os = "windows"))]
    {
        let mut host_flags = 0;
        if (flags & MS_ASYNC) != 0 {
            host_flags |= libc::MS_ASYNC;
        }
        if (flags & MS_INVALIDATE) != 0 {
            host_flags |= libc::MS_INVALIDATE;
        }
        if (flags & MS_SYNC) != 0 {
            host_flags |= libc::MS_SYNC;
        }
        host_flags
    }

    #[cfg(target_os = "windows")]
    {
        let _ = flags;
        0
    }
}

#[cfg(feature = "host-fs")]
fn mappable_file(
    ctx: &FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    prot: u32,
) -> Result<std::fs::File, Errno> {
    let fd_entry = ctx.data().state().fs.get_fd(fd)?;

    if !fd_entry.inner.rights.contains(Rights::FD_READ) {
        return Err(Errno::Access);
    }
    if (prot & PROT_WRITE) != 0 && !fd_entry.inner.rights.contains(Rights::FD_WRITE) {
        return Err(Errno::Access);
    }

    let guard = fd_entry.inode.read();
    let Kind::File {
        handle: Some(handle),
        ..
    } = guard.deref()
    else {
        return Err(Errno::Badf);
    };

    let handle = handle.read().map_err(|_| Errno::Fault)?;
    let host_file = handle
        .upcast_any_ref()
        .downcast_ref::<virtual_fs::host_fs::File>()
        .ok_or(Errno::Notsup)?;

    host_file.try_clone_std_file().map_err(map_io_err)
}

#[cfg(not(feature = "host-fs"))]
fn mappable_file(
    _ctx: &FunctionEnvMut<'_, WasiEnv>,
    _fd: WasiFd,
    _prot: u32,
) -> Result<std::fs::File, Errno> {
    Err(Errno::Notsup)
}
