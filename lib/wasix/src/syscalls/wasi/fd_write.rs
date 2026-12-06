use std::{
    sync::{Arc, RwLock},
    task::Waker,
    time::Duration,
};

use super::*;
#[cfg(feature = "journal")]
use crate::{
    journal::{JournalEffector, JournalEntry},
    utils::map_snapshot_err,
};
use crate::{net::socket::TimeType, syscalls::*};
use virtual_fs::VirtualFile;

/// ### `fd_write()`
/// Write data to the file descriptor
/// Inputs:
/// - `Fd`
///     File descriptor (opened with writing) to write to
/// - `const __wasi_ciovec_t *iovs`
///     List of vectors to read data from
/// - `u32 iovs_len`
///     Length of data in `iovs`
/// Output:
/// - `u32 *nwritten`
///     Number of bytes written
/// Errors:
///
#[instrument(level = "trace", skip_all, fields(%fd, nwritten = field::Empty), ret)]
pub fn fd_write<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    iovs: WasmPtr<__wasi_ciovec_t<M>, M>,
    iovs_len: M::Offset,
    nwritten: WasmPtr<M::Offset, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    let env = ctx.data();
    let enable_journal = env.enable_journal;
    let fd_entry = {
        let state = env.state.clone();
        wasi_try_ok!(state.fs.get_fd(fd))
    };
    let offset = fd_entry.inner.offset.load(Ordering::Acquire) as usize;

    let bytes_written = wasi_try_ok!(fd_write_internal::<M>(
        &mut ctx,
        fd,
        fd_entry,
        FdWriteSource::Iovs { iovs, iovs_len },
        offset as u64,
        true,
        enable_journal,
    )?);

    Span::current().record("nwritten", bytes_written);

    let mut env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };
    let nwritten_ref = nwritten.deref(&memory);
    let bytes_written: M::Offset =
        wasi_try_ok!(bytes_written.try_into().map_err(|_| Errno::Overflow));
    wasi_try_mem_ok!(nwritten_ref.write(bytes_written));

    Ok(Errno::Success)
}

/// ### `fd_pwrite()`
/// Write to a file without adjusting its offset
/// Inputs:
/// - `Fd`
///     File descriptor (opened with writing) to write to
/// - `const __wasi_ciovec_t *iovs`
///     List of vectors to read data from
/// - `u32 iovs_len`
///     Length of data in `iovs`
/// - `Filesize offset`
///     The offset to write at
/// Output:
/// - `u32 *nwritten`
///     Number of bytes written
#[instrument(level = "trace", skip_all, fields(%fd, %offset, nwritten = field::Empty), ret)]
pub fn fd_pwrite<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    iovs: WasmPtr<__wasi_ciovec_t<M>, M>,
    iovs_len: M::Offset,
    offset: Filesize,
    nwritten: WasmPtr<M::Offset, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    let enable_snapshot_capture = ctx.data().enable_journal;

    let fd_entry = {
        let env = ctx.data();
        let state = env.state.clone();
        wasi_try_ok!(state.fs.get_fd(fd))
    };
    let bytes_written = wasi_try_ok!(fd_write_internal::<M>(
        &mut ctx,
        fd,
        fd_entry,
        FdWriteSource::Iovs { iovs, iovs_len },
        offset,
        false,
        enable_snapshot_capture,
    )?);

    Span::current().record("nwritten", bytes_written);
    let mut env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };
    let nwritten_ref = nwritten.deref(&memory);
    let bytes_written: M::Offset =
        wasi_try_ok!(bytes_written.try_into().map_err(|_| Errno::Overflow));
    wasi_try_mem_ok!(nwritten_ref.write(bytes_written));

    Ok(Errno::Success)
}

pub(crate) enum FdWriteSource<'a, M: MemorySize> {
    Iovs {
        iovs: WasmPtr<__wasi_ciovec_t<M>, M>,
        iovs_len: M::Offset,
    },
    Buffer(Cow<'a, [u8]>),
}

fn blocking_sync_available(handle: &(dyn VirtualFile + Send + Sync), fd_flags: Fdflags) -> bool {
    if fd_flags.contains(Fdflags::SYNC) {
        handle.is_sync_on_write(true) || handle.has_blocking_sync_all_to_disk()
    } else if fd_flags.contains(Fdflags::DSYNC) {
        handle.is_sync_on_write(false) || handle.has_blocking_sync_data_to_disk()
    } else {
        true
    }
}

fn sync_after_blocking_write(
    handle: &mut (dyn VirtualFile + Send + Sync),
    fd_flags: Fdflags,
) -> Result<(), Errno> {
    if fd_flags.contains(Fdflags::SYNC) {
        if !handle.is_sync_on_write(true) {
            handle.sync_all_to_disk_blocking().map_err(map_io_err)?;
        }
    } else if fd_flags.contains(Fdflags::DSYNC) && !handle.is_sync_on_write(false) {
        handle.sync_data_to_disk_blocking().map_err(map_io_err)?;
    }
    Ok(())
}

fn positioned_write_needs_explicit_sync(fd_flags: Fdflags) -> bool {
    fd_flags.intersects(Fdflags::SYNC | Fdflags::DSYNC)
}

fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|byte| *byte == 0)
}

fn try_write_file_positioned_shared_blocking<M: MemorySize>(
    handle: &(dyn VirtualFile + Send + Sync),
    memory: &wasmer::MemoryView<'_>,
    data: &FdWriteSource<'_, M>,
    offset: u64,
    fd_flags: Fdflags,
) -> Result<Option<usize>, Errno> {
    if positioned_write_needs_explicit_sync(fd_flags) || !handle.has_blocking_write_at_shared() {
        return Ok(None);
    }

    let mut written = 0usize;
    let mut write_offset = offset;

    match data {
        FdWriteSource::Iovs { iovs, iovs_len } => {
            if *iovs_len == M::ONE {
                let iov = iovs.read(memory).map_err(mem_error_to_wasi)?;
                let buf = WasmPtr::<u8, M>::new(iov.buf)
                    .slice(memory, iov.buf_len)
                    .map_err(mem_error_to_wasi)?
                    .access()
                    .map_err(mem_error_to_wasi)?;
                if buf.as_ref().is_empty() {
                    return Ok(Some(0));
                }

                if handle.has_blocking_write_zeroes_at_shared() && is_all_zero(buf.as_ref()) {
                    let zeroes_written = match handle
                        .write_zeroes_at_blocking_shared(buf.as_ref().len() as u64, offset)
                    {
                        Ok(0) => return Err(Errno::Io),
                        Ok(s) => s,
                        Err(err) => return Err(map_io_err(err)),
                    };
                    return Ok(Some(zeroes_written));
                }

                let local_written = match handle.write_at_blocking_shared(buf.as_ref(), offset) {
                    Ok(s) => s,
                    Err(err) => return Err(map_io_err(err)),
                };
                return Ok(Some(local_written));
            }

            if handle.has_blocking_write_vectored_at_shared() {
                let iovs_arr = iovs.slice(memory, *iovs_len).map_err(mem_error_to_wasi)?;
                let iovs_arr = iovs_arr.access().map_err(mem_error_to_wasi)?;
                let mut non_empty_count = 0usize;
                let mut repeated_iov = None;
                let mut all_non_empty_iovs_match = true;
                for iov in iovs_arr.iter() {
                    if iov.buf_len == M::ZERO {
                        continue;
                    }
                    non_empty_count += 1;
                    match repeated_iov {
                        Some((buf, buf_len)) if buf == iov.buf && buf_len == iov.buf_len => {}
                        Some(_) => all_non_empty_iovs_match = false,
                        None => repeated_iov = Some((iov.buf, iov.buf_len)),
                    }
                }

                if non_empty_count == 0 {
                    return Ok(Some(0));
                }

                if non_empty_count > 1 {
                    if all_non_empty_iovs_match {
                        let (buf, buf_len) = repeated_iov.expect("non-empty iovec missing");
                        let access_guard = WasmPtr::<u8, M>::new(buf)
                            .slice(memory, buf_len)
                            .map_err(mem_error_to_wasi)?
                            .access()
                            .map_err(mem_error_to_wasi)?;
                        if handle.has_blocking_write_zeroes_at_shared()
                            && is_all_zero(access_guard.as_ref())
                        {
                            let buf_len = from_offset::<M>(buf_len)?;
                            let total_len = buf_len
                                .checked_mul(non_empty_count)
                                .ok_or(Errno::Overflow)?;
                            let zeroes_written = match handle
                                .write_zeroes_at_blocking_shared(total_len as u64, offset)
                            {
                                Ok(0) => return Err(Errno::Io),
                                Ok(s) => s,
                                Err(err) => return Err(map_io_err(err)),
                            };
                            return Ok(Some(zeroes_written));
                        }

                        let repeated = std::io::IoSlice::new(access_guard.as_ref());
                        let bufs = std::iter::repeat(repeated)
                            .take(non_empty_count)
                            .collect::<Vec<_>>();
                        let vectored_written =
                            match handle.write_vectored_at_blocking_shared(&bufs, offset) {
                                Ok(0) => return Err(Errno::Io),
                                Ok(s) => s,
                                Err(err) => return Err(map_io_err(err)),
                            };
                        return Ok(Some(vectored_written));
                    }

                    let mut access_guards = Vec::with_capacity(non_empty_count);
                    for iov in iovs_arr.iter() {
                        if iov.buf_len == M::ZERO {
                            continue;
                        }
                        let buf = WasmPtr::<u8, M>::new(iov.buf)
                            .slice(memory, iov.buf_len)
                            .map_err(mem_error_to_wasi)?
                            .access()
                            .map_err(mem_error_to_wasi)?;
                        access_guards.push(buf);
                    }

                    let bufs = access_guards
                        .iter()
                        .map(|buf| std::io::IoSlice::new(buf.as_ref()))
                        .collect::<Vec<_>>();
                    let vectored_written =
                        match handle.write_vectored_at_blocking_shared(&bufs, offset) {
                            Ok(0) => return Err(Errno::Io),
                            Ok(s) => s,
                            Err(err) => return Err(map_io_err(err)),
                        };
                    return Ok(Some(vectored_written));
                }
            }

            let iovs_arr = iovs.slice(memory, *iovs_len).map_err(mem_error_to_wasi)?;
            let iovs_arr = iovs_arr.access().map_err(mem_error_to_wasi)?;
            for iovs in iovs_arr.iter() {
                let buf = WasmPtr::<u8, M>::new(iovs.buf)
                    .slice(memory, iovs.buf_len)
                    .map_err(mem_error_to_wasi)?
                    .access()
                    .map_err(mem_error_to_wasi)?;
                let local_written =
                    match handle.write_at_blocking_shared(buf.as_ref(), write_offset) {
                        Ok(s) => s,
                        Err(_) if written > 0 => break,
                        Err(err) => return Err(map_io_err(err)),
                    };
                written += local_written;
                write_offset += local_written as u64;
                if local_written != buf.len() {
                    break;
                }
            }
        }
        FdWriteSource::Buffer(data) => {
            while written < data.len() {
                let local_written =
                    match handle.write_at_blocking_shared(&data[written..], write_offset) {
                        Ok(0) => return Err(Errno::Io),
                        Ok(s) => s,
                        Err(_) if written > 0 => break,
                        Err(err) => return Err(map_io_err(err)),
                    };
                written += local_written;
                write_offset += local_written as u64;
            }
        }
    }

    Ok(Some(written))
}

fn try_write_file_blocking<M: MemorySize>(
    handle: &mut (dyn VirtualFile + Send + Sync),
    memory: &wasmer::MemoryView<'_>,
    data: &FdWriteSource<'_, M>,
    offset: u64,
    positioned_write: bool,
    fd_flags: Fdflags,
) -> Result<Option<usize>, Errno> {
    let has_blocking_write = if positioned_write {
        handle.has_blocking_write_at()
    } else {
        handle.has_blocking_seek() && handle.has_blocking_write()
    };

    if !has_blocking_write || !blocking_sync_available(handle, fd_flags) {
        return Ok(None);
    }

    if !positioned_write {
        handle
            .seek_blocking(std::io::SeekFrom::Start(offset))
            .map_err(map_io_err)?;
    }

    let mut written = 0usize;
    let mut write_offset = offset;

    match data {
        FdWriteSource::Iovs { iovs, iovs_len } => {
            if *iovs_len == M::ONE {
                let iov = iovs.read(memory).map_err(mem_error_to_wasi)?;
                let buf = WasmPtr::<u8, M>::new(iov.buf)
                    .slice(memory, iov.buf_len)
                    .map_err(mem_error_to_wasi)?
                    .access()
                    .map_err(mem_error_to_wasi)?;
                if buf.as_ref().is_empty() {
                    return Ok(Some(0));
                }

                if positioned_write
                    && handle.has_blocking_write_zeroes_at()
                    && is_all_zero(buf.as_ref())
                {
                    let zeroes_written =
                        match handle.write_zeroes_at_blocking(buf.as_ref().len() as u64, offset) {
                            Ok(0) => return Err(Errno::Io),
                            Ok(s) => s,
                            Err(err) => return Err(map_io_err(err)),
                        };
                    sync_after_blocking_write(handle, fd_flags)?;
                    return Ok(Some(zeroes_written));
                }

                let local_written = if positioned_write {
                    match handle.write_at_blocking(buf.as_ref(), offset) {
                        Ok(s) => s,
                        Err(err) => return Err(map_io_err(err)),
                    }
                } else {
                    match handle.write_blocking(buf.as_ref()) {
                        Ok(s) => s,
                        Err(err) => return Err(map_io_err(err)),
                    }
                };
                if local_written > 0 {
                    sync_after_blocking_write(handle, fd_flags)?;
                }
                return Ok(Some(local_written));
            }

            if positioned_write && handle.has_blocking_write_vectored_at() {
                let iovs_arr = iovs.slice(memory, *iovs_len).map_err(mem_error_to_wasi)?;
                let iovs_arr = iovs_arr.access().map_err(mem_error_to_wasi)?;
                let mut non_empty_count = 0usize;
                let mut repeated_iov = None;
                let mut all_non_empty_iovs_match = true;
                for iov in iovs_arr.iter() {
                    if iov.buf_len == M::ZERO {
                        continue;
                    }
                    non_empty_count += 1;
                    match repeated_iov {
                        Some((buf, buf_len)) if buf == iov.buf && buf_len == iov.buf_len => {}
                        Some(_) => all_non_empty_iovs_match = false,
                        None => repeated_iov = Some((iov.buf, iov.buf_len)),
                    }
                }

                if non_empty_count == 0 {
                    return Ok(Some(0));
                }

                if non_empty_count > 1 {
                    if all_non_empty_iovs_match {
                        let (buf, buf_len) = repeated_iov.expect("non-empty iovec missing");
                        let access_guard = WasmPtr::<u8, M>::new(buf)
                            .slice(memory, buf_len)
                            .map_err(mem_error_to_wasi)?
                            .access()
                            .map_err(mem_error_to_wasi)?;
                        if handle.has_blocking_write_zeroes_at()
                            && is_all_zero(access_guard.as_ref())
                        {
                            let buf_len = from_offset::<M>(buf_len)?;
                            let total_len = buf_len
                                .checked_mul(non_empty_count)
                                .ok_or(Errno::Overflow)?;
                            let zeroes_written =
                                match handle.write_zeroes_at_blocking(total_len as u64, offset) {
                                    Ok(0) => return Err(Errno::Io),
                                    Ok(s) => s,
                                    Err(err) => return Err(map_io_err(err)),
                                };
                            sync_after_blocking_write(handle, fd_flags)?;
                            return Ok(Some(zeroes_written));
                        }

                        let repeated = std::io::IoSlice::new(access_guard.as_ref());
                        let bufs = std::iter::repeat(repeated)
                            .take(non_empty_count)
                            .collect::<Vec<_>>();
                        let vectored_written =
                            match handle.write_vectored_at_blocking(&bufs, offset) {
                                Ok(0) => return Err(Errno::Io),
                                Ok(s) => s,
                                Err(err) => return Err(map_io_err(err)),
                            };
                        sync_after_blocking_write(handle, fd_flags)?;
                        return Ok(Some(vectored_written));
                    }

                    let mut access_guards = Vec::with_capacity(non_empty_count);
                    for iov in iovs_arr.iter() {
                        if iov.buf_len == M::ZERO {
                            continue;
                        }
                        let buf = WasmPtr::<u8, M>::new(iov.buf)
                            .slice(memory, iov.buf_len)
                            .map_err(mem_error_to_wasi)?
                            .access()
                            .map_err(mem_error_to_wasi)?;
                        access_guards.push(buf);
                    }

                    let bufs = access_guards
                        .iter()
                        .map(|buf| std::io::IoSlice::new(buf.as_ref()))
                        .collect::<Vec<_>>();
                    let vectored_written = match handle.write_vectored_at_blocking(&bufs, offset) {
                        Ok(0) => return Err(Errno::Io),
                        Ok(s) => s,
                        Err(err) => return Err(map_io_err(err)),
                    };
                    sync_after_blocking_write(handle, fd_flags)?;
                    return Ok(Some(vectored_written));
                }
            }

            let iovs_arr = iovs.slice(memory, *iovs_len).map_err(mem_error_to_wasi)?;
            let iovs_arr = iovs_arr.access().map_err(mem_error_to_wasi)?;
            for iovs in iovs_arr.iter() {
                let buf = WasmPtr::<u8, M>::new(iovs.buf)
                    .slice(memory, iovs.buf_len)
                    .map_err(mem_error_to_wasi)?
                    .access()
                    .map_err(mem_error_to_wasi)?;
                let local_written = if positioned_write {
                    match handle.write_at_blocking(buf.as_ref(), write_offset) {
                        Ok(s) => s,
                        Err(_) if written > 0 => break,
                        Err(err) => return Err(map_io_err(err)),
                    }
                } else {
                    match handle.write_blocking(buf.as_ref()) {
                        Ok(s) => s,
                        Err(_) if written > 0 => break,
                        Err(err) => return Err(map_io_err(err)),
                    }
                };
                written += local_written;
                write_offset += local_written as u64;
                if local_written != buf.len() {
                    break;
                }
            }
        }
        FdWriteSource::Buffer(data) => {
            while written < data.len() {
                let local_written = if positioned_write {
                    match handle.write_at_blocking(&data[written..], write_offset) {
                        Ok(0) => return Err(Errno::Io),
                        Ok(s) => s,
                        Err(_) if written > 0 => break,
                        Err(err) => return Err(map_io_err(err)),
                    }
                } else {
                    match handle.write_blocking(&data[written..]) {
                        Ok(0) => return Err(Errno::Io),
                        Ok(s) => s,
                        Err(_) if written > 0 => break,
                        Err(err) => return Err(map_io_err(err)),
                    }
                };
                written += local_written;
                write_offset += local_written as u64;
            }
        }
    }

    if written > 0 {
        sync_after_blocking_write(handle, fd_flags)?;
    }

    Ok(Some(written))
}

fn try_write_file_positioned_blocking<M: MemorySize>(
    handle: &mut (dyn VirtualFile + Send + Sync),
    memory: &wasmer::MemoryView<'_>,
    data: &FdWriteSource<'_, M>,
    offset: u64,
    fd_flags: Fdflags,
) -> Result<Option<usize>, Errno> {
    try_write_file_blocking(handle, memory, data, offset, true, fd_flags)
}

fn try_write_file_cursor_blocking<M: MemorySize>(
    handle: &mut (dyn VirtualFile + Send + Sync),
    memory: &wasmer::MemoryView<'_>,
    data: &FdWriteSource<'_, M>,
    offset: u64,
    fd_flags: Fdflags,
) -> Result<Option<usize>, Errno> {
    try_write_file_blocking(handle, memory, data, offset, false, fd_flags)
}

#[allow(clippy::too_many_arguments)]
fn write_regular_file<M: MemorySize>(
    env: &WasiEnv,
    fd_entry: &Fd,
    is_stdio: bool,
    fd_flags: Fdflags,
    memory: &wasmer::MemoryView<'_>,
    data: &FdWriteSource<'_, M>,
    offset: &mut u64,
    should_update_cursor: bool,
    handle: Arc<RwLock<Box<dyn VirtualFile + Send + Sync + 'static>>>,
) -> Result<Result<usize, Errno>, WasiError> {
    let positioned_write = !is_stdio && !should_update_cursor;
    if !is_stdio && fd_flags.contains(Fdflags::APPEND) {
        // `fdflags::append` means we need to seek to the end before writing.
        *offset = fd_entry.inode.stat.read().unwrap().st_size;
        fd_entry.inner.offset.store(*offset, Ordering::Release);
    }

    let blocking_written = if !is_stdio {
        if positioned_write {
            let handle_guard = handle.read().unwrap();
            let shared_write = try_write_file_positioned_shared_blocking::<M>(
                handle_guard.as_ref(),
                memory,
                data,
                *offset,
                fd_flags,
            );
            match shared_write {
                Ok(Some(written)) => Some(written),
                Ok(None) => {
                    drop(handle_guard);
                    let mut handle = handle.write().unwrap();
                    match try_write_file_positioned_blocking::<M>(
                        handle.as_mut(),
                        memory,
                        data,
                        *offset,
                        fd_flags,
                    ) {
                        Ok(written) => written,
                        Err(err) => return Ok(Err(err)),
                    }
                }
                Err(err) => return Ok(Err(err)),
            }
        } else {
            let mut handle = handle.write().unwrap();
            match try_write_file_cursor_blocking::<M>(
                handle.as_mut(),
                memory,
                data,
                *offset,
                fd_flags,
            ) {
                Ok(written) => written,
                Err(err) => return Ok(Err(err)),
            }
        }
    } else {
        None
    };

    if let Some(written) = blocking_written {
        return Ok(Ok(written));
    }

    let res = __asyncify_light(
        env,
        if fd_entry.inner.flags.contains(Fdflags::NONBLOCK) {
            Some(Duration::ZERO)
        } else {
            None
        },
        async {
            let mut handle = handle.write().unwrap();
            let positioned_write = !is_stdio && !should_update_cursor;
            if !is_stdio && !positioned_write {
                handle
                    .seek(std::io::SeekFrom::Start(*offset))
                    .await
                    .map_err(map_io_err)?;
            }

            let mut written = 0usize;
            let mut write_offset = *offset;

            match data {
                FdWriteSource::Iovs { iovs, iovs_len } => {
                    let iovs_arr = iovs.slice(memory, *iovs_len).map_err(mem_error_to_wasi)?;
                    let iovs_arr = iovs_arr.access().map_err(mem_error_to_wasi)?;
                    for iovs in iovs_arr.iter() {
                        let buf = WasmPtr::<u8, M>::new(iovs.buf)
                            .slice(memory, iovs.buf_len)
                            .map_err(mem_error_to_wasi)?
                            .access()
                            .map_err(mem_error_to_wasi)?;
                        let local_written = if positioned_write {
                            match handle.write_at(buf.as_ref(), write_offset).await {
                                Ok(s) => s,
                                Err(_) if written > 0 => break,
                                Err(err) => return Err(map_io_err(err)),
                            }
                        } else {
                            match handle.write(buf.as_ref()).await {
                                Ok(s) => s,
                                Err(_) if written > 0 => break,
                                Err(err) => return Err(map_io_err(err)),
                            }
                        };
                        written += local_written;
                        write_offset += local_written as u64;
                        if local_written != buf.len() {
                            break;
                        }
                    }
                }
                FdWriteSource::Buffer(data) => {
                    if positioned_write {
                        while written < data.len() {
                            let local_written =
                                match handle.write_at(&data[written..], write_offset).await {
                                    Ok(0) => return Err(Errno::Io),
                                    Ok(s) => s,
                                    Err(_) if written > 0 => break,
                                    Err(err) => return Err(map_io_err(err)),
                                };
                            written += local_written;
                            write_offset += local_written as u64;
                        }
                    } else {
                        handle.write_all(data).await?;
                        written += data.len();
                    }
                }
            }

            if is_stdio {
                handle.flush().await.map_err(map_io_err)?;
            } else if written > 0 {
                if fd_flags.contains(Fdflags::SYNC) {
                    if !handle.is_sync_on_write(true) {
                        handle.sync_all_to_disk().await.map_err(map_io_err)?;
                    }
                } else if fd_flags.contains(Fdflags::DSYNC) && !handle.is_sync_on_write(false) {
                    handle.sync_data_to_disk().await.map_err(map_io_err)?;
                }
            }
            Ok(written)
        },
    );
    let written = res?.map_err(|err| match err {
        Errno::Timedout => Errno::Again,
        a => a,
    });
    Ok(written)
}

#[allow(clippy::await_holding_lock)]
pub(crate) fn fd_write_internal<M: MemorySize>(
    mut ctx: &mut FunctionEnvMut<'_, WasiEnv>,
    fd: WasiFd,
    fd_entry: Fd,
    data: FdWriteSource<'_, M>,
    offset: u64,
    should_update_cursor: bool,
    should_snapshot: bool,
) -> Result<Result<usize, Errno>, WasiError> {
    let mut offset = offset;
    let mut env = ctx.data();
    let state = env.state.clone();
    let is_stdio = fd_entry.is_stdio;

    let bytes_written = {
        if !is_stdio && !fd_entry.inner.rights.contains(Rights::FD_WRITE) {
            return Ok(Err(Errno::Access));
        }

        let fd_flags = fd_entry.inner.flags;
        let mut memory = unsafe { env.memory_view(&ctx) };

        let (bytes_written, is_file, can_snapshot) = {
            let (mut memory, _) = unsafe { env.get_memory_and_wasi_state(&ctx, 0) };
            if let Some(handle) = {
                let guard = fd_entry.inode.read();
                match guard.deref() {
                    Kind::File {
                        handle: Some(handle),
                        ..
                    } => Some(handle.clone()),
                    Kind::File { handle: None, .. } => return Ok(Err(Errno::Inval)),
                    _ => None,
                }
            } {
                let written = wasi_try_ok_ok!(write_regular_file::<M>(
                    env,
                    &fd_entry,
                    is_stdio,
                    fd_flags,
                    &memory,
                    &data,
                    &mut offset,
                    should_update_cursor,
                    handle,
                )?);
                (written, true, true)
            } else {
                let mut guard = fd_entry.inode.write();
                match guard.deref_mut() {
                    Kind::File { handle, .. } => {
                        if let Some(handle) = handle {
                            let handle = handle.clone();
                            drop(guard);
                            let written = wasi_try_ok_ok!(write_regular_file::<M>(
                                env,
                                &fd_entry,
                                is_stdio,
                                fd_flags,
                                &memory,
                                &data,
                                &mut offset,
                                should_update_cursor,
                                handle,
                            )?);
                            (written, true, true)
                        } else {
                            return Ok(Err(Errno::Inval));
                        }
                    }
                    Kind::Socket { socket } => {
                        let socket = socket.clone();
                        drop(guard);

                        let nonblocking = fd_flags.contains(Fdflags::NONBLOCK);
                        let timeout = socket
                            .opt_time(TimeType::WriteTimeout)
                            .ok()
                            .flatten()
                            .unwrap_or(Duration::from_secs(30));

                        let tasks = env.tasks().clone();

                        let res = __asyncify_light(env, None, async {
                            let mut sent = 0usize;

                            match &data {
                                FdWriteSource::Iovs { iovs, iovs_len } => {
                                    let iovs_arr = iovs
                                        .slice(&memory, *iovs_len)
                                        .map_err(mem_error_to_wasi)?;
                                    let iovs_arr = iovs_arr.access().map_err(mem_error_to_wasi)?;
                                    for iovs in iovs_arr.iter() {
                                        let buf = WasmPtr::<u8, M>::new(iovs.buf)
                                            .slice(&memory, iovs.buf_len)
                                            .map_err(mem_error_to_wasi)?
                                            .access()
                                            .map_err(mem_error_to_wasi)?;
                                        let local_sent = socket
                                            .send(
                                                tasks.deref(),
                                                buf.as_ref(),
                                                Some(timeout),
                                                nonblocking,
                                            )
                                            .await?;
                                        sent += local_sent;
                                        if local_sent != buf.len() {
                                            break;
                                        }
                                    }
                                }
                                FdWriteSource::Buffer(data) => {
                                    sent += socket
                                        .send(
                                            tasks.deref(),
                                            data.as_ref(),
                                            Some(timeout),
                                            nonblocking,
                                        )
                                        .await?;
                                }
                            }
                            Ok(sent)
                        });
                        let written = wasi_try_ok_ok!(res?);
                        (written, false, false)
                    }
                    Kind::PipeRx { .. } => {
                        return Ok(Err(Errno::Badf));
                    }
                    Kind::PipeTx { tx } => {
                        let mut written = 0usize;

                        match &data {
                            FdWriteSource::Iovs { iovs, iovs_len } => {
                                let mut raise_sigpipe = false;
                                let iovs_arr = wasi_try_ok_ok!(
                                    iovs.slice(&memory, *iovs_len).map_err(mem_error_to_wasi)
                                );
                                let iovs_arr =
                                    wasi_try_ok_ok!(iovs_arr.access().map_err(mem_error_to_wasi));
                                for iovs in iovs_arr.iter() {
                                    let buf = wasi_try_ok_ok!(
                                        WasmPtr::<u8, M>::new(iovs.buf)
                                            .slice(&memory, iovs.buf_len)
                                            .map_err(mem_error_to_wasi)
                                    );
                                    let buf =
                                        wasi_try_ok_ok!(buf.access().map_err(mem_error_to_wasi));
                                    let write_result = std::io::Write::write(tx, buf.as_ref());
                                    let local_written = match write_result {
                                        Ok(w) => w,
                                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                                            // Need to do this to avoid double borrow on ctx with iovs_arr
                                            raise_sigpipe = true;
                                            break;
                                        }
                                        Err(e) => return Ok(Err(map_io_err(e))),
                                    };

                                    written += local_written;
                                    if local_written != buf.len() {
                                        break;
                                    }
                                }

                                drop(iovs_arr);

                                if raise_sigpipe {
                                    env.process.signal_process(Signal::Sigpipe);
                                    wasi_try_ok_ok!(WasiEnv::process_signals_and_exit(ctx)?);
                                    return Ok(Err(Errno::Pipe));
                                }
                            }
                            FdWriteSource::Buffer(data) => {
                                match std::io::Write::write_all(tx, data) {
                                    Ok(()) => (),
                                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                                        env.process.signal_process(Signal::Sigpipe);
                                        wasi_try_ok_ok!(WasiEnv::process_signals_and_exit(ctx)?);
                                        return Ok(Err(Errno::Pipe));
                                    }
                                    Err(e) => return Ok(Err(map_io_err(e))),
                                };
                                written += data.len();
                            }
                        }

                        (written, false, true)
                    }
                    Kind::DuplexPipe { pipe } => {
                        let mut written = 0usize;

                        match &data {
                            FdWriteSource::Iovs { iovs, iovs_len } => {
                                let mut raise_sigpipe = false;
                                let iovs_arr = wasi_try_ok_ok!(
                                    iovs.slice(&memory, *iovs_len).map_err(mem_error_to_wasi)
                                );
                                let iovs_arr =
                                    wasi_try_ok_ok!(iovs_arr.access().map_err(mem_error_to_wasi));
                                for iovs in iovs_arr.iter() {
                                    let buf = wasi_try_ok_ok!(
                                        WasmPtr::<u8, M>::new(iovs.buf)
                                            .slice(&memory, iovs.buf_len)
                                            .map_err(mem_error_to_wasi)
                                    );
                                    let buf =
                                        wasi_try_ok_ok!(buf.access().map_err(mem_error_to_wasi));
                                    let write_result = std::io::Write::write(pipe, buf.as_ref());
                                    let local_written = match write_result {
                                        Ok(w) => w,
                                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                                            // Need to do this to avoid double borrow on ctx with iovs_arr
                                            raise_sigpipe = true;
                                            break;
                                        }
                                        Err(e) => return Ok(Err(map_io_err(e))),
                                    };

                                    written += local_written;
                                    if local_written != buf.len() {
                                        break;
                                    }
                                }

                                drop(iovs_arr);

                                if raise_sigpipe {
                                    env.process.signal_process(Signal::Sigpipe);
                                    wasi_try_ok_ok!(WasiEnv::process_signals_and_exit(ctx)?);
                                    return Ok(Err(Errno::Pipe));
                                }
                            }
                            FdWriteSource::Buffer(data) => {
                                match std::io::Write::write_all(pipe, data) {
                                    Ok(()) => (),
                                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                                        env.process.signal_process(Signal::Sigpipe);
                                        wasi_try_ok_ok!(WasiEnv::process_signals_and_exit(ctx)?);
                                        return Ok(Err(Errno::Pipe));
                                    }
                                    Err(e) => return Ok(Err(map_io_err(e))),
                                };
                                written += data.len();
                            }
                        }

                        (written, false, true)
                    }
                    Kind::Dir { .. } | Kind::Root { .. } => {
                        // TODO: verify
                        return Ok(Err(Errno::Isdir));
                    }
                    Kind::EventNotifications { inner } => {
                        let mut written = 0usize;

                        match &data {
                            FdWriteSource::Iovs { iovs, iovs_len } => {
                                let iovs_arr = wasi_try_ok_ok!(
                                    iovs.slice(&memory, *iovs_len).map_err(mem_error_to_wasi)
                                );
                                let iovs_arr =
                                    wasi_try_ok_ok!(iovs_arr.access().map_err(mem_error_to_wasi));
                                for iovs in iovs_arr.iter() {
                                    let buf_len: usize = wasi_try_ok_ok!(
                                        iovs.buf_len.try_into().map_err(|_| Errno::Inval)
                                    );
                                    let will_be_written = buf_len;

                                    let val_cnt = buf_len / std::mem::size_of::<u64>();
                                    let val_cnt: M::Offset = wasi_try_ok_ok!(
                                        val_cnt.try_into().map_err(|_| Errno::Inval)
                                    );

                                    let vals = wasi_try_ok_ok!(
                                        WasmPtr::<u64, M>::new(iovs.buf)
                                            .slice(&memory, val_cnt as M::Offset)
                                            .map_err(mem_error_to_wasi)
                                    );
                                    let vals =
                                        wasi_try_ok_ok!(vals.access().map_err(mem_error_to_wasi));
                                    for val in vals.iter() {
                                        inner.write(*val);
                                    }

                                    written += will_be_written;
                                }
                            }
                            FdWriteSource::Buffer(data) => {
                                let cnt = data.len() / std::mem::size_of::<u64>();
                                for n in 0..cnt {
                                    let start = n * std::mem::size_of::<u64>();
                                    let data = [
                                        data[start],
                                        data[start + 1],
                                        data[start + 2],
                                        data[start + 3],
                                        data[start + 4],
                                        data[start + 5],
                                        data[start + 6],
                                        data[start + 7],
                                    ];
                                    inner.write(u64::from_ne_bytes(data));
                                }
                            }
                        }

                        (written, false, true)
                    }
                    Kind::Symlink { .. } | Kind::Epoll { .. } => return Ok(Err(Errno::Inval)),
                    Kind::Buffer { buffer } => {
                        let mut written = 0usize;

                        match &data {
                            FdWriteSource::Iovs { iovs, iovs_len } => {
                                let iovs_arr = wasi_try_ok_ok!(
                                    iovs.slice(&memory, *iovs_len).map_err(mem_error_to_wasi)
                                );
                                let iovs_arr =
                                    wasi_try_ok_ok!(iovs_arr.access().map_err(mem_error_to_wasi));
                                for iovs in iovs_arr.iter() {
                                    let buf = wasi_try_ok_ok!(
                                        WasmPtr::<u8, M>::new(iovs.buf)
                                            .slice(&memory, iovs.buf_len)
                                            .map_err(mem_error_to_wasi)
                                    );
                                    let buf =
                                        wasi_try_ok_ok!(buf.access().map_err(mem_error_to_wasi));
                                    let local_written = wasi_try_ok_ok!(
                                        std::io::Write::write(buffer, buf.as_ref())
                                            .map_err(map_io_err)
                                    );
                                    written += local_written;
                                    if local_written != buf.len() {
                                        break;
                                    }
                                }
                            }
                            FdWriteSource::Buffer(data) => {
                                wasi_try_ok_ok!(
                                    std::io::Write::write_all(buffer, data).map_err(map_io_err)
                                );
                                written += data.len();
                            }
                        }

                        (written, false, true)
                    }
                }
            }
        };

        #[cfg(feature = "journal")]
        if should_snapshot
            && can_snapshot
            && bytes_written > 0
            && let FdWriteSource::Iovs { iovs, iovs_len } = data
        {
            JournalEffector::save_fd_write(ctx, fd, offset, bytes_written, iovs, iovs_len)
                .map_err(|err| {
                    tracing::error!("failed to save terminal data - {}", err);
                    WasiError::Exit(ExitCode::from(Errno::Fault))
                })?;
        }

        // reborrow and update the size
        if !is_stdio {
            let curr_offset = if is_file && should_update_cursor {
                let bytes_written = bytes_written as u64;
                fd_entry
                    .inner
                    .offset
                    .fetch_add(bytes_written, Ordering::AcqRel)
                    // fetch_add returns the previous value, we have to add bytes_written again here
                    + bytes_written
            } else {
                fd_entry.inner.offset.load(Ordering::Acquire)
            };

            if is_file {
                let mut stat = fd_entry.inode.stat.write().unwrap();
                if should_update_cursor {
                    // If we wrote before the end, the current size is still correct.
                    // Otherwise, we only got as far as the current cursor. So, the
                    // max of the two is the correct new size.
                    stat.st_size = stat.st_size.max(curr_offset);
                } else {
                    // pwrite does not update the cursor of the file so to calculate the final
                    // size of the file we compute where the cursor would have been if it was updated,
                    // and get the max value between it and the current size.
                    stat.st_size = stat.st_size.max(offset + bytes_written as u64);
                }
            } else {
                // Cast is valid because we don't support 128 bit systems...
                fd_entry.inode.stat.write().unwrap().st_size += bytes_written as u64;
            }
        }
        bytes_written
    };

    Ok(Ok(bytes_written))
}
