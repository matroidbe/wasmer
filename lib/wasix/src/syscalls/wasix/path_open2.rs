use super::*;
use crate::VIRTUAL_ROOT_FD;
use crate::syscalls::*;

/// ### `path_open()`
/// Open file located at the given path
/// Inputs:
/// - `Fd dirfd`
///     The fd corresponding to the directory that the file is in
/// - `LookupFlags dirflags`
///     Flags specifying how the path will be resolved
/// - `char *path`
///     The path of the file or directory to open
/// - `u32 path_len`
///     The length of the `path` string
/// - `Oflags o_flags`
///     How the file will be opened
/// - `Rights fs_rights_base`
///     The rights of the created file descriptor
/// - `Rights fs_rightsinheriting`
///     The rights of file descriptors derived from the created file descriptor
/// - `Fdflags fs_flags`
///     The flags of the file descriptor
/// Output:
/// - `Fd* fd`
///     The new file descriptor
/// Possible Errors:
/// - `Errno::Access`, `Errno::Badf`, `Errno::Fault`, `Errno::Fbig?`, `Errno::Inval`, `Errno::Io`, `Errno::Loop`, `Errno::Mfile`, `Errno::Nametoolong?`, `Errno::Nfile`, `Errno::Noent`, `Errno::Notdir`, `Errno::Rofs`, and `Errno::Notcapable`
#[instrument(level = "trace", skip_all, fields(%dirfd, path = field::Empty, follow_symlinks = field::Empty, ret_fd = field::Empty), ret)]
pub fn path_open2<M: MemorySize>(
    mut ctx: FunctionEnvMut<'_, WasiEnv>,
    dirfd: WasiFd,
    dirflags: LookupFlags,
    path: WasmPtr<u8, M>,
    path_len: M::Offset,
    o_flags: Oflags,
    fs_rights_base: Rights,
    fs_rights_inheriting: Rights,
    fs_flags: Fdflags,
    fd_flags: Fdflagsext,
    fd: WasmPtr<WasiFd, M>,
) -> Result<Errno, WasiError> {
    WasiEnv::do_pending_operations(&mut ctx)?;

    if dirflags & __WASI_LOOKUP_SYMLINK_FOLLOW != 0 {
        Span::current().record("follow_symlinks", true);
    }
    let env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };
    /* TODO: find actual upper bound on name size (also this is a path, not a name :think-fish:) */
    let path_len64: u64 = path_len.into();
    if path_len64 > 1024u64 * 1024u64 {
        return Ok(Errno::Nametoolong);
    }

    if path_len64 == 0 {
        return Ok(Errno::Noent);
    }

    // o_flags:
    // - __WASI_O_CREAT (create if it does not exist)
    // - __WASI_O_DIRECTORY (fail if not dir)
    // - __WASI_O_EXCL (fail if file exists)
    // - __WASI_O_TRUNC (truncate size to 0)

    let path_string = unsafe { get_input_str_ok!(&memory, path, path_len) };
    Span::current().record("path", path_string.as_str());

    let out_fd = wasi_try_ok!(path_open_internal(
        ctx.data(),
        dirfd,
        dirflags,
        &path_string,
        o_flags,
        fs_rights_base,
        fs_rights_inheriting,
        fs_flags,
        fd_flags,
        None,
    )?);
    let env = ctx.data();

    #[cfg(feature = "journal")]
    if env.enable_journal {
        JournalEffector::save_path_open(
            &mut ctx,
            out_fd,
            dirfd,
            dirflags,
            path_string,
            o_flags,
            fs_rights_base,
            fs_rights_inheriting,
            fs_flags,
            fd_flags,
        )
        .map_err(|err| {
            tracing::error!("failed to save unlink event - {}", err);
            WasiError::Exit(ExitCode::from(Errno::Fault))
        })?;
    }

    let env = ctx.data();
    let memory = unsafe { env.memory_view(&ctx) };

    Span::current().record("ret_fd", out_fd);

    let fd_ref = fd.deref(&memory);
    wasi_try_mem_ok!(fd_ref.write(out_fd));

    Ok(Errno::Success)
}

pub(crate) fn path_open_internal(
    env: &WasiEnv,
    dirfd: WasiFd,
    dirflags: LookupFlags,
    path: &str,
    o_flags: Oflags,
    fs_rights_base: Rights,
    fs_rights_inheriting: Rights,
    fs_flags: Fdflags,
    fd_flags: Fdflagsext,
    with_fd: Option<WasiFd>,
) -> Result<Result<WasiFd, Errno>, WasiError> {
    let state = env.state.deref();
    let inodes = &state.inodes;
    let follow_symlinks = dirflags & __WASI_LOOKUP_SYMLINK_FOLLOW != 0;
    let effective_dirfd = if path.starts_with('/') {
        VIRTUAL_ROOT_FD
    } else {
        dirfd
    };
    let path_arg = std::path::PathBuf::from(path);
    let working_dir = match state.fs.get_fd(effective_dirfd) {
        Ok(fd) => fd,
        Err(err) => return Ok(Err(err)),
    };
    let maybe_inode = state
        .fs
        .get_inode_at_path(inodes, effective_dirfd, path, follow_symlinks);
    let working_dir_rights_inheriting = working_dir.inner.rights_inheriting;

    // ASSUMPTION: open rights apply recursively
    if !working_dir.inner.rights.contains(Rights::PATH_OPEN) {
        return Ok(Err(Errno::Access));
    }

    let mut open_flags = 0;
    let sync_on_write = fs_flags.contains(Fdflags::SYNC);
    let data_sync_on_write = fs_flags.contains(Fdflags::DSYNC);
    // The directory's inheriting rights are an upper bound, not an access
    // request.  Promoting a read-only open to FD_WRITE makes immutable host
    // mounts unusable and grants the resulting descriptor rights the guest
    // never requested.
    let adjusted_rights = constrain_requested_rights(fs_rights_base, working_dir_rights_inheriting);
    let adjusted_inheriting =
        constrain_requested_rights(fs_rights_inheriting, working_dir_rights_inheriting);
    let mut open_options = state.fs_new_open_options();
    let write_permission = adjusted_rights.contains(Rights::FD_WRITE);

    let target_rights = match maybe_inode {
        Ok(_) => {
            // append, truncate, and create all require the permission to write
            let (append_permission, truncate_permission, create_permission) = if write_permission {
                (
                    fs_flags.contains(Fdflags::APPEND),
                    o_flags.contains(Oflags::TRUNC),
                    o_flags.contains(Oflags::CREATE),
                )
            } else {
                (false, false, false)
            };

            virtual_fs::OpenOptionsConfig {
                read: adjusted_rights.contains(Rights::FD_READ),
                write: write_permission,
                create_new: create_permission && o_flags.contains(Oflags::EXCL),
                create: create_permission,
                append: append_permission,
                truncate: truncate_permission,
                sync: sync_on_write,
                data_sync: data_sync_on_write,
            }
        }
        Err(_) => virtual_fs::OpenOptionsConfig {
            append: fs_flags.contains(Fdflags::APPEND),
            write: write_permission,
            read: adjusted_rights.contains(Rights::FD_READ),
            create_new: o_flags.contains(Oflags::CREATE) && o_flags.contains(Oflags::EXCL),
            create: o_flags.contains(Oflags::CREATE),
            truncate: o_flags.contains(Oflags::TRUNC),
            sync: sync_on_write,
            data_sync: data_sync_on_write,
        },
    };

    let parent_rights = virtual_fs::OpenOptionsConfig {
        read: working_dir.inner.rights.contains(Rights::FD_READ),
        write: working_dir.inner.rights.contains(Rights::FD_WRITE),
        // The parent is a directory, which is why these options
        // aren't inherited from the parent (append / truncate doesn't work on directories)
        create_new: true,
        create: true,
        append: true,
        truncate: true,
        sync: true,
        data_sync: true,
    };

    let minimum_rights = target_rights.minimum_rights(&parent_rights);

    open_options.options(minimum_rights.clone());

    let handle_satisfies_open =
        |handle: &(dyn virtual_fs::VirtualFile + Send + Sync),
         requested_config: &virtual_fs::OpenOptionsConfig| {
            let read_ok = !requested_config.read || handle.open_read().unwrap_or(true);
            let write_requested = requested_config.write || requested_config.append;
            let write_ok = !write_requested || handle.open_write().unwrap_or(false);
            read_ok && write_ok
        };

    let orig_path = path;
    let existing_file_requested_config = virtual_fs::OpenOptionsConfig {
        append: false,
        ..minimum_rights.clone()
    };

    let record_file_open_flags = |open_flags: &mut u16| {
        if minimum_rights.read {
            *open_flags |= Fd::READ;
        }
        if minimum_rights.write {
            *open_flags |= Fd::WRITE;
        }
        if minimum_rights.create {
            *open_flags |= Fd::CREATE;
        }
        if minimum_rights.truncate {
            *open_flags |= Fd::TRUNCATE;
        }
    };

    let mut handle_reservation = None;
    let inode = if let Ok(inode) = maybe_inode {
        // Happy path, we found the file we're trying to open
        let processing_inode = inode.clone();

        if o_flags.contains(Oflags::EXCL) && o_flags.contains(Oflags::CREATE) {
            return Ok(Err(Errno::Exist));
        }

        // If the cached regular-file handle already satisfies this open,
        // creating a new WASIX fd is the only side effect. Keep that path on a
        // shared inode lock; create/truncate/reopen/symlink handling still
        // falls through to the write-locked path below.
        let cached_inode = {
            let guard = processing_inode.read();
            match guard.deref() {
                Kind::File {
                    handle: Some(handle),
                    fd,
                    ..
                } if !minimum_rights.truncate => {
                    if let Some(special_fd) = fd {
                        return Ok(Ok(*special_fd));
                    }
                    if o_flags.contains(Oflags::DIRECTORY) || orig_path.ends_with('/') {
                        return Ok(Err(Errno::Notdir));
                    }

                    let handle = handle.read().unwrap();
                    if let Some(fd) = handle.get_special_fd() {
                        let dup_fd = wasi_try_ok_ok!(state.fs.clone_fd(fd));
                        trace!(
                            %dup_fd
                        );
                        return Ok(Ok(dup_fd));
                    }

                    handle_satisfies_open(handle.as_ref(), &existing_file_requested_config).then(
                        || {
                            record_file_open_flags(&mut open_flags);
                            handle_reservation = Some(processing_inode.reserve_handle());
                            processing_inode.clone()
                        },
                    )
                }
                _ => None,
            }
        };
        if let Some(inode) = cached_inode {
            inode
        } else {
            let mut guard = processing_inode.write();

            let deref_mut = guard.deref_mut();

            match deref_mut {
                Kind::File {
                    handle, path, fd, ..
                } => {
                    if let Some(special_fd) = fd {
                        // short circuit if we're dealing with a special file
                        assert!(handle.is_some());
                        return Ok(Ok(*special_fd));
                    }
                    if o_flags.contains(Oflags::DIRECTORY) || orig_path.ends_with('/') {
                        return Ok(Err(Errno::Notdir));
                    }

                    let requested_config = open_options
                        .write(minimum_rights.write)
                        .create(minimum_rights.create)
                        .append(false)
                        .truncate(minimum_rights.truncate)
                        .get_config();

                    record_file_open_flags(&mut open_flags);
                    // Keep a stable shared handle per inode whenever possible, but reopen when
                    // the existing handle cannot satisfy the requested access. Truncate opens the
                    // exact target without O_TRUNC, locks that opened inode's shared-mapping
                    // registry, and only then shrinks it before publication.
                    let should_reopen_handle = if handle.is_none() || minimum_rights.truncate {
                        true
                    } else {
                        let file = handle.as_ref().unwrap().read().unwrap();
                        !handle_satisfies_open(file.as_ref(), &existing_file_requested_config)
                    };
                    if should_reopen_handle {
                        let mut requested_open_options = state.fs_new_open_options();
                        let mut shared_open_options = state.fs_new_open_options();
                        let manual_truncate = requested_config.truncate;
                        let open_config = virtual_fs::OpenOptionsConfig {
                            truncate: false,
                            ..requested_config.clone()
                        };
                        let shared_config = virtual_fs::OpenOptionsConfig {
                            read: true,
                            write: true,
                            ..open_config.clone()
                        };
                        let new_handle = shared_open_options
                            .options(shared_config)
                            .open(path.as_path())
                            .or_else(|_| {
                                requested_open_options
                                    .options(open_config)
                                    .open(path.as_path())
                            })
                            .map_err(fs_error_into_wasi_err);
                        let mut new_handle = wasi_try_ok_ok!(new_handle);
                        if manual_truncate {
                            #[cfg(feature = "host-fs")]
                            let truncation_file = new_handle
                                .upcast_any_ref()
                                .downcast_ref::<virtual_fs::host_fs::File>()
                                .map(|file| file.try_clone_std_file())
                                .transpose()
                                .map_err(crate::utils::map_io_err);
                            #[cfg(feature = "host-fs")]
                            let truncation_file = wasi_try_ok_ok!(truncation_file);
                            #[cfg(feature = "host-fs")]
                            let _shared_mapping_guard = truncation_file
                                .as_ref()
                                .map(|file| state.guard_shared_mapping_file_shrink(file, 0))
                                .transpose();
                            #[cfg(feature = "host-fs")]
                            let _shared_mapping_guard =
                                wasi_try_ok_ok!(_shared_mapping_guard).flatten();

                            wasi_try_ok_ok!(new_handle.set_len(0).map_err(fs_error_into_wasi_err));
                        }
                        match handle {
                            Some(handle) => {
                                *handle.write().unwrap() = new_handle;
                            }
                            None => {
                                *handle = Some(Arc::new(std::sync::RwLock::new(new_handle)));
                            }
                        }
                    }

                    if let Some(handle) = handle {
                        let handle = handle.read().unwrap();
                        if let Some(fd) = handle.get_special_fd() {
                            // We clone the file descriptor so that when its closed
                            // nothing bad happens
                            let dup_fd = wasi_try_ok_ok!(state.fs.clone_fd(fd));
                            trace!(
                                %dup_fd
                            );

                            // some special files will return a constant FD rather than
                            // actually open the file (/dev/stdin, /dev/stdout, /dev/stderr)
                            return Ok(Ok(dup_fd));
                        }
                    }
                    handle_reservation = Some(processing_inode.reserve_handle());
                }
                Kind::Buffer { .. } => unimplemented!("wasi::path_open for Buffer type files"),
                Kind::Root { .. } => {
                    if !o_flags.contains(Oflags::DIRECTORY) {
                        return Ok(Err(Errno::Isdir));
                    }
                }
                Kind::Dir { .. } => {
                    if fs_rights_base.contains(Rights::FD_WRITE) {
                        return Ok(Err(Errno::Isdir));
                    }
                }
                Kind::Socket { .. }
                | Kind::PipeTx { .. }
                | Kind::PipeRx { .. }
                | Kind::DuplexPipe { .. }
                | Kind::EventNotifications { .. }
                | Kind::Epoll { .. } => {}
                Kind::Symlink {
                    base_po_dir,
                    path_to_symlink,
                    relative_path,
                } => {
                    // Resolve the symlink via the existing path traversal logic and restart
                    // path_open with lookup-follow semantics for this resolved path.
                    let (resolved_base_fd, resolved_path) = if relative_path.is_absolute() {
                        (VIRTUAL_ROOT_FD, relative_path.clone())
                    } else {
                        let mut resolved_path = path_to_symlink.clone();
                        resolved_path.pop();
                        resolved_path.push(relative_path);
                        (*base_po_dir, resolved_path)
                    };
                    return path_open_internal(
                        env,
                        resolved_base_fd,
                        __WASI_LOOKUP_SYMLINK_FOLLOW,
                        &resolved_path.to_string_lossy(),
                        o_flags,
                        fs_rights_base,
                        fs_rights_inheriting,
                        fs_flags,
                        fd_flags,
                        with_fd,
                    );
                }
            }
            inode
        }
    } else {
        // less-happy path, we have to try to create the file
        if o_flags.contains(Oflags::CREATE) {
            if o_flags.contains(Oflags::DIRECTORY) {
                return Ok(Err(Errno::Notdir));
            }

            // Trailing slash matters. But the underlying opener normalizes it away later.
            if path.ends_with('/') {
                return Ok(Err(Errno::Isdir));
            }

            // strip end file name

            let (parent_inode, new_entity_name) =
                wasi_try_ok_ok!(state.fs.get_parent_inode_at_path(
                    inodes,
                    effective_dirfd,
                    &path_arg,
                    follow_symlinks
                ));
            let new_file_host_path = {
                let guard = parent_inode.read();
                match guard.deref() {
                    Kind::Dir { path, .. } => {
                        let mut new_path = path.clone();
                        new_path.push(&new_entity_name);
                        new_path
                    }
                    Kind::Root { .. } => {
                        let mut new_path = std::path::PathBuf::new();
                        new_path.push(&new_entity_name);
                        new_path
                    }
                    _ => return Ok(Err(Errno::Notdir)),
                }
            };
            // once we got the data we need from the parent, we lookup the host file
            // todo: extra check that opening with write access is okay
            let handle = {
                // We set create_new because the path already didn't resolve to an existing file,
                // so it must be created.
                let open_options = open_options
                    .read(minimum_rights.read)
                    .append(minimum_rights.append)
                    .write(minimum_rights.write)
                    .create_new(true);

                if minimum_rights.read {
                    open_flags |= Fd::READ;
                }
                if minimum_rights.write {
                    open_flags |= Fd::WRITE;
                }
                if minimum_rights.create_new {
                    open_flags |= Fd::CREATE;
                }
                if minimum_rights.truncate {
                    open_flags |= Fd::TRUNCATE;
                }

                match open_options.open(&new_file_host_path) {
                    Ok(handle) => Some(handle),
                    Err(err) => {
                        // Even though the file does not exist, it still failed to create with
                        // `AlreadyExists` error.  This can happen if the path resolves to a
                        // symlink that points outside the FS sandbox.
                        if err == FsError::AlreadyExists {
                            return Ok(Err(Errno::Perm));
                        }

                        return Ok(Err(fs_error_into_wasi_err(err)));
                    }
                }
            };

            let new_inode = {
                let kind = Kind::File {
                    handle: handle.map(|a| Arc::new(std::sync::RwLock::new(a))),
                    path: new_file_host_path,
                    fd: None,
                };
                wasi_try_ok_ok!(
                    state
                        .fs
                        .create_inode(inodes, kind, false, new_entity_name.clone())
                )
            };

            handle_reservation = Some(new_inode.reserve_handle());

            {
                let mut guard = parent_inode.write();
                if let Kind::Dir { entries, .. } = guard.deref_mut() {
                    entries.insert(new_entity_name, new_inode.clone());
                }
            }

            new_inode
        } else {
            return Ok(Err(maybe_inode.unwrap_err()));
        }
    };

    // TODO: check and reduce these
    // TODO: ensure a mutable fd to root can never be opened
    let out_fd = if let Some(fd) = with_fd {
        state
            .fs
            .with_fd(
                adjusted_rights,
                adjusted_inheriting,
                fs_flags,
                fd_flags,
                open_flags,
                inode,
                fd,
            )
            .map(|_| fd)
    } else {
        state.fs.create_fd(
            adjusted_rights,
            adjusted_inheriting,
            fs_flags,
            fd_flags,
            open_flags,
            inode,
        )
    };
    drop(handle_reservation);
    let out_fd = wasi_try_ok_ok!(out_fd);

    Ok(Ok(out_fd))
}

fn constrain_requested_rights(requested: Rights, parent_inheriting: Rights) -> Rights {
    requested & parent_inheriting
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_open_never_inherits_parent_write_access() {
        let parent = Rights::FD_READ | Rights::FD_WRITE | Rights::FD_SEEK;
        let adjusted = constrain_requested_rights(Rights::FD_READ | Rights::FD_SEEK, parent);

        assert!(adjusted.contains(Rights::FD_READ));
        assert!(adjusted.contains(Rights::FD_SEEK));
        assert!(!adjusted.contains(Rights::FD_WRITE));
    }

    #[test]
    fn parent_capabilities_remain_an_upper_bound() {
        let requested = Rights::FD_READ | Rights::FD_WRITE;
        let adjusted = constrain_requested_rights(requested, Rights::FD_READ);

        assert_eq!(adjusted, Rights::FD_READ);
    }

    #[test]
    fn descriptor_inheriting_rights_are_capped_independently() {
        let parent = Rights::FD_READ | Rights::FD_SEEK;
        let adjusted = constrain_requested_rights(
            Rights::FD_READ | Rights::FD_WRITE | Rights::FD_SEEK,
            parent,
        );

        assert_eq!(adjusted, parent);
    }
}
