use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use wasmer::{Instance, Memory, MemoryLocation, MemoryType, Module, Pages, Store, imports};

#[test]
#[allow(unused_attributes)]
#[cfg_attr(
    feature = "v8",
    ignore = "v8 does not currently support shared memory through wasm_c_api"
)]
fn test_shared_memory_atomics_notify_send() {
    let mut store = Store::default();
    let wat = r#"(module
(import "host" "memory" (memory 10 65536 shared))
)"#;
    let module = Module::new(&store, wat)
        .map_err(|e| format!("{e:?}"))
        .unwrap();

    let mem = Memory::new(&mut store, MemoryType::new(10, Some(65536), true)).unwrap();

    let imports = imports! {
        "host" => {
            "memory" => mem.clone(),
        },
    };

    let _inst = Instance::new(&mut store, &module, &imports).unwrap();

    let mem = if let Some(m) = mem.as_shared(&store) {
        m
    } else {
        #[cfg(feature = "sys")]
        panic!("Memory is not shared");
        #[cfg(not(feature = "sys"))]
        return;
    };

    // Test basic notify.
    let mem2 = mem.clone();
    std::thread::spawn(move || {
        loop {
            if mem2.notify(MemoryLocation::new_32(10), 1).unwrap() > 0 {
                break;
            }
        }
    });

    mem.wait(MemoryLocation::new_32(10), None).unwrap();

    // Test wake_all

    let done = Arc::new(AtomicBool::new(false));

    std::thread::spawn({
        let mem = mem.clone();
        let done = done.clone();
        move || {
            while !done.load(Ordering::SeqCst) {
                mem.wake_all_atomic_waiters().ok();
            }
        }
    });

    mem.wait(MemoryLocation::new_32(10), None).unwrap();
    done.store(true, Ordering::SeqCst);
}

#[cfg(feature = "sys")]
#[test]
fn test_shared_memory_disable_atomics() {
    use wasmer::AtomicsError;

    let mut store = Store::default();
    let mem = Memory::new(&mut store, MemoryType::new(10, Some(65536), true)).unwrap();

    let mem = mem.as_shared(&store).unwrap();
    mem.disable_atomics().unwrap();

    let err = mem.wait(MemoryLocation::new_32(1), None).unwrap_err();
    assert_eq!(err, AtomicsError::AtomicsDisabled);
}

/// See https://github.com/wasmerio/wasmer/issues/5444
#[test]
#[cfg(feature = "sys")]
fn test_wasm_slice_issue_5444() {
    let mut store = Store::default();
    let wat = r#"(module
(import "host" "memory" (memory 10 65536))
)"#;
    let module = Module::new(&store, wat)
        .map_err(|e| format!("{e:?}"))
        .unwrap();

    let mem = Memory::new(&mut store, MemoryType::new(10, Some(65536), false)).unwrap();

    let imports = imports! {
        "host" => {
            "memory" => mem.clone(),
        },
    };

    let _inst = Instance::new(&mut store, &module, &imports).unwrap();

    let view = mem.view(&store);
    let slice = wasmer::WasmSlice::<u64>::new(&view, 1, 10).unwrap();
    let access = slice.access();

    assert!(matches!(
        access.err(),
        Some(wasmer::MemoryAccessError::UnalignedPointerRead)
    ))
}

#[cfg(all(feature = "sys", unix))]
#[test]
fn private_file_remap_preserves_memory_base_growth_and_mapping_lifetime() -> anyhow::Result<()> {
    use std::io::{Read, Seek, Write};

    const WASM_PAGE_SIZE: usize = 64 * 1024;
    let mut store = Store::default();
    let memory = Memory::new(&mut store, MemoryType::new(Pages(1), Some(Pages(3)), false))?;
    let base = memory.view(&store).data_ptr();

    let mut backing = tempfile::tempfile()?;
    backing.write_all(&vec![0x7a; WASM_PAGE_SIZE])?;
    backing.sync_all()?;
    backing.rewind()?;
    // SAFETY: the test has exclusive access to the store and memory, and the
    // backing remains alive and unmodified until after remapping completes.
    unsafe {
        memory.remap_private_file_fixed(&mut store, 0, WASM_PAGE_SIZE, &backing, 0)?;
    }

    assert_eq!(memory.view(&store).data_ptr(), base);
    memory.view(&store).write(0, &[0x42])?;
    let mut backing_byte = [0_u8; 1];
    backing.read_exact(&mut backing_byte)?;
    assert_eq!(backing_byte, [0x7a]);

    drop(backing);
    let mut mapped_byte = [0_u8; 1];
    memory.view(&store).read(0, &mut mapped_byte)?;
    assert_eq!(mapped_byte, [0x42]);

    memory.grow(&mut store, Pages(1))?;
    assert_eq!(memory.view(&store).data_ptr(), base);
    assert_eq!(memory.view(&store).size(), Pages(2));
    memory.view(&store).write(WASM_PAGE_SIZE as u64, &[0x55])?;
    let mut grown_byte = [0_u8; 1];
    memory
        .view(&store)
        .read(WASM_PAGE_SIZE as u64, &mut grown_byte)?;
    assert_eq!(grown_byte, [0x55]);
    Ok(())
}

#[cfg(feature = "llvm")]
#[test]
fn test_llvm_imported_dynamic_memory_bulk_ops() -> anyhow::Result<()> {
    const PAGE_SIZE: u64 = 65536;

    fn read_memory(
        memory: &Memory,
        store: &Store,
        offset: u64,
        len: usize,
    ) -> anyhow::Result<Vec<u8>> {
        let mut bytes = vec![0; len];
        memory.view(store).read(offset, &mut bytes)?;
        Ok(bytes)
    }

    let engine: wasmer::Engine = wasmer::sys::EngineBuilder::new(wasmer::sys::LLVM::default())
        .engine()
        .into();
    let mut store = Store::new(engine);
    let wat = r#"
        (module
          (import "env" "memory" (memory 1 1))
          (func (export "copy") (param i32 i32 i32)
            local.get 0
            local.get 1
            local.get 2
            memory.copy)
          (func (export "fill") (param i32 i32 i32)
            local.get 0
            local.get 1
            local.get 2
            memory.fill)
        )
    "#;
    let module = Module::new(&store, wat)?;
    let memory = Memory::new(&mut store, MemoryType::new(Pages(1), Some(Pages(1)), false))?;
    let imports = imports! {
        "env" => {
            "memory" => memory.clone(),
        }
    };
    let instance = Instance::new(&mut store, &module, &imports)?;
    let copy: wasmer::TypedFunction<(i32, i32, i32), ()> =
        instance.exports.get_typed_function(&store, "copy")?;
    let fill: wasmer::TypedFunction<(i32, i32, i32), ()> =
        instance.exports.get_typed_function(&store, "fill")?;

    memory.view(&store).write(8, b"abcdef")?;
    copy.call(&mut store, 16, 8, 6)?;
    assert_eq!(read_memory(&memory, &store, 16, 6)?, b"abcdef");

    memory.view(&store).write(32, b"0123456789")?;
    copy.call(&mut store, 34, 32, 8)?;
    assert_eq!(read_memory(&memory, &store, 32, 10)?, b"0101234567");

    fill.call(&mut store, 48, 0x7a, 4)?;
    assert_eq!(read_memory(&memory, &store, 48, 4)?, b"zzzz");

    memory.view(&store).write(PAGE_SIZE - 4, &[1, 2, 3, 4])?;
    let result = fill
        .call(&mut store, (PAGE_SIZE - 2) as i32, 0x41, 4)
        .unwrap_err();
    assert_eq!(
        result.to_trap(),
        Some(wasmer_types::TrapCode::HeapAccessOutOfBounds)
    );
    assert_eq!(
        read_memory(&memory, &store, PAGE_SIZE - 4, 4)?,
        &[1, 2, 3, 4]
    );

    memory.view(&store).write(PAGE_SIZE - 4, &[5, 6, 7, 8])?;
    let result = copy
        .call(&mut store, (PAGE_SIZE - 2) as i32, 8, 4)
        .unwrap_err();
    assert_eq!(
        result.to_trap(),
        Some(wasmer_types::TrapCode::HeapAccessOutOfBounds)
    );
    assert_eq!(
        read_memory(&memory, &store, PAGE_SIZE - 4, 4)?,
        &[5, 6, 7, 8]
    );

    Ok(())
}

#[test]
fn test_wasm_memory_size() {
    let mut store = Store::default();

    // Test once with not-shared memory...
    {
        let memory = Memory::new(&mut store, MemoryType::new(10, Some(65536), false)).unwrap();
        assert_eq!(memory.size(&store).0, 10);
        memory.grow(&mut store, wasmer::Pages(1)).unwrap();
        assert_eq!(memory.size(&store).0, 11);
    }

    // ... and once with shared memory, since JS has different representations for it
    {
        let memory = Memory::new(&mut store, MemoryType::new(10, Some(65536), true)).unwrap();
        assert_eq!(memory.size(&store).0, 10);
        memory.grow(&mut store, wasmer::Pages(1)).unwrap();
        assert_eq!(memory.size(&store).0, 11);
    }
}
