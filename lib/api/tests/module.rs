use macro_wasmer_engine_test::engine_test;
#[cfg(feature = "js")]
use wasm_bindgen_test::*;

use wasmer::*;

#[cfg(all(feature = "sys", feature = "compiler"))]
use std::io::{Seek, Write};
#[cfg(all(
    feature = "sys",
    feature = "compiler",
    target_os = "linux",
    target_arch = "x86_64"
))]
use std::os::unix::fs::PermissionsExt;
#[cfg(all(
    feature = "sys",
    feature = "compiler",
    target_os = "linux",
    target_arch = "x86_64"
))]
use wasmer::sys::CodeMemoryPolicy;
#[cfg(all(feature = "sys", feature = "compiler"))]
use wasmer::sys::{NativeEngineExt, OwnedBuffer};
#[cfg(all(feature = "sys", feature = "compiler"))]
use wasmer_types::MetadataHeader;

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[engine_test]
fn module_get_name() -> Result<(), String> {
    let store = Store::default();
    let wat = r#"(module)"#;
    let module = Module::new(&store, wat).map_err(|e| format!("{e:?}"))?;
    assert_eq!(module.name(), None);

    Ok(())
}

#[engine_test]
fn module_set_name() -> Result<(), String> {
    let store = Store::default();
    let wat = r#"(module $name)"#;
    let mut module = Module::new(&store, wat).map_err(|e| format!("{e:?}"))?;
    assert_eq!(module.name(), Some("name"));

    module.set_name("new_name");
    assert_eq!(module.name(), Some("new_name"));

    Ok(())
}

#[cfg(all(feature = "sys", feature = "compiler"))]
fn mapped_artifact(bytes: &[u8]) -> Result<OwnedBuffer, String> {
    let mut artifact_file = tempfile::tempfile().map_err(|error| error.to_string())?;
    artifact_file
        .write_all(bytes)
        .map_err(|error| error.to_string())?;
    artifact_file.rewind().map_err(|error| error.to_string())?;
    OwnedBuffer::from_file(&artifact_file).map_err(|error| error.to_string())
}

#[test]
#[cfg(all(feature = "sys", feature = "compiler"))]
fn serialized_artifact_inspector_returns_embedded_hash() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(
        &compiler_store,
        r#"(module (func (export "answer") (result i32) i32.const 42))"#,
    )
    .map_err(|error| error.to_string())?;
    let expected_hash = compiled
        .info()
        .hash
        .ok_or_else(|| "compiled module is missing its hash".to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;
    let mapping = mapped_artifact(&serialized)?;

    let engine = Engine::headless();
    let inspected_hash = engine
        .inspect_serialized_artifact(&mapping)
        .map_err(|error| error.to_string())?;

    assert_eq!(inspected_hash, expected_hash);
    Ok(())
}

#[test]
#[cfg(all(feature = "sys", feature = "compiler"))]
fn serialized_artifact_inspector_checks_magic_abi_and_archive() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(&compiler_store, "(module)").map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;
    let engine = Engine::headless();

    let mut wrong_magic = serialized.to_vec();
    wrong_magic[0] ^= 0xff;
    let error = engine
        .inspect_serialized_artifact(&mapped_artifact(&wrong_magic)?)
        .expect_err("an invalid universal magic must be rejected");
    assert!(matches!(error, DeserializeError::Incompatible(_)));

    let mut wrong_abi = serialized.to_vec();
    const UNIVERSAL_MAGIC_LEN: usize = 16;
    const METADATA_VERSION_OFFSET: usize = UNIVERSAL_MAGIC_LEN + 8;
    wrong_abi[METADATA_VERSION_OFFSET..METADATA_VERSION_OFFSET + std::mem::size_of::<u32>()]
        .copy_from_slice(&(MetadataHeader::CURRENT_VERSION + 1).to_ne_bytes());
    let error = engine
        .inspect_serialized_artifact(&mapped_artifact(&wrong_abi)?)
        .expect_err("an incompatible metadata ABI must be rejected");
    assert!(matches!(error, DeserializeError::Incompatible(_)));

    let mut invalid_archive = b"wasmer-universal".to_vec();
    invalid_archive.extend(MetadataHeader::new(1).into_bytes());
    invalid_archive.push(0);
    let error = engine
        .inspect_serialized_artifact(&mapped_artifact(&invalid_archive)?)
        .expect_err("a malformed rkyv archive must be rejected");
    assert!(matches!(error, DeserializeError::CorruptedBinary(_)));

    Ok(())
}

#[test]
#[cfg(all(feature = "sys", feature = "compiler"))]
fn detached_artifact_passive_data_has_instance_local_drop_state() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(
        &compiler_store,
        r#"(module
            (memory (export "memory") 1)
            (data $payload "artifact")
            (func (export "init") (param $dst i32) (param $src i32) (param $len i32)
                local.get $dst
                local.get $src
                local.get $len
                memory.init $payload)
            (func (export "drop")
                data.drop $payload)
        )"#,
    )
    .map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;

    let engine = Engine::headless();
    let detached =
        unsafe { engine.deserialize_from_mmapped_buffer_detached(mapped_artifact(&serialized)?) }
            .map_err(|error| error.to_string())?;

    let mut store = Store::new(engine);
    let first =
        Instance::new(&mut store, &detached, &imports! {}).map_err(|error| error.to_string())?;
    let second =
        Instance::new(&mut store, &detached, &imports! {}).map_err(|error| error.to_string())?;
    let first_init = first
        .exports
        .get_typed_function::<(i32, i32, i32), ()>(&store, "init")
        .map_err(|error| error.to_string())?;
    let first_drop = first
        .exports
        .get_typed_function::<(), ()>(&store, "drop")
        .map_err(|error| error.to_string())?;
    let second_init = second
        .exports
        .get_typed_function::<(i32, i32, i32), ()>(&store, "init")
        .map_err(|error| error.to_string())?;
    let second_memory = second
        .exports
        .get_memory("memory")
        .map_err(|error| error.to_string())?
        .clone();

    first_drop
        .call(&mut store)
        .map_err(|error| error.to_string())?;
    first_init
        .call(&mut store, 0, 0, 1)
        .expect_err("the first detached instance must observe its data.drop");

    // Instance module handles keep the detached metadata, including passive
    // bytes, alive independently of the original detached `Module` handle.
    drop(detached);
    second_init
        .call(&mut store, 32, 0, 8)
        .map_err(|error| error.to_string())?;
    let mut copied = [0_u8; 8];
    second_memory
        .view(&store)
        .read(32, &mut copied)
        .map_err(|error| error.to_string())?;
    assert_eq!(&copied, b"artifact");

    Ok(())
}

#[test]
#[cfg(all(
    feature = "sys",
    feature = "compiler",
    feature = "cranelift",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn serialized_artifact_inspector_checks_native_cpu_features() -> Result<(), String> {
    use wasmer::sys::{CpuFeature, Cranelift, Features, Target, Triple};

    let compiler_store = Store::default();
    let compiled = Module::new(&compiler_store, "(module)").map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;
    let mapping = mapped_artifact(&serialized)?;

    let inspection_engine = <Engine as NativeEngineExt>::new(
        Box::new(Cranelift::default()),
        Target::new(Triple::host(), CpuFeature::set()),
        Features::default(),
    );
    let error = inspection_engine
        .inspect_serialized_artifact(&mapping)
        .expect_err("an artifact requiring unavailable CPU features must be rejected");

    assert!(matches!(error, DeserializeError::Incompatible(_)));
    Ok(())
}

#[test]
#[cfg(all(feature = "sys", feature = "compiler"))]
fn detached_mmapped_module_executes_without_retaining_serializable_state() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(
        &compiler_store,
        r#"(module
            (memory 1)
            (data (i32.const 1024) "sealed")
            (func (export "answer") (result i32) i32.const 42)
        )"#,
    )
    .map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;

    let mapping = mapped_artifact(&serialized)?;

    let engine = Engine::headless();
    let detached = unsafe { engine.deserialize_from_mmapped_buffer_detached(mapping) }
        .map_err(|error| error.to_string())?;
    assert!(
        detached.serialize().is_err(),
        "a detached runtime module must not retain state only needed for re-serialization"
    );

    let mut store = Store::new(engine);
    let instance =
        Instance::new(&mut store, &detached, &imports! {}).map_err(|error| error.to_string())?;
    let answer = instance
        .exports
        .get_typed_function::<(), i32>(&store, "answer")
        .map_err(|error| error.to_string())?;
    assert_eq!(
        answer.call(&mut store).map_err(|error| error.to_string())?,
        42
    );
    Ok(())
}

#[test]
#[cfg(all(
    feature = "sys",
    feature = "compiler",
    target_os = "linux",
    target_arch = "x86_64"
))]
fn abandoned_pending_detached_activation_releases_strict_code_memory() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(
        &compiler_store,
        r#"(module (func (export "answer") (result i32) i32.const 42))"#,
    )
    .map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;

    let directory = tempfile::Builder::new()
        .prefix("wasmer-pending-code-memory-module-test-")
        .tempdir_in("/var/tmp")
        .map_err(|error| error.to_string())?;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    let policy = CodeMemoryPolicy::strict_linux_x86_64_file_backed(directory.path())?;
    let mut engine = Engine::headless();
    engine.set_code_memory_policy(policy)?;

    let baseline = engine.as_sys().code_memory_allocation_count();
    let pending = unsafe {
        engine.deserialize_from_mmapped_buffer_detached_pending(mapped_artifact(&serialized)?)
    }
    .map_err(|error| error.to_string())?;
    assert_eq!(engine.as_sys().code_memory_allocation_count(), baseline + 1);
    assert!(pending.module_hash().is_some());

    drop(pending);
    assert_eq!(engine.as_sys().code_memory_allocation_count(), baseline);
    Ok(())
}

#[test]
#[cfg(all(
    feature = "sys",
    feature = "compiler",
    target_os = "linux",
    target_arch = "x86_64"
))]
fn detached_module_executes_from_strict_relocated_regular_file_code_memory() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(
        &compiler_store,
        r#"(module $strict_detached_frames
            (func $inner (unreachable))
            (func (export "answer") (result i32) i32.const 42)
            (func (export "run") (call $inner))
        )"#,
    )
    .map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;

    let directory = tempfile::Builder::new()
        .prefix("wasmer-strict-code-memory-module-test-")
        .tempdir_in("/var/tmp")
        .map_err(|error| error.to_string())?;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    let policy = CodeMemoryPolicy::strict_linux_x86_64_file_backed(directory.path())?;
    let mut engine = Engine::headless();
    engine.set_code_memory_policy(policy)?;
    let detached =
        unsafe { engine.deserialize_from_mmapped_buffer_detached(mapped_artifact(&serialized)?) }
            .map_err(|error| error.to_string())?;

    let mut store = Store::new(engine);
    let instance =
        Instance::new(&mut store, &detached, &imports! {}).map_err(|error| error.to_string())?;
    let answer = instance
        .exports
        .get_typed_function::<(), i32>(&store, "answer")
        .map_err(|error| error.to_string())?;
    assert_eq!(
        answer.call(&mut store).map_err(|error| error.to_string())?,
        42
    );

    let run = instance
        .exports
        .get_typed_function::<(), ()>(&store, "run")
        .map_err(|error| error.to_string())?;
    let error = run
        .call(&mut store)
        .expect_err("strict detached code must trap");
    let trace = error.trace();
    assert_eq!(trace.len(), 2, "strict code must retain both trap frames");
    assert_eq!(trace[0].module_name(), "strict_detached_frames");
    assert_eq!(trace[0].func_index(), 0);
    assert_eq!(trace[0].function_name(), Some("inner"));
    assert_eq!(trace[1].module_name(), "strict_detached_frames");
    assert_eq!(trace[1].func_index(), 2);
    assert_eq!(trace[1].function_name(), None);
    assert!(error.message().contains("unreachable"));
    Ok(())
}

#[test]
#[cfg(all(feature = "sys", feature = "compiler"))]
#[cfg_attr(target_env = "musl", ignore)]
fn detached_mmapped_module_retains_trap_frame_metadata() -> Result<(), String> {
    let compiler_store = Store::default();
    let compiled = Module::new(
        &compiler_store,
        r#"(module $detached_frames
            (func $inner (unreachable))
            (func (export "run") (call $inner))
        )"#,
    )
    .map_err(|error| error.to_string())?;
    let serialized = compiled.serialize().map_err(|error| error.to_string())?;

    let engine = Engine::headless();
    let detached =
        unsafe { engine.deserialize_from_mmapped_buffer_detached(mapped_artifact(&serialized)?) }
            .map_err(|error| error.to_string())?;

    let mut store = Store::new(engine);
    let instance =
        Instance::new(&mut store, &detached, &imports! {}).map_err(|error| error.to_string())?;
    let run = instance
        .exports
        .get_typed_function::<(), ()>(&store, "run")
        .map_err(|error| error.to_string())?;
    let error = run
        .call(&mut store)
        .expect_err("the detached module must trap");
    let trace = error.trace();

    assert_eq!(
        trace.len(),
        2,
        "detached trap metadata must retain both frames"
    );
    assert_eq!(trace[0].module_name(), "detached_frames");
    assert_eq!(trace[0].func_index(), 0);
    assert_eq!(trace[0].function_name(), Some("inner"));
    assert_eq!(trace[1].module_name(), "detached_frames");
    assert_eq!(trace[1].func_index(), 1);
    assert_eq!(trace[1].function_name(), None);
    assert!(error.message().contains("unreachable"));

    Ok(())
}

#[engine_test]
fn imports() -> Result<(), String> {
    let store = Store::default();
    let wat = r#"(module
(import "host" "func" (func))
(import "host" "memory" (memory 1))
(import "host" "table" (table 1 funcref))
(import "host" "global" (global i32))
)"#;
    let module = Module::new(&store, wat).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        module.imports().collect::<Vec<_>>(),
        vec![
            ImportType::new(
                "host",
                "func",
                ExternType::Function(FunctionType::new(vec![], vec![]))
            ),
            ImportType::new(
                "host",
                "memory",
                ExternType::Memory(MemoryType::new(Pages(1), None, false))
            ),
            ImportType::new(
                "host",
                "table",
                ExternType::Table(TableType::new(Type::FuncRef, 1, None))
            ),
            ImportType::new(
                "host",
                "global",
                ExternType::Global(GlobalType::new(Type::I32, Mutability::Const))
            )
        ]
    );

    // Now we test the iterators
    assert_eq!(
        module.imports().functions().collect::<Vec<_>>(),
        vec![ImportType::new(
            "host",
            "func",
            FunctionType::new(vec![], vec![])
        ),]
    );
    assert_eq!(
        module.imports().memories().collect::<Vec<_>>(),
        vec![ImportType::new(
            "host",
            "memory",
            MemoryType::new(Pages(1), None, false)
        ),]
    );
    assert_eq!(
        module.imports().tables().collect::<Vec<_>>(),
        vec![ImportType::new(
            "host",
            "table",
            TableType::new(Type::FuncRef, 1, None)
        ),]
    );
    assert_eq!(
        module.imports().globals().collect::<Vec<_>>(),
        vec![ImportType::new(
            "host",
            "global",
            GlobalType::new(Type::I32, Mutability::Const)
        ),]
    );
    Ok(())
}

#[test]
fn exports() -> Result<(), String> {
    let store = Store::default();
    let wat = r#"(module
(func (export "func") nop)
(memory (export "memory") 1)
(table (export "table") 1 funcref)
(global (export "global") i32 (i32.const 0))
)"#;
    let module = Module::new(&store, wat).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        module.exports().collect::<Vec<_>>(),
        vec![
            ExportType::new(
                "func",
                ExternType::Function(FunctionType::new(vec![], vec![]))
            ),
            ExportType::new(
                "memory",
                ExternType::Memory(MemoryType::new(Pages(1), None, false))
            ),
            ExportType::new(
                "table",
                ExternType::Table(TableType::new(Type::FuncRef, 1, None))
            ),
            ExportType::new(
                "global",
                ExternType::Global(GlobalType::new(Type::I32, Mutability::Const))
            )
        ]
    );

    // Now we test the iterators
    assert_eq!(
        module.exports().functions().collect::<Vec<_>>(),
        vec![ExportType::new("func", FunctionType::new(vec![], vec![])),]
    );
    assert_eq!(
        module.exports().memories().collect::<Vec<_>>(),
        vec![ExportType::new(
            "memory",
            MemoryType::new(Pages(1), None, false)
        ),]
    );
    assert_eq!(
        module.exports().tables().collect::<Vec<_>>(),
        vec![ExportType::new(
            "table",
            TableType::new(Type::FuncRef, 1, None)
        ),]
    );
    assert_eq!(
        module.exports().globals().collect::<Vec<_>>(),
        vec![ExportType::new(
            "global",
            GlobalType::new(Type::I32, Mutability::Const)
        ),]
    );
    Ok(())
}

#[engine_test]
fn calling_host_functions_with_negative_values_works() -> Result<(), String> {
    let mut store = Store::default();
    let wat = r#"(module
(import "host" "host_func1" (func (param i64)))
(import "host" "host_func2" (func (param i32)))
(import "host" "host_func3" (func (param i64)))
(import "host" "host_func4" (func (param i32)))
(import "host" "host_func5" (func (param i32)))
(import "host" "host_func6" (func (param i32)))
(import "host" "host_func7" (func (param i32)))
(import "host" "host_func8" (func (param i32)))

(func (export "call_host_func1")
      (call 0 (i64.const -1)))
(func (export "call_host_func2")
      (call 1 (i32.const -1)))
(func (export "call_host_func3")
      (call 2 (i64.const -1)))
(func (export "call_host_func4")
      (call 3 (i32.const -1)))
(func (export "call_host_func5")
      (call 4 (i32.const -1)))
(func (export "call_host_func6")
      (call 5 (i32.const -1)))
(func (export "call_host_func7")
      (call 6 (i32.const -1)))
(func (export "call_host_func8")
      (call 7 (i32.const -1)))
)"#;
    let module = Module::new(&store, wat).map_err(|e| format!("{e:?}"))?;
    let imports = imports! {
        "host" => {
            "host_func1" => Function::new_typed(&mut store, |p: u64| {
                println!("host_func1: Found number {p}");
                assert_eq!(p, u64::MAX);
            }),
            "host_func2" => Function::new_typed(&mut store, |p: u32| {
                println!("host_func2: Found number {p}");
                assert_eq!(p, u32::MAX);
            }),
            "host_func3" => Function::new_typed(&mut store, |p: i64| {
                println!("host_func3: Found number {p}");
                assert_eq!(p, -1);
            }),
            "host_func4" => Function::new_typed(&mut store, |p: i32| {
                println!("host_func4: Found number {p}");
                assert_eq!(p, -1);
            }),
            "host_func5" => Function::new_typed(&mut store, |p: i16| {
                println!("host_func5: Found number {p}");
                assert_eq!(p, -1);
            }),
            "host_func6" => Function::new_typed(&mut store, |p: u16| {
                println!("host_func6: Found number {p}");
                assert_eq!(p, u16::MAX);
            }),
            "host_func7" => Function::new_typed(&mut store, |p: i8| {
                println!("host_func7: Found number {p}");
                assert_eq!(p, -1);
            }),
            "host_func8" => Function::new_typed(&mut store, |p: u8| {
                println!("host_func8: Found number {p}");
                assert_eq!(p, u8::MAX);
            }),
        }
    };
    let instance = Instance::new(&mut store, &module, &imports).map_err(|e| format!("{e:?}"))?;

    let f1: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func1")
        .map_err(|e| format!("{e:?}"))?;
    let f2: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func2")
        .map_err(|e| format!("{e:?}"))?;
    let f3: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func3")
        .map_err(|e| format!("{e:?}"))?;
    let f4: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func4")
        .map_err(|e| format!("{e:?}"))?;
    let f5: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func5")
        .map_err(|e| format!("{e:?}"))?;
    let f6: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func6")
        .map_err(|e| format!("{e:?}"))?;
    let f7: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func7")
        .map_err(|e| format!("{e:?}"))?;
    let f8: TypedFunction<(), ()> = instance
        .exports
        .get_typed_function(&store, "call_host_func8")
        .map_err(|e| format!("{e:?}"))?;

    f1.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f2.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f3.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f4.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f5.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f6.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f7.call(&mut store).map_err(|e| format!("{e:?}"))?;
    f8.call(&mut store).map_err(|e| format!("{e:?}"))?;

    Ok(())
}

#[engine_test]
#[allow(unused_attributes)]
#[cfg_attr(feature = "v8", ignore = "v8 does not support custom sections")]
fn module_custom_sections() -> Result<(), String> {
    let store = Store::default();
    let custom_section_wasm_bytes = include_bytes!("simple-name-section.wasm");
    let module = Module::new(&store, custom_section_wasm_bytes).map_err(|e| format!("{e:?}"))?;
    let sections = module.custom_sections("name");
    let sections_vec: Vec<Box<[u8]>> = sections.collect();
    assert_eq!(sections_vec.len(), 1);
    assert_eq!(
        sections_vec[0],
        vec![2, 2, 36, 105, 1, 0, 0, 0].into_boxed_slice()
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn module_from_file_non_utf8_path() -> Result<(), String> {
    let store = Store::default();
    let wasm_bytes = wat2wasm(b"(module)").map_err(|e| format!("{e:?}"))?;

    let dir = tempfile::tempdir().map_err(|e| format!("{e:?}"))?;
    let non_utf8_name = OsStr::from_bytes(b"module_\xff\xfe.wasm");
    let path = dir.path().join(non_utf8_name);

    // Some platforms and file systems do not support non-UTF-8 paths, so skip them.
    if std::fs::write(&path, &wasm_bytes).is_err() {
        return Ok(());
    }

    let module = Module::from_file(&store, &path).map_err(|e| format!("{e:?}"))?;
    let canonical = path.canonicalize().map_err(|e| format!("{e:?}"))?;
    assert_eq!(module.name(), Some(canonical.to_string_lossy().as_ref()),);
    Ok(())
}
