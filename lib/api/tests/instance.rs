use macro_wasmer_engine_test::engine_test;
#[cfg(feature = "js")]
use wasm_bindgen_test::*;

use wasmer::*;

#[engine_test]
fn exports_work_after_multiple_instances_have_been_freed() -> Result<(), String> {
    let mut store = Store::default();
    let module = Module::new(
        &store,
        "
(module
  (type $sum_t (func (param i32 i32) (result i32)))
  (func $sum_f (type $sum_t) (param $x i32) (param $y i32) (result i32)
    local.get $x
    local.get $y
    i32.add)
  (export \"sum\" (func $sum_f)))
",
    )
    .map_err(|e| format!("{e:?}"))?;

    let imports = Imports::new();
    let instance = Instance::new(&mut store, &module, &imports).map_err(|e| format!("{e:?}"))?;
    let instance2 = instance.clone();
    let instance3 = instance.clone();

    // The function is cloned to “break” the connection with `instance`.
    let sum = instance
        .exports
        .get_function("sum")
        .map_err(|e| format!("{e:?}"))?
        .clone();

    drop(instance);
    drop(instance2);
    drop(instance3);

    // All instances have been dropped, but `sum` continues to work!
    assert_eq!(
        sum.call(&mut store, &[Value::I32(1), Value::I32(2)])
            .map_err(|e| format!("{e:?}"))?
            .into_vec(),
        vec![Value::I32(3)],
    );

    Ok(())
}

#[cfg(feature = "sys")]
#[test]
fn selectively_materialized_exports_remain_available_by_module_identity() {
    let mut store = Store::default();
    let module = Module::new(
        &store,
        r#"
(module
  (func $initialize
    i32.const 7
    global.set $state)
  (start $initialize)
  (func $answer (result i32)
    i32.const 42)
  (global $state (mut i32) (i32.const 0))
  (memory 1)
  (export "first" (func $answer))
  (export "second" (func $answer))
  (export "state" (global $state))
  (export "memory" (memory 0)))
"#,
    )
    .unwrap();

    // The ordinary API remains eager and keeps its established surface.
    let eager = Instance::new(&mut store, &module, &Imports::new()).unwrap();
    assert_eq!(eager.exports.len(), 4);

    let deferred =
        Instance::new_with_export_names(&mut store, &module, &Imports::new(), &["first"]).unwrap();
    assert_eq!(deferred.exports.len(), 1);
    assert!(deferred.exports.get_extern("second").is_none());

    let first = deferred.exports.get_function("first").unwrap().clone();
    let Extern::Function(second) = deferred.lookup_export(&mut store, "second").unwrap() else {
        panic!("second must be a function")
    };
    assert_eq!(first, second, "function aliases must share VM identity");
    assert_eq!(second.call(&mut store, &[]).unwrap()[0], Value::I32(42));

    // A clone reaches exports that were never part of the initial materialized
    // set, and Wasm start execution was not bypassed by selective export setup.
    let cloned = deferred.clone();
    let Extern::Global(state) = cloned.lookup_export(&mut store, "state").unwrap() else {
        panic!("state must be a global")
    };
    assert_eq!(state.get(&mut store), Value::I32(7));
    assert!(cloned.lookup_export(&mut store, "memory").is_some());
    assert!(cloned.lookup_export(&mut store, "does-not-exist").is_none());

    // Deferred lookups stay in the compact identity cache rather than growing
    // the public string-keyed export map on every Instance clone.
    assert_eq!(deferred.exports.len(), 1);
}

#[engine_test]
fn passive_data_drop_is_local_to_each_instance() -> Result<(), String> {
    let mut store = Store::default();
    let module = Module::new(
        &store,
        r#"
(module
  (memory (export "memory") 1)
  (data $payload "shared")
  (func (export "init") (param $dst i32) (param $src i32) (param $len i32)
    local.get $dst
    local.get $src
    local.get $len
    memory.init $payload)
  (func (export "drop")
    data.drop $payload))
"#,
    )
    .unwrap();

    let first = Instance::new(&mut store, &module, &Imports::new()).unwrap();
    let second = Instance::new(&mut store, &module, &Imports::new()).unwrap();
    let third = Instance::new(&mut store, &module, &Imports::new()).unwrap();
    let first_init: TypedFunction<(i32, i32, i32), ()> =
        first.exports.get_typed_function(&store, "init").unwrap();
    let first_drop: TypedFunction<(), ()> =
        first.exports.get_typed_function(&store, "drop").unwrap();
    let second_init: TypedFunction<(i32, i32, i32), ()> =
        second.exports.get_typed_function(&store, "init").unwrap();
    let second_memory = second.exports.get_memory("memory").unwrap().clone();
    let third_init: TypedFunction<(i32, i32, i32), ()> =
        third.exports.get_typed_function(&store, "init").unwrap();
    let third_memory = third.exports.get_memory("memory").unwrap().clone();

    first_init.call(&mut store, 0, 0, 6).unwrap();
    first_drop.call(&mut store).unwrap();
    first_drop.call(&mut store).unwrap();

    // A dropped segment has length zero. Its empty range remains valid while
    // a non-empty read traps, including after repeated `data.drop`s.
    first_init.call(&mut store, 65_536, 0, 0).unwrap();
    first_init
        .call(&mut store, 16, 0, 1)
        .expect_err("memory.init after data.drop must trap");

    // Dropping one instance must not mutate the bytes shared by its module or
    // the independent dropped-segment state of another instance.
    second_init.call(&mut store, 16, 0, 6).unwrap();
    let mut second_bytes = [0_u8; 6];
    second_memory
        .view(&store)
        .read(16, &mut second_bytes)
        .unwrap();
    assert_eq!(&second_bytes, b"shared");

    // Surviving instances own the shared module bytes. They remain usable after
    // both the original `Module` handle and the instance that dropped its
    // segment have gone away.
    drop(first_init);
    drop(first_drop);
    drop(first);
    drop(module);
    third_init.call(&mut store, 24, 0, 6).unwrap();
    let mut third_bytes = [0_u8; 6];
    third_memory
        .view(&store)
        .read(24, &mut third_bytes)
        .unwrap();
    assert_eq!(&third_bytes, b"shared");

    Ok(())
}

#[engine_test]
fn passive_data_memory_init_preserves_contents_and_bounds() -> Result<(), String> {
    let mut store = Store::default();
    let module = Module::new(
        &store,
        r#"
(module
  (memory (export "memory") 1)
  (data $payload "shared")
  (func (export "init") (param $dst i32) (param $src i32) (param $len i32)
    local.get $dst
    local.get $src
    local.get $len
    memory.init $payload)
  (func (export "drop")
    data.drop $payload))
"#,
    )
    .unwrap();

    let instance = Instance::new(&mut store, &module, &Imports::new()).unwrap();
    let init: TypedFunction<(i32, i32, i32), ()> =
        instance.exports.get_typed_function(&store, "init").unwrap();
    let drop_data: TypedFunction<(), ()> =
        instance.exports.get_typed_function(&store, "drop").unwrap();
    let memory = instance.exports.get_memory("memory").unwrap().clone();

    init.call(&mut store, 8, 0, 6).unwrap();
    init.call(&mut store, 24, 1, 4).unwrap();
    let mut complete = [0_u8; 6];
    let mut partial = [0_u8; 4];
    memory.view(&store).read(8, &mut complete).unwrap();
    memory.view(&store).read(24, &mut partial).unwrap();
    assert_eq!(&complete, b"shared");
    assert_eq!(&partial, b"hare");

    // Empty ranges at the exact source/destination ends are valid.
    init.call(&mut store, 65_536, 6, 0).unwrap();
    init.call(&mut store, 0, 6, 0).unwrap();

    // Source and destination ranges retain the WebAssembly bounds behavior.
    init.call(&mut store, 0, 7, 0)
        .expect_err("an empty source range beyond the segment must trap");
    init.call(&mut store, 0, 5, 2)
        .expect_err("a non-empty source range beyond the segment must trap");
    init.call(&mut store, 65_537, 0, 0)
        .expect_err("an empty destination range beyond memory must trap");
    init.call(&mut store, 65_535, 0, 2)
        .expect_err("a non-empty destination range beyond memory must trap");

    drop_data.call(&mut store).unwrap();

    // A dropped segment behaves as an empty slice: its only valid source range
    // is (0, 0), while destination bounds are still checked normally.
    init.call(&mut store, 65_536, 0, 0).unwrap();
    init.call(&mut store, 0, 1, 0)
        .expect_err("an offset beyond a dropped segment must trap");
    init.call(&mut store, 0, 0, 1)
        .expect_err("a non-empty read from a dropped segment must trap");

    Ok(())
}

#[engine_test]
fn unit_native_function_env() -> Result<(), String> {
    let mut store = Store::default();

    #[derive(Clone, Debug)]
    struct Env {
        multiplier: u32,
    }

    fn imported_fn(env: FunctionEnvMut<Env>, args: &[Value]) -> Result<Vec<Value>, RuntimeError> {
        let value = env.data().multiplier * args[0].unwrap_i32() as u32;
        Ok(vec![Value::I32(value as _)])
    }

    // We create the environment
    let env = Env { multiplier: 3 };
    // We move the environment to the store, so it can be used by the `Function`
    let env = FunctionEnv::new(&mut store, env);

    let imported_signature = FunctionType::new(vec![Type::I32], vec![Type::I32]);
    let imported = Function::new_with_env(&mut store, &env, imported_signature, imported_fn);

    let expected = vec![Value::I32(12)].into_boxed_slice();
    let result = imported
        .call(&mut store, &[Value::I32(4)])
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(result, expected);

    Ok(())
}
