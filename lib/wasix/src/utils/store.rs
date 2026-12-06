use bincode::config;
use sha2::{Digest, Sha256};
use wasmer_types::Mutability;

const STORE_SNAPSHOT_MAGIC: &[u8; 8] = b"WXSSTORE";
const STORE_SNAPSHOT_VERSION_SPARSE: u8 = 2;
const STORE_SHAPE_DOMAIN_V2: &[u8] = b"wasix-store-snapshot-shape-v2\0";

/// Values of all store globals in the original, unversioned snapshot format.
///
/// Keep this single-field shape byte-compatible with the historical `StoreSnapshot` serde
/// representation. Snapshots can be journaled, so old dense bytes must remain readable.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct DenseStoreSnapshotV1 {
    globals: Vec<u128>,
}

/// A stable description of the complete store-global layout.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct StoreShapeV2 {
    global_count: u64,
    mutable_global_count: u64,
    descriptor_sha256: [u8; 32],
}

/// Version-two wire representation. Mutable values are ordered by their rank among all mutable
/// globals, while `shape` binds that rank to exact store indexes and WebAssembly value types.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct SparseStoreSnapshotV2 {
    shape: StoreShapeV2,
    mutable_globals: Vec<u128>,
}

/// A snapshot that captures the runtime state of every store-owned mutable global.
///
/// The sparse representation includes globals created for imports and globals appended by
/// side-module instantiation because it walks the store, rather than one instance's local-global
/// list. Dense V1 is retained only to decode already-persisted snapshots; new captures fail closed
/// on backends that do not expose exact raw WebAssembly values.
#[derive(Clone, Debug)]
enum StoreSnapshotRepr {
    DenseV1(DenseStoreSnapshotV1),
    SparseV2(SparseStoreSnapshotV2),
}

#[derive(Clone, Debug)]
pub struct StoreSnapshot {
    repr: StoreSnapshotRepr,
}

impl Default for StoreSnapshot {
    fn default() -> Self {
        Self {
            repr: StoreSnapshotRepr::DenseV1(DenseStoreSnapshotV1 {
                globals: Vec::new(),
            }),
        }
    }
}

impl StoreSnapshot {
    pub fn serialize(&self) -> Result<Vec<u8>, bincode::error::EncodeError> {
        match &self.repr {
            StoreSnapshotRepr::DenseV1(snapshot) => {
                bincode::serde::encode_to_vec(snapshot, config::legacy())
            }
            StoreSnapshotRepr::SparseV2(snapshot) => {
                let payload = bincode::serde::encode_to_vec(snapshot, config::legacy())?;
                let mut encoded =
                    Vec::with_capacity(STORE_SNAPSHOT_MAGIC.len() + 1 + payload.len());
                encoded.extend_from_slice(STORE_SNAPSHOT_MAGIC);
                encoded.push(STORE_SNAPSHOT_VERSION_SPARSE);
                encoded.extend_from_slice(&payload);
                Ok(encoded)
            }
        }
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, bincode::error::DecodeError> {
        if data.starts_with(STORE_SNAPSHOT_MAGIC) {
            let Some((&version, payload)) = data[STORE_SNAPSHOT_MAGIC.len()..].split_first() else {
                return Err(bincode::error::DecodeError::UnexpectedEnd { additional: 1 });
            };
            if version != STORE_SNAPSHOT_VERSION_SPARSE {
                return Err(bincode::error::DecodeError::Other(
                    "unsupported WASIX store snapshot version",
                ));
            }
            return bincode::serde::decode_from_slice(payload, config::legacy()).map(
                |(snapshot, _)| Self {
                    repr: StoreSnapshotRepr::SparseV2(snapshot),
                },
            );
        }

        // No magic means the historical single-Vec serde structure. This fallback is deliberately
        // permanent because stack snapshots may outlive the runtime that wrote them.
        bincode::serde::decode_from_slice(data, config::legacy()).map(|(snapshot, _)| Self {
            repr: StoreSnapshotRepr::DenseV1(snapshot),
        })
    }
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreSnapshotCaptureError {
    #[error("mutable reference global at store index {index} cannot be snapshotted as raw bits")]
    MutableReferenceGlobal { index: usize },
    #[error("the active backend cannot capture an exact store snapshot")]
    UnsupportedBackend,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreSnapshotRestoreError {
    #[error("dense store snapshot has {snapshot} globals, but destination has {store}")]
    DenseShapeMismatch { snapshot: usize, store: usize },
    #[error("sparse store snapshot mutable-value count does not match its shape")]
    SparseValueCountMismatch,
    #[error("sparse store snapshot shape does not match the destination store")]
    SparseShapeMismatch,
    #[error("the active backend cannot restore an exact sparse store snapshot")]
    UnsupportedBackend,
    #[error("reference global at store index {index} cannot be restored from raw bits")]
    ReferenceGlobal { index: usize },
}

#[cfg(any(feature = "sys", feature = "sys-minimal"))]
fn sparse_sys_store_shape(
    store: &wasmer::sys::store::StoreObjects,
) -> Result<StoreShapeV2, StoreSnapshotCaptureError> {
    let mut descriptor = Sha256::new();
    descriptor.update(STORE_SHAPE_DOMAIN_V2);
    // Buffer compact (type, mutability) descriptors so a large module does not make one digest
    // call per global. Sequence position is the store index, so explicit index bytes are redundant.
    let mut descriptor_buffer = [0_u8; 1024];
    let mut descriptor_buffer_len = 0_usize;
    let mut global_count = 0_u64;
    let mut mutable_global_count = 0_u64;

    for (index, global) in store.iter_globals().enumerate() {
        let global_type = *global.ty();
        if global_type.mutability == Mutability::Var && global_type.ty.is_ref() {
            return Err(StoreSnapshotCaptureError::MutableReferenceGlobal { index });
        }
        let index = u64::try_from(index).expect("store global index does not fit u64");
        debug_assert_eq!(index, global_count);
        descriptor_buffer[descriptor_buffer_len] = global_type.ty as u8;
        descriptor_buffer[descriptor_buffer_len + 1] = global_type.mutability as u8;
        descriptor_buffer_len += 2;
        if descriptor_buffer_len == descriptor_buffer.len() {
            descriptor.update(descriptor_buffer);
            descriptor_buffer_len = 0;
        }
        global_count += 1;
        if global_type.mutability == Mutability::Var {
            mutable_global_count += 1;
        }
    }

    descriptor.update(&descriptor_buffer[..descriptor_buffer_len]);
    descriptor.update(global_count.to_le_bytes());
    descriptor.update(mutable_global_count.to_le_bytes());
    Ok(StoreShapeV2 {
        global_count,
        mutable_global_count,
        descriptor_sha256: descriptor.finalize().into(),
    })
}

fn sparse_store_shape(
    objects: &wasmer::StoreObjects,
) -> Result<StoreShapeV2, StoreSnapshotCaptureError> {
    match objects {
        #[cfg(any(feature = "sys", feature = "sys-minimal"))]
        wasmer::StoreObjects::Sys(store) => sparse_sys_store_shape(store),
        #[allow(unreachable_patterns)]
        _ => Err(StoreSnapshotCaptureError::UnsupportedBackend),
    }
}

#[cfg(any(feature = "sys", feature = "sys-minimal"))]
fn capture_raw_mutable_globals(
    store: &wasmer::sys::store::StoreObjects,
    capacity: usize,
) -> Vec<u128> {
    let mut values = Vec::with_capacity(capacity);
    for global in store
        .iter_globals()
        .filter(|global| global.ty().mutability == Mutability::Var)
    {
        debug_assert!(!global.ty().ty.is_ref());
        // The complete store shape was validated before this second pass, so every mutable
        // global read here has a numeric/vector representation valid for raw bit capture.
        values.push(unsafe { global.vmglobal().as_ref().val.u128 });
    }
    values
}

pub fn capture_store_snapshot(
    store: &mut impl wasmer::AsStoreMut,
) -> Result<StoreSnapshot, StoreSnapshotCaptureError> {
    let objects = store.objects_mut();
    let shape = sparse_store_shape(objects)?;

    let mutable_capacity = usize::try_from(shape.mutable_global_count)
        .expect("mutable store-global count does not fit usize");
    let mutable_globals = match objects {
        #[cfg(any(feature = "sys", feature = "sys-minimal"))]
        wasmer::StoreObjects::Sys(store) => capture_raw_mutable_globals(store, mutable_capacity),
        #[allow(unreachable_patterns)]
        _ => return Err(StoreSnapshotCaptureError::UnsupportedBackend),
    };
    debug_assert_eq!(mutable_globals.len(), mutable_capacity);

    Ok(StoreSnapshot {
        repr: StoreSnapshotRepr::SparseV2(SparseStoreSnapshotV2 {
            shape,
            mutable_globals,
        }),
    })
}

#[cfg(any(feature = "sys", feature = "sys-minimal"))]
fn validate_dense_destination(
    store: &wasmer::sys::store::StoreObjects,
    snapshot_len: usize,
) -> Result<(), StoreSnapshotRestoreError> {
    let store_len = store.iter_globals().len();
    if snapshot_len != store_len {
        return Err(StoreSnapshotRestoreError::DenseShapeMismatch {
            snapshot: snapshot_len,
            store: store_len,
        });
    }
    if let Some((index, _)) = store
        .iter_globals()
        .enumerate()
        .find(|(_, global)| global.ty().ty.is_ref())
    {
        return Err(StoreSnapshotRestoreError::ReferenceGlobal { index });
    }
    Ok(())
}

#[cfg(any(feature = "sys", feature = "sys-minimal"))]
unsafe fn restore_dense_numeric_globals(store: &wasmer::sys::store::StoreObjects, values: &[u128]) {
    for (global, value) in store.iter_globals().zip(values.iter().copied()) {
        // SAFETY: the caller validated the complete destination shape, including the absence of
        // reference globals, before performing any write.
        unsafe { global.vmglobal().as_mut().val.u128 = value };
    }
}

#[cfg(any(feature = "sys", feature = "sys-minimal"))]
unsafe fn restore_sparse_numeric_globals(
    store: &wasmer::sys::store::StoreObjects,
    values: &[u128],
) {
    for (global, value) in store
        .iter_globals()
        .filter(|global| global.ty().mutability == Mutability::Var)
        .zip(values.iter().copied())
    {
        // SAFETY: the caller validated the exact descriptor hash, mutable count, and absence of
        // mutable reference globals before performing any write.
        unsafe { global.vmglobal().as_mut().val.u128 = value };
    }
}

pub fn restore_store_snapshot(
    store: &mut impl wasmer::AsStoreMut,
    snapshot: &StoreSnapshot,
) -> Result<(), StoreSnapshotRestoreError> {
    let objects = store.objects_mut();
    match &snapshot.repr {
        StoreSnapshotRepr::DenseV1(snapshot) => {
            match objects {
                #[cfg(any(feature = "sys", feature = "sys-minimal"))]
                wasmer::StoreObjects::Sys(store) => {
                    validate_dense_destination(store, snapshot.globals.len())?;
                    // SAFETY: validation above rejects all reference-bearing destinations and
                    // verifies the value count before the first raw write.
                    unsafe { restore_dense_numeric_globals(store, &snapshot.globals) };
                }
                #[allow(unreachable_patterns)]
                _ => return Err(StoreSnapshotRestoreError::UnsupportedBackend),
            }
            Ok(())
        }
        StoreSnapshotRepr::SparseV2(snapshot) => {
            if u64::try_from(snapshot.mutable_globals.len()).ok()
                != Some(snapshot.shape.mutable_global_count)
            {
                return Err(StoreSnapshotRestoreError::SparseValueCountMismatch);
            }
            let actual_shape = sparse_store_shape(objects).map_err(|err| match err {
                StoreSnapshotCaptureError::MutableReferenceGlobal { index } => {
                    StoreSnapshotRestoreError::ReferenceGlobal { index }
                }
                StoreSnapshotCaptureError::UnsupportedBackend => {
                    StoreSnapshotRestoreError::UnsupportedBackend
                }
            })?;
            if snapshot.shape != actual_shape {
                return Err(StoreSnapshotRestoreError::SparseShapeMismatch);
            }
            match objects {
                #[cfg(any(feature = "sys", feature = "sys-minimal"))]
                wasmer::StoreObjects::Sys(store) => {
                    // SAFETY: value count and exact destination shape were validated before the
                    // first write, including rejection of every mutable reference global.
                    unsafe { restore_sparse_numeric_globals(store, &snapshot.mutable_globals) };
                }
                #[allow(unreachable_patterns)]
                _ => return Err(StoreSnapshotRestoreError::UnsupportedBackend),
            }
            Ok(())
        }
    }
}

#[cfg(all(test, feature = "sys"))]
mod tests {
    use super::*;
    use wasmer::{Global, Instance, Module, Store, Value, imports};

    struct GlobalFixture {
        store: Store,
        imported: Global,
        main: Global,
        main_constant: Global,
        side: Global,
    }

    impl GlobalFixture {
        fn new(imported: i32, main: i64, side: f64, extra_side_global: bool) -> Self {
            let mut store = Store::default();
            let imported_global = Global::new_mut(&mut store, Value::I32(imported));
            let main_module = Module::new(
                &store,
                r#"
                    (module
                        (import "env" "imported" (global $imported (mut i32)))
                        (global (export "main") (mut i64) (i64.const 0))
                        (global (export "main_constant") i32 (i32.const 77)))
                "#,
            )
            .unwrap();
            let main_instance = Instance::new(
                &mut store,
                &main_module,
                &imports! {
                    "env" => { "imported" => imported_global.clone() }
                },
            )
            .unwrap();
            let main_global = main_instance.exports.get_global("main").unwrap().clone();
            let main_constant = main_instance
                .exports
                .get_global("main_constant")
                .unwrap()
                .clone();
            main_global.set(&mut store, Value::I64(main)).unwrap();

            let side_wat = if extra_side_global {
                r#"
                    (module
                        (global (export "side") (mut f64) (f64.const 0))
                        (global (mut i32) (i32.const 1)))
                "#
            } else {
                r#"
                    (module
                        (global (export "side") (mut f64) (f64.const 0)))
                "#
            };
            let side_module = Module::new(&store, side_wat).unwrap();
            let side_instance = Instance::new(&mut store, &side_module, &imports! {}).unwrap();
            let side_global = side_instance.exports.get_global("side").unwrap().clone();
            side_global.set(&mut store, Value::F64(side)).unwrap();

            Self {
                store,
                imported: imported_global,
                main: main_global,
                main_constant,
                side: side_global,
            }
        }

        fn values(&mut self) -> (Value, Value, Value, Value) {
            (
                self.imported.get(&mut self.store),
                self.main.get(&mut self.store),
                self.main_constant.get(&mut self.store),
                self.side.get(&mut self.store),
            )
        }
    }

    #[test]
    fn sparse_snapshot_restores_imported_main_and_side_module_globals_to_fresh_store() {
        let mut source = GlobalFixture::new(11, 22, 33.5, false);
        let snapshot = capture_store_snapshot(&mut source.store).unwrap();
        let StoreSnapshotRepr::SparseV2(sparse) = &snapshot.repr else {
            panic!("sys snapshots must use the sparse V2 representation");
        };
        assert_eq!(sparse.shape.mutable_global_count, 3);
        assert_eq!(sparse.mutable_globals.len(), 3);
        assert_eq!(
            sparse.mutable_globals.capacity() * std::mem::size_of::<u128>(),
            48
        );

        let encoded = snapshot.serialize().unwrap();
        assert!(encoded.starts_with(STORE_SNAPSHOT_MAGIC));
        assert_eq!(
            encoded[STORE_SNAPSHOT_MAGIC.len()],
            STORE_SNAPSHOT_VERSION_SPARSE
        );
        let decoded = StoreSnapshot::deserialize(&encoded).unwrap();

        // A distinct Store and fresh instances model EXEC_BACKEND creation. The store-global
        // order is the same, but every allocation and initial mutable value is different.
        let mut destination = GlobalFixture::new(101, 202, 303.5, false);
        restore_store_snapshot(&mut destination.store, &decoded).unwrap();
        assert_eq!(
            destination.values(),
            (
                Value::I32(11),
                Value::I64(22),
                Value::I32(77),
                Value::F64(33.5)
            )
        );
    }

    #[test]
    fn sparse_snapshot_rejects_shape_mismatch_before_changing_any_global() {
        let mut source = GlobalFixture::new(11, 22, 33.5, false);
        let snapshot = capture_store_snapshot(&mut source.store).unwrap();
        let mut destination = GlobalFixture::new(101, 202, 303.5, true);
        let before = destination.values();

        assert_eq!(
            restore_store_snapshot(&mut destination.store, &snapshot),
            Err(StoreSnapshotRestoreError::SparseShapeMismatch)
        );
        assert_eq!(destination.values(), before);
    }

    #[test]
    fn const_heavy_store_allocation_scales_with_mutable_globals_only() {
        let mut store = Store::default();
        for value in 0..10_907_i32 {
            let _ = Global::new(&mut store, Value::I32(value));
        }
        for value in 0..4_i32 {
            let _ = Global::new_mut(&mut store, Value::I32(value));
        }

        let snapshot = capture_store_snapshot(&mut store).unwrap();
        let StoreSnapshotRepr::SparseV2(sparse) = &snapshot.repr else {
            panic!("sys snapshots must use the sparse V2 representation");
        };
        assert_eq!(sparse.shape.global_count, 10_911);
        assert_eq!(sparse.shape.mutable_global_count, 4);
        assert_eq!(sparse.mutable_globals.len(), 4);
        assert_eq!(
            sparse.mutable_globals.capacity() * std::mem::size_of::<u128>(),
            64
        );
        assert_eq!(snapshot.serialize().unwrap().len(), 129);
        assert_eq!(10_911 * std::mem::size_of::<u128>(), 174_576);
    }

    #[test]
    fn persisted_unversioned_dense_snapshot_still_decodes_and_restores() {
        let legacy = DenseStoreSnapshotV1 {
            globals: vec![11_u128, 22_u128, 77_u128, 33.5_f64.to_bits().into()],
        };
        let persisted_bytes = bincode::serde::encode_to_vec(&legacy, config::legacy()).unwrap();
        assert!(!persisted_bytes.starts_with(STORE_SNAPSHOT_MAGIC));

        let decoded = StoreSnapshot::deserialize(&persisted_bytes).unwrap();
        assert!(matches!(decoded.repr, StoreSnapshotRepr::DenseV1(_)));
        // A decode/encode cycle does not silently migrate or invalidate journal bytes.
        assert_eq!(decoded.serialize().unwrap(), persisted_bytes);

        let mut destination = GlobalFixture::new(101, 202, 303.5, false);
        restore_store_snapshot(&mut destination.store, &decoded).unwrap();
        assert_eq!(
            destination.values(),
            (
                Value::I32(11),
                Value::I64(22),
                Value::I32(77),
                Value::F64(33.5)
            )
        );
    }

    #[test]
    fn capture_rejects_mutable_reference_global_before_raw_read() {
        let mut store = Store::default();
        let _numeric = Global::new_mut(&mut store, Value::I32(7));
        let _reference = Global::new_mut(&mut store, Value::ExternRef(None));

        assert!(matches!(
            capture_store_snapshot(&mut store),
            Err(StoreSnapshotCaptureError::MutableReferenceGlobal { index: 1 })
        ));
    }

    #[test]
    fn dense_restore_rejects_reference_shape_before_any_write() {
        let mut store = Store::default();
        let numeric = Global::new_mut(&mut store, Value::I32(7));
        let _reference = Global::new_mut(&mut store, Value::ExternRef(None));
        let snapshot = StoreSnapshot {
            repr: StoreSnapshotRepr::DenseV1(DenseStoreSnapshotV1 {
                globals: vec![99, 0],
            }),
        };

        assert_eq!(
            restore_store_snapshot(&mut store, &snapshot),
            Err(StoreSnapshotRestoreError::ReferenceGlobal { index: 1 })
        );
        assert_eq!(numeric.get(&mut store), Value::I32(7));
    }
}
