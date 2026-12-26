# Transactional configuration mutations across two seams

Configuration mutations stay split across two seams: `pingap-config` owns lock serialization, per-item delta persistence, revision CAS (`Txn`), **Credential Checksum** unmasking, and full-config snapshots via `ConfigManager::begin_write`, while `src/plugin/config_mutation.rs` (`ConfigMutator`) combines channel-bound `admin` plugin guards, candidate validation, and runtime sync without introducing a single-adapter validator callback trait inside `pingap-config`.

In `ConfigMode::MultiByItem`, writes compute a structural delta against the stored document so untouched items are never rewritten or added to history, and etcd commits assert `mod_revision` / `create_revision` across changed and conditioned keys in one `Txn` (falling back to a distributed `StorageLock` when the operation count exceeds the single-transaction limit).

Incremental edits (`upsert`, `delete`, and `batch`, in both `dry_run` and live commits) validate through `check_change` so operators can repair already-broken configurations item by item, whereas full replacements and wizards require `validate_stored`; `trigger_hot_reload` runs immediately only after offline backup restores so routine saves continue to honor `--autoreload` and `--autorestart`.
