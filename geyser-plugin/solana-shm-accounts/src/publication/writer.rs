//! Single-writer immutable generation publisher for `lsb-shm-v2.0` (§2.1.6, §2.1.7, §4.1).

#[cfg(any(test, feature = "producer"))]
use std::fs;
#[cfg(any(test, feature = "producer"))]
use std::io::Write;
#[cfg(any(test, feature = "producer"))]
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "producer"))]
use std::sync::{Arc, Mutex};

use crate::publication::codec::ValidatedPage;
#[cfg(any(test, feature = "producer"))]
use crate::publication::codec::{
    VerifiedParentBinding, VerifiedPublication, compute_manifest_digest,
};
#[cfg(any(test, feature = "producer"))]
use crate::publication::control::{
    ControlRegionWriter, ControlSnapshot, PinServer, PublishRegistryState, RetainedGeneration,
    create_new_private_file, ensure_private_dir, format_coverage_dir_name,
    format_generation_file_name, format_source_dir_name,
};
#[cfg(any(test, feature = "producer"))]
use crate::publication::error::{Invalidation, PublicationError};
use crate::publication::identity::PublicationIdentity;
#[cfg(any(test, feature = "producer"))]
use crate::publication::identity::{ManifestEntry, SourceRecord};
#[cfg(any(test, feature = "producer"))]
use crate::publication::layout::{CompletionKind, ControlState, Limits, MANIFEST_ROLES_MASK};

/// Verified, immutable generation bytes ready for single-shot publication.
///
/// Intentionally does NOT implement `Clone` or `Copy`: `PublicationWriter::publish`
/// consumes ownership to enforce single-use generation publication. All fields are private;
/// instances can only be obtained via `PublicationWriter::verify_and_prepare` behind the
/// non-default `producer` feature (or `#[cfg(test)]`).
#[derive(Debug)]
pub struct PreparedGeneration {
    bytes: Vec<u8>,
    validated: ValidatedPage,
}

impl PreparedGeneration {
    #[must_use]
    pub const fn identity(&self) -> &PublicationIdentity {
        self.validated.identity()
    }

    #[must_use]
    pub const fn validated(&self) -> &ValidatedPage {
        &self.validated
    }

    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.validated.file_len()
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Extracts an unforgeable [`VerifiedParentBinding`] for binding direct `Descendant`
    /// children to this prepared generation's bank and canonical account set (N1-01).
    #[cfg(any(test, feature = "producer"))]
    pub fn parent_binding(&self) -> Result<VerifiedParentBinding, PublicationError> {
        self.validated.parent_binding()
    }
}

/// Configuration for creating a [`PublicationWriter`] for one coverage epoch.
///
/// Only available behind the non-default `producer` feature (or `#[cfg(test)]`).
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone)]
pub struct PublicationWriterConfig {
    pub data_root: PathBuf,
    pub socket_path: PathBuf,
    pub source: SourceRecord,
    pub limits: Limits,
    pub coverage_epoch: u64,
    pub manifest: Vec<ManifestEntry>,
    pub consumer_uid: u32,
    pub initial_heartbeat_mono_ns: u64,
}

/// Authoritative single writer for one `(source_uuid, coverage_epoch)` publication stream.
///
/// Only available behind the non-default `producer` feature (or `#[cfg(test)]`).
/// Accepts only privately constructed [`VerifiedPublication`] and [`PreparedGeneration`] values.
#[cfg(any(test, feature = "producer"))]
pub struct PublicationWriter {
    coverage_dir: PathBuf,
    socket_path: PathBuf,
    control: ControlRegionWriter,
    registry: Arc<Mutex<PublishRegistryState>>,
    pin_server: Option<PinServer>,
}

#[cfg(any(test, feature = "producer"))]
impl PublicationWriter {
    /// Creates the per-source/per-epoch directory, `control.shm`, and local Pin socket server.
    pub fn create(config: PublicationWriterConfig) -> Result<Self, PublicationError> {
        config.limits.validate()?;
        if config.coverage_epoch == 0 {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage_epoch must be >= 1",
            });
        }
        if config.manifest.is_empty()
            || (config.manifest.len() as u64) > config.limits.manifest_keys
        {
            return Err(PublicationError::InvalidLength {
                section: "manifest_keys",
                expected: config.limits.manifest_keys,
                actual: config.manifest.len() as u64,
            });
        }
        for (i, entry) in config.manifest.iter().enumerate() {
            if entry.roles == 0 || (entry.roles & !MANIFEST_ROLES_MASK) != 0 {
                return Err(PublicationError::UnknownFlags {
                    section: "manifest_roles",
                    flags: entry.roles,
                });
            }
            if entry.max_data_len > config.limits.account_data_bytes {
                return Err(PublicationError::InvalidLength {
                    section: "manifest_max_data_len",
                    expected: config.limits.account_data_bytes,
                    actual: entry.max_data_len,
                });
            }
            if i > 0 {
                if config.manifest[i - 1].key == entry.key {
                    return Err(PublicationError::DuplicateKey { key: entry.key });
                }
                if config.manifest[i - 1].key > entry.key {
                    return Err(PublicationError::UnsortedKeys { index: i });
                }
            }
        }

        let manifest_digest = compute_manifest_digest(&config.manifest)?;
        let keys: Vec<[u8; 32]> = config.manifest.iter().map(|m| m.key).collect();

        ensure_private_dir(&config.data_root)?;
        let source_dir = config.data_root.join(format_source_dir_name(&config.source.source_uuid));
        ensure_private_dir(&source_dir)?;
        let coverage_dir = source_dir.join(format_coverage_dir_name(config.coverage_epoch));
        ensure_private_dir(&coverage_dir)?;

        let control_path = coverage_dir.join("control.shm");
        let control = ControlRegionWriter::create_new(
            &control_path,
            config.source.source_uuid,
            config.source.os_boot_id,
            config.coverage_epoch,
            manifest_digest,
            &keys,
            config.initial_heartbeat_mono_ns,
        )?;

        let registry = Arc::new(Mutex::new(PublishRegistryState::new(
            config.source,
            config.limits,
            config.coverage_epoch,
        )));
        let pin_server = PinServer::start(
            config.socket_path.clone(),
            config.consumer_uid,
            Arc::clone(&registry),
        )?;

        Ok(Self {
            coverage_dir,
            socket_path: config.socket_path,
            control,
            registry,
            pin_server: Some(pin_server),
        })
    }

    /// Consumes a privately constructed [`VerifiedPublication`] and returns a non-`Clone`
    /// [`PreparedGeneration`] ready for single-shot SHM publication (P1-14 / §4.1).
    ///
    /// Performs no filesystem or socket I/O and accepts no caller-supplied `complete` flag or
    /// unverified evidence fields.
    pub fn verify_and_prepare(
        verified: VerifiedPublication,
    ) -> Result<PreparedGeneration, PublicationError> {
        let (bytes, validated) = verified.into_parts();
        Ok(PreparedGeneration { bytes, validated })
    }

    /// Publishes a [`PreparedGeneration`] as an immutable `gen-<20d>.shm` file, registers it
    /// in the pin registry, and publishes the 64-bit generation handle with `Release` ordering (§2.1.7).
    ///
    /// Fails closed on any retention limit violation: invalidates the control region first and
    /// never overwrites, truncates, or reuses an existing generation file.
    pub fn publish(
        &self,
        prepared: PreparedGeneration,
    ) -> Result<PublicationIdentity, PublicationError> {
        let identity = *prepared.identity();
        let file_len = prepared.file_len();
        let gen_num = identity.generation;
        let is_bootstrap = prepared.validated.completion().kind == CompletionKind::BootstrapRoot;

        // Validate prepared metadata matches this writer's source/coverage/manifest.
        if identity.source_uuid != self.control.source_uuid()
            || prepared.validated.source().os_boot_id != self.control.os_boot_id()
        {
            return Err(PublicationError::SourceMismatch);
        }
        if identity.coverage_epoch != self.control.coverage_epoch() {
            return Err(PublicationError::EpochMismatch {
                expected: self.control.coverage_epoch(),
                actual: identity.coverage_epoch,
            });
        }
        if prepared.validated.coverage().manifest_digest != self.control.manifest_digest() {
            return Err(PublicationError::ManifestMismatch);
        }

        // Pre-flight check & reservation check under the publish/pin lock.
        let gen_path = self.generation_path(gen_num);
        {
            let mut guard = self.registry.lock().map_err(|_| {
                PublicationError::SourceUnhealthy { reason: "publish registry mutex poisoned" }
            })?;

            self.check_publish_preconditions(&guard, &prepared, is_bootstrap)?;

            let max_file_bytes = guard.limits.publication_file_bytes;
            if file_len > max_file_bytes {
                return Err(self.fail_closed_resource_limit(
                    &mut guard,
                    "publication_file_bytes",
                    file_len,
                    max_file_bytes,
                ));
            }

            // Reclaim any old unpinned generations before checking retention budgets.
            guard.reclaim_unpinned_old();

            let next_count = (guard.retained.len() as u64)
                .checked_add(1)
                .ok_or(PublicationError::ArithmeticOverflow { context: "retained_publications" })?;
            let max_retained_pubs = guard.limits.retained_publications;
            if next_count > max_retained_pubs {
                return Err(self.fail_closed_resource_limit(
                    &mut guard,
                    "retained_publications",
                    next_count,
                    max_retained_pubs,
                ));
            }

            let next_bytes = guard
                .retained_shm_bytes
                .checked_add(file_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "retained_shm_bytes" })?;
            let max_retained_bytes = guard.limits.retained_shm_bytes;
            if next_bytes > max_retained_bytes {
                return Err(self.fail_closed_resource_limit(
                    &mut guard,
                    "retained_shm_bytes",
                    next_bytes,
                    max_retained_bytes,
                ));
            }
        }

        // Write the full immutable generation file outside the publish lock using create-new.
        // Drop the writable File handle completely before publishing the generation descriptor.
        {
            let (mut file, _file_id) = create_new_private_file(&gen_path, file_len)?;
            if let Err(err) = file.write_all(&prepared.bytes).and_then(|()| file.flush()) {
                drop(file);
                let _ = fs::remove_file(&gen_path);
                let _ = self.invalidate(Invalidation::IoFailure);
                return Err(PublicationError::Io(err));
            }
        }

        // Re-check epoch, revocation, fatal state, and parent proof under the publish lock,
        // install the immutable PinDescriptor, and Release-store the 64-bit generation handle.
        let mut guard = self.registry.lock().map_err(|_| {
            let _ = fs::remove_file(&gen_path);
            PublicationError::SourceUnhealthy { reason: "publish registry mutex poisoned" }
        })?;

        if let Err(err) = self.check_publish_preconditions(&guard, &prepared, is_bootstrap) {
            let _ = fs::remove_file(&gen_path);
            return Err(err);
        }

        guard.reclaim_unpinned_old();
        let next_count = (guard.retained.len() as u64).saturating_add(1);
        let next_bytes = guard.retained_shm_bytes.saturating_add(file_len);
        let max_retained_pubs = guard.limits.retained_publications;
        let max_retained_bytes = guard.limits.retained_shm_bytes;
        if next_count > max_retained_pubs {
            let _ = fs::remove_file(&gen_path);
            return Err(self.fail_closed_resource_limit(
                &mut guard,
                "retained_publications",
                next_count,
                max_retained_pubs,
            ));
        }
        if next_bytes > max_retained_bytes {
            let _ = fs::remove_file(&gen_path);
            return Err(self.fail_closed_resource_limit(
                &mut guard,
                "retained_shm_bytes",
                next_bytes,
                max_retained_bytes,
            ));
        }

        guard.retained.insert(
            gen_num,
            RetainedGeneration {
                file_len,
                publication_id: identity.publication_id,
                path: gen_path,
                pin_count: 0,
            },
        );
        guard.retained_shm_bytes = next_bytes;
        guard.latest_generation = gen_num;
        guard.last_publication_id = Some(identity.publication_id);

        // Linearization point (§2.1.7): Release-store latest_generation after page + descriptor are installed.
        // For BootstrapRoot, transition CatchingUp -> Ready with Release immediately after storing head.
        self.control.publish_generation(gen_num, is_bootstrap);
        Ok(identity)
    }

    /// Invalidates this writer's coverage epoch in strict §2.2.5 order.
    pub fn invalidate(&self, reason: Invalidation) -> Result<(), PublicationError> {
        let mut guard = self.registry.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "publish registry mutex poisoned",
        })?;
        guard.revoked = true;
        if guard.fatal_reason.is_none() {
            guard.fatal_reason = Some(reason);
        }
        let _ = self.control.invalidate(reason);
        Ok(())
    }

    /// Updates the control region `CLOCK_MONOTONIC` heartbeat (`Release`).
    pub fn update_heartbeat(&self, mono_ns: u64) {
        self.control.update_heartbeat(mono_ns);
    }

    /// Updates a tracked key's observed ingress sequence and callback high-water marks (`Release`).
    pub fn update_watermark(
        &self,
        key: &[u8; 32],
        ingress_seq: u64,
        callback_slot: u64,
    ) -> Result<(), PublicationError> {
        self.control.update_watermark(key, ingress_seq, callback_slot)
    }

    /// Stops the Pin socket server without deleting already-written generation files.
    pub fn stop_pin_server(&mut self) {
        if let Some(mut srv) = self.pin_server.take() {
            srv.stop();
        }
    }

    /// Reads an `Acquire` snapshot of the control region.
    #[must_use]
    pub fn control_snapshot(&self) -> ControlSnapshot {
        self.control.read_snapshot()
    }

    #[must_use]
    pub fn control_path(&self) -> &Path {
        self.control.path()
    }

    #[must_use]
    pub fn coverage_dir(&self) -> &Path {
        &self.coverage_dir
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[must_use]
    pub fn generation_path(&self, generation: u64) -> PathBuf {
        self.coverage_dir.join(format_generation_file_name(generation))
    }

    /// Returns the number of currently retained generation files (diagnostic helper).
    pub fn retained_generation_count(&self) -> Result<usize, PublicationError> {
        let guard = self.registry.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "publish registry mutex poisoned",
        })?;
        Ok(guard.retained.len())
    }

    /// Returns the current active pin count for `generation` (diagnostic helper).
    pub fn pin_count_for(&self, generation: u64) -> Result<usize, PublicationError> {
        let guard = self.registry.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "publish registry mutex poisoned",
        })?;
        Ok(guard.retained.get(&generation).map_or(0, |desc| desc.pin_count))
    }

    /// Closes a single active reader session on the server side without invalidating the
    /// coverage epoch or disturbing other connected readers (test helper for P1-09).
    #[cfg(any(test, feature = "test-util"))]
    pub fn close_reader_session_for_test(&self, session_id: u64) -> Result<bool, PublicationError> {
        let mut guard = self.registry.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "publish registry mutex poisoned",
        })?;
        if let Some(stream) = guard.session_streams.remove(&session_id) {
            guard.closed_sessions.insert(session_id);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            drop(stream);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Returns sorted currently connected reader session IDs (test helper for P1-09).
    #[cfg(any(test, feature = "test-util"))]
    pub fn active_reader_session_ids_for_test(&self) -> Result<Vec<u64>, PublicationError> {
        let guard = self.registry.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "publish registry mutex poisoned",
        })?;
        let mut ids: Vec<u64> = guard.session_streams.keys().copied().collect();
        ids.sort_unstable();
        Ok(ids)
    }

    fn check_publish_preconditions(
        &self,
        guard: &PublishRegistryState,
        prepared: &PreparedGeneration,
        is_bootstrap: bool,
    ) -> Result<(), PublicationError> {
        let snap = self.control.read_snapshot();
        if guard.revoked || snap.state == Some(ControlState::Invalid) || snap.fatal_code != 0 {
            let reason = guard
                .fatal_reason
                .or_else(|| Invalidation::from_code(snap.fatal_code))
                .unwrap_or(Invalidation::SourceChanged);
            return Err(PublicationError::Revoked {
                reason,
                revocation_epoch: snap.revocation_epoch,
            });
        }
        if prepared.validated.publication().revocation_epoch != snap.revocation_epoch {
            return Err(PublicationError::Revoked {
                reason: Invalidation::SourceChanged,
                revocation_epoch: snap.revocation_epoch,
            });
        }

        let expected_gen = guard
            .latest_generation
            .checked_add(1)
            .ok_or(PublicationError::ArithmeticOverflow { context: "next_generation" })?;
        if prepared.identity().generation != expected_gen {
            return Err(PublicationError::GenerationMismatch {
                expected: expected_gen,
                actual: prepared.identity().generation,
            });
        }

        if is_bootstrap {
            if snap.state != Some(ControlState::CatchingUp) || guard.latest_generation != 0 {
                return Err(PublicationError::NotReady { state: snap.state_raw });
            }
        } else {
            if snap.state != Some(ControlState::Ready) {
                return Err(PublicationError::NotReady { state: snap.state_raw });
            }
            let Some(expected_parent) = guard.last_publication_id else {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "Descendant published without prior parent publication",
                });
            };
            if prepared.validated.completion().parent_publication_id != expected_parent {
                return Err(PublicationError::PublicationIdMismatch);
            }
        }
        Ok(())
    }

    fn fail_closed_resource_limit(
        &self,
        guard: &mut PublishRegistryState,
        resource: &'static str,
        current: u64,
        limit: u64,
    ) -> PublicationError {
        guard.revoked = true;
        if guard.fatal_reason.is_none() {
            guard.fatal_reason = Some(Invalidation::ResourceLimit);
        }
        let _ = self.control.invalidate(Invalidation::ResourceLimit);
        PublicationError::ResourceLimit { resource, current, limit }
    }
}

#[cfg(any(test, feature = "producer"))]
impl Drop for PublicationWriter {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.lock() {
            guard.revoked = true;
            if guard.fatal_reason.is_none() {
                guard.fatal_reason = Some(Invalidation::SourceChanged);
            }
        }
        let _ = self.control.invalidate(Invalidation::SourceChanged);
        self.stop_pin_server();
    }
}
