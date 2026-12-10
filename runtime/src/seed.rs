//! Archive extraction for seeded agent state.
//!
//! ## Vendored code
//!
//! The extraction layer below is vendored from OpenAB, not written here:
//!
//! - source: `openabdev/openab`, `crates/openab-core/src/pre_seed.rs`
//! - upstream commit: `91c349f4f6ff2f3790979c0f2d0f019d18d6a2e0`
//! - upstream file sha256: `59a5514b5b136c911c4007d4bd6cabfbc93cec55613d307aab2efaab15445816`
//! - vendored region sha256: `80b5378025d8264a26a93fe2013691df052373608a6f1c8c6fa4d8422c044c74`
//!
//! It is copied rather than depended on because openab-pty was split out of that
//! monorepo deliberately, and a git dependency back onto it would re-couple the
//! build to every change in a large workspace. Publishing `openab-core` to
//! crates.io for one function was the other option, and commits an internal crate
//! to a public API for less reason.
//!
//! Copying security-relevant code means an upstream fix can fail to arrive here.
//! `.github/workflows/vendor-drift.yml` hashes the upstream file on a schedule and
//! opens an issue when it moves, so that divergence is a notification rather than a
//! silence. When syncing, note that the numbered comments (F1, F2, F5, F6, F9)
//! refer to findings from the review that hardened this code upstream; they are
//! kept so a future reader can find that history.
//!
//! ## Deliberate deviations from upstream
//!
//! 1. **The zip path is removed**, along with the `zip` dependency. Everything that
//!    writes these archives is ours and writes gzipped tar, so a second format is
//!    parsing surface carried for nobody. `extract_and_apply` now *requires* the
//!    gzip magic bytes and errors otherwise, where upstream fell through to zip.
//! 2. **The tarball limits are parameters**, as upstream's zip limits already were.
//!    Without that, the budget tests need a 500 MB fixture to prove anything.
//! 3. **Error text says `seed:`** rather than `hooks.pre_seed:`. This runtime has no
//!    hooks, and a message naming a concept that does not exist here would send a
//!    reader looking for config that is not there.
//! 4. **Refused escaping tar entries are skipped before chmod (`97ced44`).**
//!    `extract_tarball_budgeted` checks `if !entry.unpack_in(dest)? { ... continue; }`
//!    and re-verifies `normalize_path(&out_path).starts_with(normalize_path(dest))`
//!    before `set_permissions`, preventing an escaping entry from chmodding a file
//!    outside `dest`.
//! 5. **Pre-existing destination symlinks are removed before writes (`740febc`).**
//!    `move_recursive` unlinks any pre-existing symlink at `dst_path` before the
//!    directory (`create_dir_all`) or file-copy fallback branches, preventing writes
//!    through a destination symlink outside `target`.
//! 6. **Decompressed reader ceiling and non-atomic doc (`8f93089`).**
//!    `extract_tarball_budgeted` wraps `GzDecoder::new(data).take(ceiling)` where
//!    `ceiling = max_extracted_bytes + max_file_count * 1024` so GNU longname /
//!    PAX pseudo-entries cannot bypass the byte budget; `extract_and_apply`
//!    explicitly documents non-atomicity on POSIX merge-into-populated-target.
//!
//! Note: upstream commit `91c349f4` ("fix(deps): bump zip 2.4.2 -> 9.1.2 for
//! zip2 CVEs (#1580)") touched only `extract_zip_budgeted` and the zip
//! `extract_rejects_path_traversal` test; the extraction layer vendored here
//! (`extract_and_apply` tarball path, `symlink_escapes`, `normalize_path`,
//! `create_symlink`, `move_recursive`, and budget constants) was unchanged.
//!
//! Note: `% n == 0` was also tried in place of `is_multiple_of` and deliberately
//! not kept as a deviation, on the theory that the pinned `rust:1-bookworm` builder
//! might predate the intrinsic. Clippy runs with `-D warnings` and rejects the manual
//! form outright, and upstream already ships `is_multiple_of` and builds in that
//! same base -- so the caution cost a CI failure and bought nothing.
//!
//! The S3 side is deliberately *not* vendored. Its orchestration is coupled to
//! OpenAB's `PreSeedConfig`/`OnFailure` types, and this runtime needs different
//! behaviour anyway: a fixed `_shared/` then `<agent>/` layering rather than an
//! arbitrary source list, credentials from the task role, and failures reported
//! through the existing startup sequence.

use anyhow::Context;
use std::path::Path;
use std::time::Instant;
use tracing::warn;

// === BEGIN VENDORED EXTRACTION ===
/// Cap on total extracted bytes, guarding against a decompression bomb.
const DEFAULT_MAX_EXTRACTED_BYTES: u64 = 500 * 1024 * 1024;

/// Cap on entries in one archive.
const DEFAULT_MAX_FILE_COUNT: usize = 10_000;

/// Extract archive to a temp directory with budget enforcement, then move into target.
/// Requires a gzipped tarball; other formats are rejected on magic bytes.
/// Checks deadline cooperatively before each file operation.
///
/// **Not atomic, deliberately.** Extraction is staged in a temp directory, but the
/// apply merges into a target that already has contents the caller must keep, and
/// merging a tree into a populated directory cannot be atomic on POSIX — a
/// whole-directory rename would discard exactly what we are preserving. So a
/// failure part way through `move_recursive` leaves some entries applied and some
/// not, and nothing rolls that back.
///
/// What bounds the consequence is the deployment rather than this function:
/// seeding runs at startup, before the listener serves, and a failure here aborts
/// startup. The workspace is an `emptyDir`, so the container exits, the pod is
/// replaced, and the partial state is discarded with it. A deployment that seeds
/// into persistent storage would not get that for free, and should treat a failed
/// seed as "workspace state unknown" rather than "seed did nothing".
pub fn extract_and_apply(data: &[u8], target: &Path, deadline: Instant) -> anyhow::Result<()> {
    std::fs::create_dir_all(target)?;
    let temp_dir = tempfile::tempdir_in(target)?;

    // Gzip magic, or nothing. Upstream fell through to zip here; this runtime only
    // ever reads archives it wrote, and they are gzipped tar.
    if !data.starts_with(&[0x1f, 0x8b]) {
        anyhow::bail!("seed: archive is not gzipped tar (bad magic bytes)");
    }
    extract_tarball_with_limits(data, temp_dir.path(), deadline)?;

    // Check deadline before applying to target
    if Instant::now() >= deadline {
        anyhow::bail!("seed: timed out before applying to target");
    }

    move_recursive(temp_dir.path(), target, deadline)?;
    Ok(())
}

/// Extract a .tar.gz/.tgz archive with cooperative deadline checks and size budget.
fn extract_tarball_with_limits(data: &[u8], dest: &Path, deadline: Instant) -> anyhow::Result<()> {
    extract_tarball_budgeted(
        data,
        dest,
        deadline,
        DEFAULT_MAX_FILE_COUNT,
        DEFAULT_MAX_EXTRACTED_BYTES,
    )
}

/// Inner extraction with configurable limits, so the budget tests do not need a
/// 500 MB fixture to prove the budget works.
fn extract_tarball_budgeted(
    data: &[u8],
    dest: &Path,
    deadline: Instant,
    max_file_count: usize,
    max_extracted_bytes: u64,
) -> anyhow::Result<()> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    // The budget below is per entry and is consulted inside the loop, which is one
    // step too late to cover everything: `Entries` consumes GNU longname ('L') and
    // PAX ('x') pseudo-entries *itself*, reading their attacker-declared size to
    // build the next real entry's path, before the loop body ever runs. Bounding
    // the decompressed reader is the only place that covers work done inside the
    // iterator, so a declared 500 MB longname cannot be read before anything checks
    // it.
    //
    // Headroom on top of the byte budget covers legitimate metadata: a 512-byte
    // header plus padding per entry, and genuine long paths. It is bounded by
    // max_file_count, so it cannot itself become the bomb.
    let metadata_headroom = (max_file_count as u64).saturating_mul(1024);
    let ceiling = max_extracted_bytes.saturating_add(metadata_headroom);

    let decoder = GzDecoder::new(data).take(ceiling);
    let mut archive = tar::Archive::new(decoder);
    archive.set_preserve_permissions(false);

    let mut file_count: usize = 0;
    let mut total_extracted: u64 = 0;

    for entry in archive.entries()? {
        let mut entry = entry?;

        file_count += 1;
        if file_count > max_file_count {
            anyhow::bail!(
                "seed: tarball contains too many entries ({file_count}, max {max_file_count})"
            );
        }

        // Cooperative deadline check every 10 files
        if file_count.is_multiple_of(10) && Instant::now() >= deadline {
            anyhow::bail!("seed: timed out during tarball extraction at entry {file_count}");
        }

        // Size budget
        total_extracted += entry.size();
        if total_extracted > max_extracted_bytes {
            anyhow::bail!(
                "seed: extracted size exceeds limit ({total_extracted} > {max_extracted_bytes})"
            );
        }

        // F1: Validate symlink/hardlink targets BEFORE writing them to disk.
        // Skipping escaping entries eliminates the TOCTOU window.
        //
        // F9: Hard link targets in tar are relative to the archive root (dest),
        // NOT the link's parent directory. Symlink targets are relative to the
        // symlink's parent. Handle them with different resolution semantics.
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            if let Ok(Some(link_target)) = entry.link_name() {
                if let Ok(entry_path) = entry.path() {
                    let out_path = dest.join(&*entry_path);
                    let escapes = if entry_type.is_hard_link() {
                        // Hard link targets in tar are relative to archive root
                        let resolved = normalize_path(&dest.join(&*link_target));
                        let root_normalized = normalize_path(dest);
                        !resolved.starts_with(&root_normalized)
                    } else {
                        symlink_escapes(dest, &out_path, &link_target)
                    };
                    if escapes {
                        warn!(
                            "seed: skipping link with escaping target: {} -> {}",
                            entry_path.display(),
                            link_target.display()
                        );
                        continue;
                    }
                }
            }
        }

        // `unpack_in` returns Ok(false) for an entry it *refused* to write because
        // the path escaped `dest`. Dropping that bool was a real hole: the
        // permission pass below ran regardless, and it rebuilds the path itself
        // from the unsanitized header — and `Path::join` with an absolute path
        // discards the base entirely, so `dest.join("/x")` is `/x` and
        // `dest.join("../x")` normalizes outside `dest`. An archive could
        // therefore chmod a file it was never allowed to create. Bounded by uid
        // 1000 owning the target, which is exactly the agent's own workspace and
        // credentials, so it was worth closing rather than rating away.
        if !entry.unpack_in(dest)? {
            warn!(
                "seed: skipping entry that unpack_in refused as escaping: {}",
                entry
                    .path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
            continue;
        }

        // Manually set permissions (strip suid/sgid/sticky, like zip path)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(path) = entry.path() {
                let out_path = dest.join(path);
                // Defence in depth behind the skip above: re-establish containment
                // on the path this pass actually chmods, rather than trusting that
                // the entry which got here was the sanitized one.
                let contained = normalize_path(&out_path).starts_with(normalize_path(dest));
                if contained
                    && out_path
                        .symlink_metadata()
                        .map(|m| m.file_type().is_file())
                        .unwrap_or(false)
                {
                    let mode = entry.header().mode().unwrap_or(0o644) & 0o0777;
                    let _ =
                        std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(mode));
                }
            }
        }
    }

    Ok(())
}

/// Check whether a symlink at `link_path` with target `link_target` escapes `root`.
/// Resolves the target relative to the symlink's parent directory and checks
/// whether the normalized result stays within root. This allows relative symlinks
/// with `..` components (e.g., `../aws-cli/v2/current/bin/aws`) as long as they
/// don't escape the extraction root.
///
/// F6: `normalize_path` resolves `..` across the *entire* joined path, including any
/// `..` components in `link_path.parent()` itself (e.g., a tar entry like
/// `a/../b/link`). This makes the containment check robust regardless of how the
/// entry path is structured. (In practice `tar::Entry::path` is already sanitized.)
fn symlink_escapes(root: &Path, link_path: &Path, link_target: &Path) -> bool {
    // Absolute symlinks always escape
    if link_target.is_absolute() {
        return true;
    }
    // Resolve the symlink target relative to the symlink's parent directory
    let parent = link_path.parent().unwrap_or(root);
    let resolved = normalize_path(&parent.join(link_target));
    let root_normalized = normalize_path(root);
    !resolved.starts_with(&root_normalized)
}

/// Normalize a path by resolving `.` and `..` components lexically (no filesystem
/// access, avoiding canonicalize TOCTOU).
///
/// F5: Leading `..` components that would traverse above the path root are dropped
/// rather than preserved. For a pure-relative input like `../../etc`, this yields
/// `etc` (the leading `..` have nothing to pop). Callers in this module always pass
/// absolute paths (the extraction root and entries joined onto it), so a dropped
/// leading `..` cannot produce a false "contained" result — see `symlink_escapes`,
/// where both sides are absolute and compared via component-wise `starts_with`.
fn normalize_path(path: &Path) -> std::path::PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                // Only pop if there's something to pop and it's not a prefix/root
                if components.last().is_some_and(|c| {
                    !matches!(
                        c,
                        std::path::Component::RootDir | std::path::Component::Prefix(_)
                    )
                }) {
                    components.pop();
                }
            }
            std::path::Component::CurDir => {}
            _ => components.push(component),
        }
    }
    components.iter().collect()
}

/// Create a relative symlink at `dst` pointing to `link_target`.
///
/// pre_seed refuses to run on non-Unix platforms (see [`run`]), so symlink creation
/// is Unix-only. On non-Unix the call is unreachable, but we keep a defensive bail.
///
/// SAFETY PRECONDITION (F2): This function only rejects *absolute* symlink targets.
/// It has no `root` parameter and therefore CANNOT validate whether a relative
/// target escapes the extraction root. Callers MUST pre-validate relative targets
/// with [`symlink_escapes`] before calling this. The sole caller, `move_recursive`,
/// receives entries that were already validated during `extract_tarball_with_limits`.
#[allow(unused_variables)]
fn create_symlink(link_target: &Path, dst: &Path) -> anyhow::Result<()> {
    // Reject absolute symlinks unconditionally. Relative-target containment is the
    // caller's responsibility (see SAFETY PRECONDITION above).
    if link_target.is_absolute() {
        anyhow::bail!(
            "seed: rejecting symlink with absolute target: {}",
            link_target.display()
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(link_target, dst)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // Unreachable: run() bails on non-Unix before any extraction happens.
        anyhow::bail!("seed: symlinks are unsupported on non-unix platforms")
    }
}

/// Recursively move files from src directory into dst directory.
/// Checks deadline cooperatively. Unix symlinks are created as-is (target string
/// preserved), so processing order does not matter — no deferred pass needed.
fn move_recursive(src: &Path, dst: &Path, deadline: Instant) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(src)? {
        if Instant::now() >= deadline {
            anyhow::bail!("seed: timed out during move to target");
        }

        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        let meta = src_path.symlink_metadata()?;

        // A destination entry that is already a symlink is removed before anything
        // is written through it. Without this, the directory branch below calls
        // `create_dir_all` on a dst that is a symlink to somewhere else — which
        // succeeds by *following* it — and then recurses, writing the seed outside
        // the target. `copy` in the file fallback follows a dst symlink the same
        // way. `rename` does not (it replaces the link itself), and the symlink
        // branch already cleared dst, so this only closes the two paths that did
        // not. The destination is the agent's own writable workspace, so planting
        // that link is within reach of anything running in the container.
        if let Ok(dst_meta) = dst_path.symlink_metadata() {
            if dst_meta.is_symlink() {
                warn!(
                    "seed: replacing pre-existing symlink at destination rather than \
                     writing through it: {}",
                    dst_path.display()
                );
                std::fs::remove_file(&dst_path)?;
            }
        }

        if meta.is_symlink() {
            // Preserve symlinks as-is without following
            let link_target = std::fs::read_link(&src_path)?;
            // Remove existing dst (file or directory) before creating symlink
            if let Ok(dst_meta) = dst_path.symlink_metadata() {
                if dst_meta.is_dir() {
                    std::fs::remove_dir_all(&dst_path)?;
                } else {
                    std::fs::remove_file(&dst_path)?;
                }
            }
            create_symlink(&link_target, &dst_path)?;
        } else if meta.is_dir() {
            std::fs::create_dir_all(&dst_path)?;
            move_recursive(&src_path, &dst_path, deadline)?;
        } else {
            if std::fs::rename(&src_path, &dst_path).is_err() {
                std::fs::copy(&src_path, &dst_path)?;
                std::fs::remove_file(&src_path)?;
            }
        }
    }

    Ok(())
}
// === END VENDORED EXTRACTION ===

// ===========================================================================
// Below here is not vendored. Everything above comes from OpenAB; this part is
// specific to how this runtime seeds a workspace.
// ===========================================================================

/// What a seed run applied, for the startup log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Seeded {
    /// Archive file names, in the order they were applied.
    pub archives: Vec<String>,
    pub bytes: u64,
}

/// Apply every `*.tar.gz` in `dir` into `target`, in lexicographic order.
///
/// The runtime deliberately knows nothing about S3, buckets, or which prefix an
/// archive came from. Something else — an init container with credentials — decides
/// which objects to fetch and what to call them; this only applies what it finds,
/// safely, in a defined order. That split is why no AWS SDK is linked here: the
/// hard part is turning an untrusted archive into files, and that is what the
/// vendored code above does.
///
/// Order is lexicographic by file name, so the fetcher expresses layering by naming
/// (`00-shared.tar.gz`, `10-agent.tar.gz`) rather than by this function having
/// opinions about what a layer means. Later archives overwrite earlier ones.
///
/// ## Failure policy
///
/// Nothing to seed is success: an absent directory or one with no archives is the
/// normal first boot, and refusing to start would make a fresh deployment fail for
/// having no history.
///
/// An archive that is present but will not apply is a hard failure. Continuing would
/// start an agent whose steering files, skills and instructions are silently absent
/// or half-written — it would look healthy and behave like a different agent. That
/// is worse than not starting, so this returns an error and the caller refuses to
/// serve.
pub fn apply_dir(dir: &Path, target: &Path, budget: std::time::Duration) -> anyhow::Result<Seeded> {
    let mut applied = Seeded::default();

    if !dir.exists() {
        tracing::info!(dir = %dir.display(), "seed: no seed directory; nothing to apply");
        return Ok(applied);
    }

    // Collected and sorted rather than streamed: read_dir order is filesystem
    // order, and "later archive wins" is meaningless if the order is arbitrary.
    let mut archives: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("seed: cannot read {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.to_string_lossy().ends_with(".tar.gz"))
        .collect();
    archives.sort();

    if archives.is_empty() {
        tracing::info!(dir = %dir.display(), "seed: no archives to apply");
        return Ok(applied);
    }

    // One budget across the whole run, not per archive: the point is a bound on how
    // long startup can be delayed, and per-archive deadlines multiply by the number
    // of files an attacker or a mistake can put in the directory.
    let deadline = Instant::now() + budget;

    for path in archives {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data =
            std::fs::read(&path).with_context(|| format!("seed: cannot read archive {name}"))?;

        extract_and_apply(&data, target, deadline)
            .with_context(|| format!("seed: applying {name} failed"))?;

        applied.bytes += data.len() as u64;
        applied.archives.push(name);
    }

    tracing::info!(
        archives = ?applied.archives,
        bytes = applied.bytes,
        target = %target.display(),
        "seed: applied"
    );
    Ok(applied)
}

#[cfg(test)]
mod tests {
    /// Build a gzipped tar in memory from (path, contents) pairs.
    ///
    /// Upstream built these fixtures inline as zips. The properties the tests cover
    /// -- merging into a populated target, deadline enforcement, byte and entry
    /// budgets -- are not format-specific, so they are preserved against the one
    /// format this crate reads rather than dropped with the zip path.
    fn tgz(files: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    use super::*;

    /// Named for what it checks: a seed merges into a target that already has
    /// contents, without destroying them. It was called `extract_and_apply_atomic`,
    /// which claimed a great deal more — it only ever drove the success path, and
    /// the apply is not atomic (see `extract_and_apply`). A test asserting a
    /// property it never exercises is worse than no test, because it answers the
    /// question for anyone who greps for it.
    #[test]
    fn extract_and_apply_merges_into_a_populated_target() {
        let target = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        std::fs::write(target.path().join("existing.txt"), "keep").unwrap();

        let bytes = tgz(&[("new.txt", b"added")]);
        extract_and_apply(&bytes, target.path(), deadline).unwrap();

        assert_eq!(
            std::fs::read_to_string(target.path().join("existing.txt")).unwrap(),
            "keep"
        );
        assert_eq!(
            std::fs::read_to_string(target.path().join("new.txt")).unwrap(),
            "added"
        );
    }

    #[test]
    fn extract_respects_expired_deadline() {
        let dir = tempfile::tempdir().unwrap();
        // Already expired deadline
        let deadline = Instant::now() - std::time::Duration::from_secs(1);

        let bytes = tgz(&[("a.txt", b"data")]);
        // extract_and_apply should fail due to expired deadline
        let result = extract_and_apply(&bytes, dir.path(), deadline);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[test]
    fn move_respects_deadline() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("f.txt"), "x").unwrap();

        let expired = Instant::now() - std::time::Duration::from_secs(1);
        let result = move_recursive(src.path(), dst.path(), expired);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[test]
    fn extract_rejects_exceeding_extracted_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        // Three files of ten bytes each: thirty bytes extracted in total.
        let ten = [b'x'; 10];
        let bytes = tgz(&[
            ("file_0.txt", &ten[..]),
            ("file_1.txt", &ten[..]),
            ("file_2.txt", &ten[..]),
        ]);

        // Budget of 20 — fails on the third entry, cumulative 30 > 20.
        let result = extract_tarball_budgeted(&bytes, dir.path(), deadline, 10_000, 20);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("extracted size exceeds limit"),
            "should fail on extracted bytes limit"
        );
    }

    #[test]
    fn extract_rejects_exceeding_file_count() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let bytes = tgz(&[
            ("f_0.txt", b"x"),
            ("f_1.txt", b"x"),
            ("f_2.txt", b"x"),
            ("f_3.txt", b"x"),
            ("f_4.txt", b"x"),
        ]);

        // Budget of 3 entries — should fail, 5 > 3.
        let result = extract_tarball_budgeted(&bytes, dir.path(), deadline, 3, u64::MAX);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("too many entries"),
            "should fail on file count limit"
        );
    }

    #[test]
    fn extract_tarball_basic() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);

        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "hello.txt", &b"world"[..])
            .unwrap();

        let mut header2 = tar::Header::new_gnu();
        header2.set_size(14);
        header2.set_mode(0o644);
        builder
            .append_data(&mut header2, "sub/nested.txt", &b"nested content"[..])
            .unwrap();

        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        extract_tarball_with_limits(&tarball_bytes, dir.path(), deadline).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.path().join("hello.txt")).unwrap(),
            "world"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("sub/nested.txt")).unwrap(),
            "nested content"
        );
    }

    /// An entry whose path escapes `dest` is refused by `unpack_in`, and must not
    /// reach the permission pass either. That pass rebuilds the path from the
    /// unsanitized header, and `Path::join` on a traversing path lands outside
    /// `dest` — so before the skip was honoured, an archive could chmod a file it
    /// was never allowed to create.
    #[test]
    fn an_escaping_entry_cannot_chmod_a_file_outside_dest() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("dest");
        std::fs::create_dir(&dest).unwrap();

        // The victim sits beside `dest`, reachable from it by one `..` hop, and is
        // owned by this uid so a chmod would actually succeed.
        let victim = root.path().join("victim.txt");
        std::fs::write(&victim, b"secret").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();

        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(enc);

        // The header is crafted by hand rather than via `append_data`, because
        // `Builder::set_path` rejects `..` outright ("paths in archives must not
        // have `..`"). That refusal is why this hole survived: a test written with
        // the friendly API cannot express the input that reaches the bug, while a
        // hostile archive is just bytes and has no such scruples.
        let mut header = tar::Header::new_gnu();
        header.set_size(6);
        // World-readable and -writable: the mode an attacker would want applied.
        header.set_mode(0o666);
        header.set_entry_type(tar::EntryType::Regular);
        let name = b"../victim.txt";
        header.as_gnu_mut().expect("gnu header").name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        builder.append(&header, &b"tainte"[..]).unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();

        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        // Extraction itself must not fail; the entry is skipped, not fatal.
        extract_tarball_with_limits(&bytes, &dest, deadline).unwrap();

        let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "an escaping entry changed the mode of a file outside dest"
        );
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "secret",
            "an escaping entry overwrote a file outside dest"
        );
    }

    /// A directory symlink already sitting in the destination must not be written
    /// through. `create_dir_all` follows it and succeeds, so the recursion would
    /// deposit the seed wherever the link points — reachable because the
    /// destination is the agent's own writable workspace.
    #[test]
    fn a_destination_symlink_is_replaced_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        let dst = root.path().join("dst");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(src.join("sub").join("payload.txt"), b"seed").unwrap();

        // The trap: dst/sub is a symlink to a directory outside dst. Planted with
        // the OS call, not this module's `create_symlink`, because that helper
        // rejects absolute targets — a process squatting in the workspace has no
        // such restraint.
        std::os::unix::fs::symlink(&outside, dst.join("sub")).unwrap();

        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        move_recursive(&src, &dst, deadline).unwrap();

        assert!(
            !outside.join("payload.txt").exists(),
            "seed was written through a destination symlink, outside the target"
        );
        assert_eq!(
            std::fs::read_to_string(dst.join("sub").join("payload.txt")).unwrap(),
            "seed",
            "seed should land inside the destination"
        );
        assert!(
            !dst.join("sub").symlink_metadata().unwrap().is_symlink(),
            "the destination symlink should have been replaced by a real directory"
        );
    }

    /// A GNU longname pseudo-entry is consumed by `Entries` before the caller sees
    /// the real entry, so its declared size is read without passing the per-entry
    /// budget. The reader ceiling is what bounds it. The fixture stays small because
    /// a run of zeros compresses to almost nothing — which is exactly the shape of
    /// the attack.
    #[test]
    fn an_oversized_longname_is_bounded_by_the_reader_ceiling() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let declared: u64 = 64 * 1024 * 1024;

        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(enc);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNULongName);
        header.set_size(declared);
        header.set_mode(0o644);
        let name = b"././@LongLink";
        header.as_gnu_mut().expect("gnu header").name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        builder
            .append(&header, std::io::repeat(0u8).take(declared))
            .unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();

        // The compressed fixture must be far smaller than what it declares, or the
        // test is not exercising the asymmetry the attack depends on.
        assert!(
            (bytes.len() as u64) < declared / 100,
            "fixture is not compressible enough to model the attack: {} vs {declared}",
            bytes.len()
        );

        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        // Ceiling here is 1 MiB of payload plus metadata headroom for 4 entries,
        // i.e. far below the 64 MiB the longname declares.
        let err = extract_tarball_budgeted(&bytes, dir.path(), deadline, 4, 1024 * 1024)
            .expect_err("a 64 MiB longname must not be read under a 1 MiB budget");
        let msg = err.to_string();
        // The two outcomes are distinguishable, and the distinction is the whole
        // point. With the ceiling the reader truncates and tar reports an EOF while
        // skipping the oversized member. Without it, tar reads all 64 MiB first and
        // then complains that the longname described a member that never arrived
        // ("members found describing a future member but no future member found") —
        // i.e. it did the work the budget was supposed to prevent. Asserting on a
        // third-party message is a little brittle, but it is the only signal that
        // tells the two apart without measuring allocation.
        assert!(
            msg.contains("EOF"),
            "expected the reader ceiling to truncate the oversized longname, but the \
             archive was read far enough to fail some other way: {msg}"
        );
    }

    /// The failure path the old `_atomic` name implied but never drove. A seed that
    /// fails must surface the error rather than half-succeeding in silence, and must
    /// not destroy what was already in the target. It is explicitly *not* asserted
    /// that nothing was applied — the apply is a merge and is not rolled back.
    #[test]
    fn a_failed_apply_surfaces_the_error_and_keeps_existing_content() {
        let target = tempfile::tempdir().unwrap();
        std::fs::write(target.path().join("existing.txt"), "keep").unwrap();

        let bytes = tgz(&[("a.txt", b"one"), ("b.txt", b"two")]);

        // Already expired: move_recursive checks the deadline per entry, so the
        // apply cannot complete.
        let expired = Instant::now() - std::time::Duration::from_secs(1);
        let err = extract_and_apply(&bytes, target.path(), expired)
            .expect_err("an expired deadline must fail the apply");
        assert!(
            err.to_string().contains("timed out"),
            "expected a timeout, got: {err}"
        );

        assert_eq!(
            std::fs::read_to_string(target.path().join("existing.txt")).unwrap(),
            "keep",
            "a failed seed destroyed content that was already in the target"
        );
    }

    #[test]
    fn extract_and_apply_detects_tarball_via_magic_bytes() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let target = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "hello.txt", &b"world"[..])
            .unwrap();
        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        // Magic bytes detection — no URI needed
        extract_and_apply(&tarball_bytes, target.path(), deadline).unwrap();
        assert_eq!(
            std::fs::read_to_string(target.path().join("hello.txt")).unwrap(),
            "world"
        );
    }

    #[test]
    fn extract_tarball_respects_deadline() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempfile::tempdir().unwrap();
        let expired = Instant::now() - std::time::Duration::from_secs(1);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);
        // Create > 10 files to trigger deadline check
        for i in 0..11 {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, format!("f{i}.txt"), &b"x"[..])
                .unwrap();
        }
        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        let result = extract_tarball_with_limits(&tarball_bytes, dir.path(), expired);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[cfg(unix)]
    #[test]
    fn move_recursive_preserves_symlinks() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        // Create a regular file and a symlink pointing to it
        std::fs::write(src.path().join("real.txt"), "content").unwrap();
        std::os::unix::fs::symlink("real.txt", src.path().join("link.txt")).unwrap();

        move_recursive(src.path(), dst.path(), deadline).unwrap();

        let dst_link = dst.path().join("link.txt");
        let meta = dst_link.symlink_metadata().unwrap();
        assert!(meta.is_symlink(), "destination should be a symlink");
        assert_eq!(
            std::fs::read_link(&dst_link).unwrap().to_str().unwrap(),
            "real.txt"
        );
        assert_eq!(
            std::fs::read_to_string(dst.path().join("real.txt")).unwrap(),
            "content"
        );
    }

    #[cfg(unix)]
    #[test]
    fn move_recursive_symlink_overwrites_existing_dir() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        // src has a symlink named "item"
        std::fs::write(src.path().join("target.txt"), "x").unwrap();
        std::os::unix::fs::symlink("target.txt", src.path().join("item")).unwrap();

        // dst has a directory named "item"
        std::fs::create_dir(dst.path().join("item")).unwrap();

        move_recursive(src.path(), dst.path(), deadline).unwrap();

        let dst_item = dst.path().join("item");
        let meta = dst_item.symlink_metadata().unwrap();
        assert!(
            meta.is_symlink(),
            "should have replaced directory with symlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_and_apply_succeeds_with_non_writable_parent() {
        use std::os::unix::fs::PermissionsExt;

        // Regression test: target is writable but target.parent() is read-only.
        // Old code used tempdir_in(target.parent()) which would fail here.
        // New code uses tempdir_in(target) which succeeds.
        let base = tempfile::tempdir().unwrap();
        let restricted = base.path().join("restricted");
        std::fs::create_dir(&restricted).unwrap();

        // Create target directory (writable)
        let target = restricted.join("target");
        std::fs::create_dir(&target).unwrap();

        // Lock down parent so tempdir_in(parent) would fail
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o555)).unwrap();

        let bytes = tgz(&[("test.txt", b"data")]);
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let result = extract_and_apply(&bytes, &target, deadline);

        // Restore permissions before asserting (for cleanup)
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Should succeed because tempdir_in(target) works even with read-only parent
        result.unwrap();
        assert_eq!(
            std::fs::read_to_string(target.join("test.txt")).unwrap(),
            "data"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_and_apply_succeeds_with_writable_target() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("deep").join("target");
        // target doesn't exist yet — create_dir_all should handle it

        let bytes = tgz(&[("test.txt", b"hello")]);
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        extract_and_apply(&bytes, &target, deadline).unwrap();

        assert_eq!(
            std::fs::read_to_string(target.join("test.txt")).unwrap(),
            "hello"
        );
    }

    #[test]
    fn normalize_path_resolves_parent_dir() {
        let p = normalize_path(Path::new("/tmp/extract/bin/../aws-cli/v2"));
        assert_eq!(p, std::path::PathBuf::from("/tmp/extract/aws-cli/v2"));
    }

    #[test]
    fn normalize_path_resolves_multiple_parents() {
        let p = normalize_path(Path::new("/a/b/c/../../d"));
        assert_eq!(p, std::path::PathBuf::from("/a/d"));
    }

    #[test]
    fn normalize_path_does_not_go_above_root() {
        let p = normalize_path(Path::new("/a/../../../etc"));
        // Can't go above /, so stays at /etc
        assert_eq!(p, std::path::PathBuf::from("/etc"));
    }

    #[test]
    fn normalize_path_removes_cur_dir() {
        let p = normalize_path(Path::new("/a/./b/./c"));
        assert_eq!(p, std::path::PathBuf::from("/a/b/c"));
    }

    #[test]
    fn normalize_path_drops_leading_parent_dir_on_relative() {
        // F5: leading `..` on a pure-relative path have nothing to pop and are dropped.
        let p = normalize_path(Path::new("../../etc/passwd"));
        assert_eq!(p, std::path::PathBuf::from("etc/passwd"));
    }

    #[test]
    fn symlink_escapes_handles_parent_with_dotdot() {
        // F6: link_path itself contains `..` — normalization resolves it across the
        // whole joined path. dest/a/../b/link -> target ../x resolves to dest/x.
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/a/../b/link");
        let link_target = Path::new("../x");
        // parent = /tmp/extract/a/../b ; join ../x ; normalize -> /tmp/extract/x : within root
        assert!(!symlink_escapes(root, link_path, link_target));
    }

    #[test]
    fn symlink_escapes_parent_with_dotdot_still_blocks_escape() {
        // F6: even with `..` in the entry path, a real escape is still caught.
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/a/../b/link");
        let link_target = Path::new("../../../../etc/passwd");
        assert!(symlink_escapes(root, link_path, link_target));
    }

    #[test]
    fn symlink_escapes_allows_relative_within_root() {
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/bin/aws");
        let link_target = Path::new("../aws-cli/v2/current/bin/aws");
        // ../aws-cli resolves to /tmp/extract/aws-cli — within root
        assert!(!symlink_escapes(root, link_path, link_target));
    }

    #[test]
    fn symlink_escapes_allows_sibling_relative() {
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/aws-cli/v2/current");
        let link_target = Path::new("2.35.12");
        // Resolves to /tmp/extract/aws-cli/v2/2.35.12 — within root
        assert!(!symlink_escapes(root, link_path, link_target));
    }

    #[test]
    fn symlink_escapes_rejects_absolute() {
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/bin/aws");
        let link_target = Path::new("/usr/local/bin/aws");
        assert!(symlink_escapes(root, link_path, link_target));
    }

    #[test]
    fn symlink_escapes_rejects_traversal_above_root() {
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/bin/evil");
        let link_target = Path::new("../../../etc/passwd");
        // Resolves to /tmp/etc/passwd — outside root
        assert!(symlink_escapes(root, link_path, link_target));
    }

    #[test]
    fn symlink_escapes_rejects_deep_traversal() {
        let root = Path::new("/tmp/extract");
        let link_path = Path::new("/tmp/extract/a/b/c");
        let link_target = Path::new("../../../../outside");
        // Resolves to /tmp/outside — outside root
        assert!(symlink_escapes(root, link_path, link_target));
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_preserves_relative_symlinks_with_parent_dir() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);

        // Create a real file at aws-cli/bin/aws
        let mut header = tar::Header::new_gnu();
        header.set_size(11);
        header.set_mode(0o755);
        builder
            .append_data(&mut header, "aws-cli/bin/aws", &b"#!/bin/bash"[..])
            .unwrap();

        // Create a relative symlink: bin/aws -> ../aws-cli/bin/aws
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder
            .append_link(&mut header, "bin/aws", "../aws-cli/bin/aws")
            .unwrap();

        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        extract_tarball_with_limits(&tarball_bytes, dir.path(), deadline).unwrap();

        // The symlink should exist and be resolvable
        let symlink_path = dir.path().join("bin/aws");
        assert!(
            symlink_path.symlink_metadata().unwrap().is_symlink(),
            "bin/aws should be a symlink"
        );
        assert_eq!(
            std::fs::read_link(&symlink_path).unwrap(),
            Path::new("../aws-cli/bin/aws")
        );
        // Verify it resolves to the real file
        assert_eq!(
            std::fs::read_to_string(&symlink_path).unwrap(),
            "#!/bin/bash"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_skips_escaping_symlink_without_writing() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);

        // Create an escaping symlink: evil -> ../../../etc/passwd
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder
            .append_link(&mut header, "evil", "../../../etc/passwd")
            .unwrap();

        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        extract_tarball_with_limits(&tarball_bytes, dir.path(), deadline).unwrap();

        // F1: the escaping symlink is skipped before unpacking — it never touches disk
        assert!(
            dir.path().join("evil").symlink_metadata().is_err(),
            "escaping symlink should never be written to disk"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_allows_valid_hard_link_within_root() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);

        // Create a real file at lib/core.so
        let mut header = tar::Header::new_gnu();
        header.set_size(7);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "lib/core.so", &b"ELF\x00\x00\x00\x00"[..])
            .unwrap();

        // F9: Hard link at bin/core.so -> lib/core.so (relative to archive root)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        builder
            .append_link(&mut header, "bin/core.so", "lib/core.so")
            .unwrap();

        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        extract_tarball_with_limits(&tarball_bytes, dir.path(), deadline).unwrap();

        // Both files should exist and have identical content
        assert!(dir.path().join("lib/core.so").exists());
        assert!(dir.path().join("bin/core.so").exists());
        assert_eq!(
            std::fs::read(dir.path().join("bin/core.so")).unwrap(),
            std::fs::read(dir.path().join("lib/core.so")).unwrap(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_skips_escaping_hard_link() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);

        let buf = Vec::new();
        let enc = GzEncoder::new(buf, Compression::default());
        let mut builder = tar::Builder::new(enc);

        // F9: Hard link with escaping target -> ../../../etc/passwd (relative to archive root)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        builder
            .append_link(&mut header, "evil_link", "../../../etc/passwd")
            .unwrap();

        let enc = builder.into_inner().unwrap();
        let tarball_bytes = enc.finish().unwrap();

        extract_tarball_with_limits(&tarball_bytes, dir.path(), deadline).unwrap();

        // Escaping hard link should be skipped — never written to disk
        assert!(
            dir.path().join("evil_link").symlink_metadata().is_err(),
            "escaping hard link should never be written to disk"
        );
    }
    // --- apply_dir: this runtime's own layer, not vendored -----------------

    fn budget() -> std::time::Duration {
        std::time::Duration::from_secs(60)
    }

    #[test]
    fn apply_dir_missing_directory_is_not_an_error() {
        // First boot with nothing saved yet. Refusing to start here would make a
        // fresh deployment fail for having no history.
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("workspace");
        let applied = apply_dir(&base.path().join("absent"), &target, budget()).unwrap();
        assert_eq!(applied, Seeded::default());
    }

    #[test]
    fn apply_dir_empty_directory_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let applied = apply_dir(dir.path(), target.path(), budget()).unwrap();
        assert!(applied.archives.is_empty());
        assert_eq!(applied.bytes, 0);
    }

    #[test]
    fn apply_dir_applies_in_lexicographic_order_so_later_wins() {
        // The whole layering contract: the fetcher names archives to express order,
        // and this asserts the order is by name rather than readdir order.
        let dir = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();

        // Written in reverse so filesystem order cannot accidentally be correct.
        std::fs::write(
            dir.path().join("10-agent.tar.gz"),
            tgz(&[("steering.md", b"agent"), ("only-in-agent.md", b"x")]),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("00-shared.tar.gz"),
            tgz(&[("steering.md", b"shared"), ("only-in-shared.md", b"y")]),
        )
        .unwrap();

        let applied = apply_dir(dir.path(), target.path(), budget()).unwrap();
        assert_eq!(
            applied.archives,
            vec!["00-shared.tar.gz", "10-agent.tar.gz"]
        );

        // The agent layer wins on the contested path, and both layers' own files survive.
        assert_eq!(
            std::fs::read_to_string(target.path().join("steering.md")).unwrap(),
            "agent"
        );
        assert!(target.path().join("only-in-shared.md").exists());
        assert!(target.path().join("only-in-agent.md").exists());
    }

    #[test]
    fn apply_dir_ignores_files_that_are_not_archives() {
        let dir = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"ignored").unwrap();
        std::fs::write(dir.path().join("archive.tar"), b"also ignored").unwrap();
        std::fs::write(dir.path().join("ok.tar.gz"), tgz(&[("a.md", b"a")])).unwrap();

        let applied = apply_dir(dir.path(), target.path(), budget()).unwrap();
        assert_eq!(applied.archives, vec!["ok.tar.gz"]);
        assert!(!target.path().join("notes.txt").exists());
    }

    #[test]
    fn apply_dir_fails_closed_on_a_corrupt_archive() {
        // The policy that matters. Continuing would start an agent whose steering
        // files are silently absent -- healthy-looking, and behaving like something
        // else entirely.
        let dir = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("00-broken.tar.gz"),
            b"this is not a tarball",
        )
        .unwrap();

        let err = apply_dir(dir.path(), target.path(), budget()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("00-broken.tar.gz"),
            "error should name the archive: {msg}"
        );
    }

    #[test]
    fn apply_dir_rejects_an_archive_that_is_not_gzip() {
        // A plain (uncompressed) tar has no gzip magic. Upstream would have tried it
        // as a zip; this build rejects it, so the message should say so rather than
        // fail somewhere deeper.
        let dir = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        builder.append_data(&mut header, "a.md", &b"a"[..]).unwrap();
        std::fs::write(
            dir.path().join("00-plain.tar.gz"),
            builder.into_inner().unwrap(),
        )
        .unwrap();

        let err = apply_dir(dir.path(), target.path(), budget()).unwrap_err();
        assert!(format!("{err:#}").contains("magic bytes"));
    }

    #[test]
    fn apply_dir_respects_the_startup_budget() {
        let dir = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("00-a.tar.gz"), tgz(&[("a.md", b"a")])).unwrap();

        // Zero budget: the deadline has passed before the first archive is read.
        let err = apply_dir(dir.path(), target.path(), std::time::Duration::ZERO).unwrap_err();
        assert!(format!("{err:#}").contains("timed out"));
    }

    #[test]
    fn vendored_extraction_matches_recorded_baseline_and_exceptions() {
        use sha2::{Digest, Sha256};

        let src = include_str!("seed.rs").replace("\r\n", "\n");
        let begin_marker = "// === BEGIN VENDORED EXTRACTION ===\n";
        let end_marker = "// === END VENDORED EXTRACTION ===\n";

        let begin = src
            .find(begin_marker)
            .expect("missing BEGIN VENDORED EXTRACTION marker");
        assert_eq!(
            src.matches(begin_marker).count(),
            1,
            "duplicate BEGIN VENDORED EXTRACTION marker"
        );
        let end = src
            .find(end_marker)
            .expect("missing END VENDORED EXTRACTION marker");
        assert_eq!(
            src.matches(end_marker).count(),
            1,
            "duplicate END VENDORED EXTRACTION marker"
        );
        assert!(begin < end, "vendored extraction markers out of order");

        let header = &src[..begin];
        let extract_hex = |label: &str, expected_len: usize| -> String {
            let prefix = format!("//! - {label}: `");
            let line = header
                .lines()
                .find(|l| l.starts_with(&prefix))
                .unwrap_or_else(|| panic!("missing `{label}` in runtime/src/seed.rs header"));
            let rest = &line[prefix.len()..];
            let end_tick = rest
                .find('`')
                .unwrap_or_else(|| panic!("unterminated backtick for `{label}`"));
            let val = &rest[..end_tick];
            assert_eq!(
                val.len(),
                expected_len,
                "{label} must be {expected_len} hex chars, got {val:?}"
            );
            assert!(
                val.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "{label} must be lowercase hex, got {val:?}"
            );
            val.to_string()
        };

        let _upstream_commit = extract_hex("upstream commit", 40);
        let _upstream_sha256 = extract_hex("upstream file sha256", 64);
        let recorded_vendored_sha256 = extract_hex("vendored region sha256", 64);

        // Ensure deliberate deviations section documents explicit exceptions (1..=6).
        let dev_header = "//! ## Deliberate deviations from upstream";
        assert!(
            header.contains(dev_header),
            "missing `Deliberate deviations from upstream` header section"
        );
        for idx in 1..=6 {
            assert!(
                header.contains(&format!("//! {idx}. **")),
                "missing documented deviation #{idx} in module header"
            );
        }

        let vendored_region = &src[begin + begin_marker.len()..end];
        let actual_vendored_sha256 = hex::encode(Sha256::digest(vendored_region.as_bytes()));
        assert_eq!(
            actual_vendored_sha256, recorded_vendored_sha256,
            "vendored extraction layer in runtime/src/seed.rs has diverged from the \
             recorded baseline without an explicit, recorded exception + updated \
             `vendored region sha256` (expected {recorded_vendored_sha256}, actual \
             {actual_vendored_sha256})"
        );
    }
}
