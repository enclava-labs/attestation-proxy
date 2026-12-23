//! Coarse guest resource figures for the control plane.
//!
//! Container images are unpacked into a filesystem held in guest memory, and
//! what containers write to their root filesystems is stored there as well,
//! so both count against the VM's RAM. The four figures here let the control
//! plane show how much of that filesystem and of guest memory is in use.
//!
//! They are guest-wide totals in whole MiB: nothing per process, nothing read
//! from tenant files, no paths and no names. They still move with what the
//! workload does, so the route requires a CAP-signed token and the
//! unauthenticated status body does not carry them.

use std::ffi::CString;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::jwt::GuestResourcesAuth;
use crate::ownership::utc_now;

const MEMINFO_PATH: &str = "/proc/meminfo";
/// The proxy's own root is an overlay whose upper layer sits on the guest
/// filesystem that holds every unpacked image and every container's writable
/// layer, so statvfs on it reports that shared filesystem.
const ROOT_FILESYSTEM_PATH: &str = "/";
/// `/proc/meminfo` is under 2 KiB and the two keys read here are in its first
/// lines.
const MEMINFO_MAX_BYTES: u64 = 16 * 1024;
const KIB_PER_MIB: u64 = 1024;
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// One sample of guest-wide memory and root filesystem usage, in whole MiB
/// rounded down. A figure that could not be read is `None` and serialises as
/// `null`; the others are still reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuestResources {
    /// When the sample was taken (UTC).
    pub sampled_at: String,
    /// `MemTotal` from `/proc/meminfo`.
    pub memory_total_mib: Option<u64>,
    /// `MemAvailable` from `/proc/meminfo`.
    pub memory_available_mib: Option<u64>,
    /// Size of the filesystem behind `/`.
    pub rootfs_total_mib: Option<u64>,
    /// Space in use on the filesystem behind `/`.
    pub rootfs_used_mib: Option<u64>,
}

/// `GET /.well-known/confidential/guest-resources`
///
/// JWT-authenticated via the GuestResourcesAuth extractor (requires the
/// `guest-resources:read` scope). Answers in every ownership state: images
/// are unpacked when the pod starts, before the owner unlocks.
pub async fn guest_resources(_auth: GuestResourcesAuth) -> Response {
    // Both sources are answered from kernel memory, so they are read inline.
    respond(sample_from(
        Path::new(MEMINFO_PATH),
        Path::new(ROOT_FILESYSTEM_PATH),
        utc_now(),
    ))
}

fn respond(sample: GuestResources) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(sample)).into_response()
}

fn sample_from(meminfo_path: &Path, rootfs_path: &Path, sampled_at: String) -> GuestResources {
    let (memory_total_mib, memory_available_mib) = read_meminfo(meminfo_path)
        .map(|text| parse_meminfo(&text))
        .unwrap_or((None, None));
    let (rootfs_total_mib, rootfs_used_mib) = filesystem_usage(rootfs_path).unzip();
    GuestResources {
        sampled_at,
        memory_total_mib,
        memory_available_mib,
        rootfs_total_mib,
        rootfs_used_mib,
    }
}

fn read_meminfo(path: &Path) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MEMINFO_MAX_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// `MemTotal` and `MemAvailable` in whole MiB. Each line reads
/// `Key:   <count> kB`; a key that is absent (`MemAvailable` on kernels before
/// 3.14) or not in that form is `None`.
fn parse_meminfo(text: &str) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let figure = match key {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        if figure.is_none() {
            *figure = meminfo_kib(value).map(|kib| kib / KIB_PER_MIB);
        }
    }
    (total, available)
}

fn meminfo_kib(value: &str) -> Option<u64> {
    let mut fields = value.split_ascii_whitespace();
    let count = fields.next()?;
    if fields.next() != Some("kB") || fields.next().is_some() {
        return None;
    }
    if !count.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    count.parse().ok()
}

/// Total and used size, in whole MiB, of the filesystem that holds `path`.
fn filesystem_usage(path: &Path) -> Option<(u64, u64)> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `path` is a NUL-terminated string that outlives the call, and
    // `stat` is writable memory of the size statvfs fills in.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: every field is an integer or padding and the memory was
    // zero-initialised, so this is a valid value whether or not statvfs wrote
    // every field.
    let stat = unsafe { stat.assume_init() };
    // The fields are C types whose width differs between targets.
    #[allow(clippy::unnecessary_cast)]
    let (blocks, free_blocks, fragment_bytes) = (
        stat.f_blocks as u64,
        stat.f_bfree as u64,
        stat.f_frsize as u64,
    );
    filesystem_mib(blocks, free_blocks, fragment_bytes)
}

/// Total and used size in whole MiB from statvfs block counts. Counts that
/// cannot be true (more free blocks than blocks, a size past `u64`) give
/// `None`.
fn filesystem_mib(blocks: u64, free_blocks: u64, fragment_bytes: u64) -> Option<(u64, u64)> {
    let total = blocks.checked_mul(fragment_bytes)?;
    let used = blocks
        .checked_sub(free_blocks)?
        .checked_mul(fragment_bytes)?;
    Some((total / BYTES_PER_MIB, used / BYTES_PER_MIB))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::path::PathBuf;

    /// Illustrative head of `/proc/meminfo` for a guest with 784 MiB of memory.
    const MEMINFO: &str = "\
MemTotal:         803160 kB
MemFree:          121044 kB
MemAvailable:     309812 kB
Buffers:               0 kB
Cached:           411028 kB
SwapCached:            0 kB
Shmem:            401520 kB
HugePages_Total:       0
Hugepagesize:       2048 kB
";

    /// The same without `MemAvailable`, as kernels before 3.14 report it.
    const MEMINFO_WITHOUT_AVAILABLE: &str = "\
MemTotal:         803160 kB
MemFree:          121044 kB
Buffers:               0 kB
Cached:           411028 kB
";

    const SAMPLED_AT: &str = "2026-12-23T08:00:00.000000+00:00";

    struct TestDir(PathBuf);

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_dir(tag: &str) -> TestDir {
        let dir = std::env::temp_dir().join(format!(
            "guest-resources-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }

    fn meminfo_file(dir: &TestDir, text: &str) -> PathBuf {
        let path = dir.0.join("meminfo");
        std::fs::write(&path, text).unwrap();
        path
    }

    async fn response_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn meminfo_total_and_available_are_whole_mib_rounded_down() {
        // 803160 kB is 784.3 MiB and 309812 kB is 302.6 MiB.
        assert_eq!(parse_meminfo(MEMINFO), (Some(784), Some(302)));
    }

    #[test]
    fn meminfo_without_memavailable_still_gives_the_total() {
        assert_eq!(parse_meminfo(MEMINFO_WITHOUT_AVAILABLE), (Some(784), None));
    }

    #[test]
    fn meminfo_value_that_is_not_a_plain_kb_count_is_dropped() {
        for value in [
            "",
            " kB",
            " 803160",
            " 803160 MB",
            " 803160 kB kB",
            " -803160 kB",
            " +803160 kB",
            " 803160.5 kB",
            " 0x10 kB",
            " 99999999999999999999 kB",
        ] {
            let text = format!("MemTotal:{value}\nMemAvailable:     309812 kB\n");
            assert_eq!(parse_meminfo(&text), (None, Some(302)), "{value:?}");
        }
    }

    #[test]
    fn meminfo_reads_only_the_two_exact_keys() {
        let text = "\
MemTotalHuge:     999999 kB
 MemTotal:        999999 kB
memavailable:     999999 kB
no colon here
MemAvailable:       2048 kB
MemAvailable:     999999 kB
";
        assert_eq!(parse_meminfo(text), (None, Some(2)));
        assert_eq!(parse_meminfo(""), (None, None));
    }

    #[test]
    fn filesystem_figures_are_whole_mib_rounded_down() {
        // A 392 MiB filesystem in 4 KiB blocks.
        assert_eq!(filesystem_mib(100_352, 100_352, 4096), Some((392, 0)));
        assert_eq!(filesystem_mib(100_352, 5_000, 4096), Some((392, 372)));
        assert_eq!(filesystem_mib(100_352, 0, 4096), Some((392, 392)));
        // One block short of a MiB rounds down.
        assert_eq!(filesystem_mib(511, 256, 4096), Some((1, 0)));
        assert_eq!(filesystem_mib(0, 0, 4096), Some((0, 0)));
    }

    #[test]
    fn filesystem_figures_reject_counts_that_cannot_be_true() {
        assert_eq!(filesystem_mib(10, 11, 4096), None);
        assert_eq!(filesystem_mib(u64::MAX, 0, 4096), None);
    }

    #[test]
    fn sample_reads_meminfo_and_the_filesystem() {
        let dir = test_dir("sample");
        let sample = sample_from(&meminfo_file(&dir, MEMINFO), &dir.0, SAMPLED_AT.to_string());

        assert_eq!(sample.sampled_at, SAMPLED_AT);
        assert_eq!(sample.memory_total_mib, Some(784));
        assert_eq!(sample.memory_available_mib, Some(302));
        let total = sample.rootfs_total_mib.expect("statvfs on a directory");
        let used = sample.rootfs_used_mib.expect("statvfs on a directory");
        assert!(used <= total, "{used} MiB used of {total} MiB");
    }

    #[test]
    fn sample_keeps_what_it_could_read() {
        let dir = test_dir("partial");
        let missing = dir.0.join("missing");

        // No MemAvailable line, and statvfs fails on a path that is not there.
        let sample = sample_from(
            &meminfo_file(&dir, MEMINFO_WITHOUT_AVAILABLE),
            &missing,
            SAMPLED_AT.to_string(),
        );
        assert_eq!(
            sample,
            GuestResources {
                sampled_at: SAMPLED_AT.to_string(),
                memory_total_mib: Some(784),
                memory_available_mib: None,
                rootfs_total_mib: None,
                rootfs_used_mib: None,
            }
        );

        // No meminfo at all.
        let sample = sample_from(&missing, &missing, SAMPLED_AT.to_string());
        assert_eq!(sample.memory_total_mib, None);
        assert_eq!(sample.memory_available_mib, None);
    }

    #[test]
    fn serialises_every_key_and_null_for_a_figure_it_could_not_read() {
        let full = GuestResources {
            sampled_at: SAMPLED_AT.to_string(),
            memory_total_mib: Some(784),
            memory_available_mib: Some(302),
            rootfs_total_mib: Some(392),
            rootfs_used_mib: Some(372),
        };
        assert_eq!(
            serde_json::to_value(&full).unwrap(),
            json!({
                "sampled_at": SAMPLED_AT,
                "memory_total_mib": 784,
                "memory_available_mib": 302,
                "rootfs_total_mib": 392,
                "rootfs_used_mib": 372,
            })
        );

        let partial = GuestResources {
            memory_available_mib: None,
            rootfs_total_mib: None,
            rootfs_used_mib: None,
            ..full
        };
        assert_eq!(
            serde_json::to_string(&partial).unwrap(),
            r#"{"sampled_at":"2026-12-23T08:00:00.000000+00:00","memory_total_mib":784,"memory_available_mib":null,"rootfs_total_mib":null,"rootfs_used_mib":null}"#
        );
    }

    #[tokio::test]
    async fn endpoint_answers_when_memavailable_is_missing_and_statvfs_fails() {
        let dir = test_dir("endpoint");
        let response = respond(sample_from(
            &meminfo_file(&dir, MEMINFO_WITHOUT_AVAILABLE),
            &dir.0.join("missing"),
            SAMPLED_AT.to_string(),
        ));

        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(
            response_json(response).await,
            json!({
                "sampled_at": SAMPLED_AT,
                "memory_total_mib": 784,
                "memory_available_mib": null,
                "rootfs_total_mib": null,
                "rootfs_used_mib": null,
            })
        );
    }

    #[tokio::test]
    async fn endpoint_reports_this_machine() {
        let claims = crate::jwt::ApiTokenClaims {
            org_id: "test-org".to_string(),
            app_id: "a1b2c3d4-e5f6-7890-abcd-ef1234567890".to_string(),
            instance_id: "instance-test-01".to_string(),
            scopes: vec!["guest-resources:read".to_string()],
            iat: 0,
            exp: u64::MAX,
            deployment_generation: None,
        };
        let response = guest_resources(GuestResourcesAuth(claims)).await;

        assert_eq!(response.status(), 200);
        let body = response_json(response).await;
        let body = body.as_object().expect("a JSON object");
        assert_eq!(body.len(), 5);
        assert!(body["sampled_at"].is_string());
        for figure in [
            "memory_total_mib",
            "memory_available_mib",
            "rootfs_total_mib",
            "rootfs_used_mib",
        ] {
            assert!(
                body[figure].is_u64() || body[figure].is_null(),
                "{figure}: {}",
                body[figure]
            );
        }
    }
}
