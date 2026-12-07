//! Collecting evidence from the TEE device drivers (Linux only).
//!
//! **Untested on real hardware.** These paths follow the Linux kernel UAPI
//! (`include/uapi/linux/sev-guest.h`; the Nitro Secure Module driver,
//! `include/uapi/linux/nsm.h`; the configfs-tsm report interface,
//! `Documentation/ABI/testing/configfs-tsm`) and the request/response
//! encodings of `aws-nitro-enclaves-nsm-api`, but have only been exercised
//! through the pure encode/decode functions in this crate's tests: no Nitro
//! Enclave, SEV-SNP guest or TDX guest was available. On any other OS, or when
//! the device node is absent, they return an error and the gateway falls back
//! to software attestation.
//!
//! Intel TDX quotes come only from configfs-tsm
//! (`/sys/kernel/config/tsm/report/<name>/{inblob,outblob,provider}`, Linux
//! 6.7+ with the `tdx_guest` provider and a host Quote Generation Service);
//! SEV-SNP reports come from `/dev/sev-guest`, with configfs-tsm (provider
//! `sev_guest`) as a fallback.
//!
//! Only the `ioctl(2)` call and configfs access are Linux-specific; the kernel
//! ABI structures are built (and size-checked) on every platform.

use std::ffi::c_void;

/// Path of the Nitro Secure Module device inside an enclave.
pub const NSM_DEVICE: &str = "/dev/nsm";
/// Path of the SEV-SNP guest device.
pub const SEV_GUEST_DEVICE: &str = "/dev/sev-guest";
/// The configfs-tsm report directory (Linux 6.7+).
pub const TSM_REPORT_DIR: &str = "/sys/kernel/config/tsm/report";
/// configfs-tsm `provider` of a TDX guest.
pub const TSM_PROVIDER_TDX: &str = "tdx_guest";
/// configfs-tsm `provider` of an SEV-SNP guest.
pub const TSM_PROVIDER_SEV: &str = "sev_guest";

/// Linux `_IOWR(type, nr, size)` (same encoding on x86_64 and aarch64).
const fn iowr(ty: u32, nr: u32, size: usize) -> u64 {
    (3u64 << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | nr as u64
}

/// `struct nsm_iovec { __u64 addr; __u64 len; }` (layout-identical to the
/// 64-bit `struct iovec` the original out-of-tree driver used).
#[repr(C)]
#[allow(dead_code)] // fields are read by the kernel
struct NsmIovec {
    addr: u64,
    len: u64,
}

/// `struct nsm_raw { struct nsm_iovec request; struct nsm_iovec response; }`
#[repr(C)]
#[allow(dead_code)] // fields are read by the kernel
struct NsmRaw {
    request: NsmIovec,
    response: NsmIovec,
}

/// `NSM_IOCTL_RAW = _IOWR(0x0A, 0x0, struct nsm_raw)`
const NSM_IOCTL_RAW: u64 = iowr(0x0A, 0, std::mem::size_of::<NsmRaw>());
const NSM_RESPONSE_MAX_SIZE: usize = 0x3000;

/// `struct snp_report_req { __u8 user_data[64]; __u32 vmpl; __u8 rsvd[28]; }`
#[repr(C)]
#[allow(dead_code)] // fields are read by the kernel
struct SnpReportReq {
    user_data: [u8; 64],
    vmpl: u32,
    rsvd: [u8; 28],
}

/// `struct snp_report_resp { __u8 data[4000]; }`
#[repr(C)]
struct SnpReportResp {
    data: [u8; 4000],
}

/// `struct snp_guest_request_ioctl { __u8 msg_version; __u64 req_data;
/// __u64 resp_data; union { __u64 exitinfo2; ... }; }`
#[repr(C)]
#[allow(dead_code)] // fields are read by the kernel
struct SnpGuestRequestIoctl {
    msg_version: u8,
    req_data: u64,
    resp_data: u64,
    exitinfo2: u64,
}

/// `SNP_GET_REPORT = _IOWR('S', 0x0, struct snp_guest_request_ioctl)`
const SNP_GET_REPORT: u64 = iowr(b'S' as u32, 0, std::mem::size_of::<SnpGuestRequestIoctl>());

// The ioctl numbers encode these sizes; pin them to the kernel ABI.
const _: () = assert!(std::mem::size_of::<NsmRaw>() == 32);
const _: () = assert!(std::mem::size_of::<SnpReportReq>() == 96);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<SnpGuestRequestIoctl>() == 32);

#[cfg(target_os = "linux")]
// The request parameter is `c_ulong` on glibc and `c_int` on musl.
#[allow(clippy::unnecessary_cast)]
fn ioctl(path: &str, cmd: u64, arg: *mut c_void) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    // SAFETY: `arg` points at a live structure with the layout the driver
    // expects for `cmd`; its embedded pointers reference live buffers.
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), cmd as _, arg) };
    if rc < 0 {
        return Err(format!(
            "{path}: ioctl failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn ioctl(path: &str, _cmd: u64, _arg: *mut c_void) -> Result<(), String> {
    Err(format!(
        "{path}: TEE attestation devices are only available in a Linux guest/enclave"
    ))
}

/// Ask the NSM for an attestation document carrying `nonce` and `user_data`.
/// Returns the COSE_Sign1 document bytes.
pub fn nitro_attestation_document(nonce: &[u8], user_data: &[u8]) -> Result<Vec<u8>, String> {
    let mut req = crate::nitro::nsm_attestation_request(Some(user_data), Some(nonce));
    let mut resp = vec![0u8; NSM_RESPONSE_MAX_SIZE];
    let mut msg = NsmRaw {
        request: NsmIovec {
            addr: req.as_mut_ptr() as u64,
            len: req.len() as u64,
        },
        response: NsmIovec {
            addr: resp.as_mut_ptr() as u64,
            len: resp.len() as u64,
        },
    };
    ioctl(
        NSM_DEVICE,
        NSM_IOCTL_RAW,
        &mut msg as *mut NsmRaw as *mut c_void,
    )?;
    // The driver sets response.len to the number of bytes written.
    resp.truncate((msg.response.len as usize).min(NSM_RESPONSE_MAX_SIZE));
    crate::nitro::nsm_attestation_response(&resp)
}

/// Ask the AMD Secure Processor for an attestation report at `vmpl` whose
/// `REPORT_DATA` is `report_data`, through `/dev/sev-guest` or, failing that,
/// configfs-tsm. Returns the 1184-byte report.
pub fn sev_snp_report(report_data: &[u8; 64], vmpl: u32) -> Result<Vec<u8>, String> {
    sev_snp_report_ioctl(report_data, vmpl).or_else(|ioctl_err| {
        tsm_report(report_data, TSM_PROVIDER_SEV, Some(vmpl))
            .and_then(|r| {
                if r.len() == crate::sev::REPORT_LEN {
                    Ok(r)
                } else {
                    Err(format!(
                        "configfs-tsm returned {} bytes, not an SEV-SNP report",
                        r.len()
                    ))
                }
            })
            .map_err(|tsm_err| format!("{ioctl_err}; configfs-tsm fallback: {tsm_err}"))
    })
}

/// Ask the TDX module (via configfs-tsm and the host's quoting service) for a
/// DCAP quote whose `REPORT_DATA` is `report_data`. Returns the raw quote.
pub fn tdx_quote(report_data: &[u8; 64]) -> Result<Vec<u8>, String> {
    tsm_report(report_data, TSM_PROVIDER_TDX, None)
}

/// One configfs-tsm report request: create a private report directory, check
/// the provider, write `privlevel` (if any) and `inblob`, read `outblob`, and
/// remove the directory. A private directory per request avoids interleaving
/// with other writers; `generation` is still checked to detect one.
pub fn tsm_report(
    report_data: &[u8; 64],
    provider: &str,
    privlevel: Option<u32>,
) -> Result<Vec<u8>, String> {
    if !cfg!(target_os = "linux") {
        return Err(format!(
            "{TSM_REPORT_DIR}: configfs-tsm is only available in a Linux guest"
        ));
    }
    tsm_report_in(
        std::path::Path::new(TSM_REPORT_DIR),
        report_data,
        provider,
        privlevel,
    )
}

fn tsm_report_in(
    root: &std::path::Path,
    report_data: &[u8; 64],
    provider: &str,
    privlevel: Option<u32>,
) -> Result<Vec<u8>, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = root.join(format!(
        "quantawatch-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let result = (|| {
        let path = |f: &str| dir.join(f);
        let read_text = |f: &str| {
            std::fs::read_to_string(path(f))
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("{}: {e}", path(f).display()))
        };
        let write = |f: &str, b: &[u8]| {
            std::fs::write(path(f), b).map_err(|e| format!("{}: {e}", path(f).display()))
        };
        let got = read_text("provider")?;
        if got != provider {
            return Err(format!(
                "configfs-tsm provider is '{got}', expected '{provider}'"
            ));
        }
        let generation = |s: String| {
            s.parse::<u64>()
                .map_err(|_| format!("configfs-tsm generation '{s}' is not a number"))
        };
        let start = generation(read_text("generation")?)?;
        let mut writes = 0u64;
        if let Some(level) = privlevel {
            write("privlevel", level.to_string().as_bytes())?;
            writes += 1;
        }
        write("inblob", report_data)?;
        writes += 1;
        let out = std::fs::read(path("outblob"))
            .map_err(|e| format!("{}: {e}", path("outblob").display()))?;
        let end = generation(read_text("generation")?)?;
        if end != start.wrapping_add(writes) {
            return Err(
                "configfs-tsm report was modified concurrently (generation changed)".into(),
            );
        }
        if out.is_empty() {
            return Err("configfs-tsm returned an empty outblob".into());
        }
        Ok(out)
    })();
    let _ = std::fs::remove_dir(&dir);
    result
}

fn sev_snp_report_ioctl(report_data: &[u8; 64], vmpl: u32) -> Result<Vec<u8>, String> {
    let mut req = SnpReportReq {
        user_data: *report_data,
        vmpl,
        rsvd: [0; 28],
    };
    let mut resp = Box::new(SnpReportResp { data: [0; 4000] });
    let mut io = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: &mut req as *mut SnpReportReq as u64,
        resp_data: resp.as_mut() as *mut SnpReportResp as u64,
        exitinfo2: 0,
    };
    ioctl(
        SEV_GUEST_DEVICE,
        SNP_GET_REPORT,
        &mut io as *mut SnpGuestRequestIoctl as *mut c_void,
    )
    .map_err(|e| {
        format!(
            "SNP_GET_REPORT: {e} (fw_error 0x{:x}, vmm_error 0x{:x}, msg_version {})",
            io.exitinfo2 & 0xffff_ffff,
            io.exitinfo2 >> 32,
            io.msg_version
        )
    })?;
    crate::sev::parse_report_response(&resp.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_the_kernel_uapi() {
        assert_eq!(NSM_IOCTL_RAW, 0xC020_0A00);
        assert_eq!(SNP_GET_REPORT, 0xC020_5300);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn collection_fails_cleanly_off_linux() {
        assert!(nitro_attestation_document(&[0; 32], &[0; 32]).is_err());
        assert!(sev_snp_report(&[0; 64], 0).is_err());
        assert!(tdx_quote(&[0; 64])
            .unwrap_err()
            .contains("only available in a Linux guest"));
    }

    #[test]
    fn tsm_report_rejects_a_wrong_provider_and_cleans_up() {
        // A plain directory standing in for configfs: the provider attribute
        // cannot be created ahead of the request directory, so it is missing.
        let root = std::env::temp_dir().join(format!("qw-tsm-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let e = tsm_report_in(&root, &[0; 64], TSM_PROVIDER_TDX, None).unwrap_err();
        assert!(e.contains("provider"), "{e}");
        // The request directory was removed again.
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
