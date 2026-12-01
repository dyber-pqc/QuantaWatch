//! Talking to a TPM: transports plus the five commands attestation needs.
//!
//! Device spec strings (see [`Tpm::open`]):
//! * `""` / `"auto"` — Windows: TPM Base Services; Linux: `/dev/tpmrm0`, then `/dev/tpm0`.
//! * `"tbs"` — Windows TPM Base Services explicitly.
//! * `"/dev/..."` — a TPM character device.
//! * `"swtpm:HOST:PORT"` — a `swtpm socket --tpm2 --server type=tcp,port=PORT`
//!   simulator (MS-simulator wire protocol), for tests and CI.

use crate::{
    ak_template, parse_ak_public, pcr_selection, read_pcr_selection, Buf, PcrValue, Reader,
    TpmError, TpmQuote, DEFAULT_PCRS, TPM_ALG_NULL, TPM_ALG_SHA256,
};

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
const TPM_RH_NULL: u32 = 0x4000_0007;

const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const CC_QUOTE: u32 = 0x0000_0158;
const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const CC_GET_CAPABILITY: u32 = 0x0000_017A;
const CC_PCR_READ: u32 = 0x0000_017E;

trait Transport: Send {
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError>;
    fn name(&self) -> String;
}

// ---- Linux / Unix character device ----
#[cfg(unix)]
struct DevTransport {
    path: String,
    file: std::fs::File,
}

#[cfg(unix)]
impl Transport for DevTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        use std::io::{Read, Write};
        self.file.write_all(cmd)?;
        let mut buf = vec![0u8; 4096];
        let n = self.file.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
    fn name(&self) -> String {
        self.path.clone()
    }
}

// ---- Windows TPM Base Services ----
#[cfg(windows)]
mod tbs {
    use std::ffi::c_void;

    #[repr(C)]
    pub struct TbsContextParams2 {
        pub version: u32,
        pub flags: u32,
    }
    pub const TBS_CONTEXT_VERSION_TWO: u32 = 2;
    pub const INCLUDE_TPM20: u32 = 1 << 2;
    pub const TBS_COMMAND_LOCALITY_ZERO: u32 = 0;
    pub const TBS_COMMAND_PRIORITY_NORMAL: u32 = 200;

    #[link(name = "tbs")]
    extern "system" {
        pub fn Tbsi_Context_Create(params: *const TbsContextParams2, ctx: *mut *mut c_void) -> u32;
        pub fn Tbsip_Submit_Command(
            ctx: *mut c_void,
            locality: u32,
            priority: u32,
            cmd: *const u8,
            cmd_len: u32,
            rsp: *mut u8,
            rsp_len: *mut u32,
        ) -> u32;
        pub fn Tbsip_Context_Close(ctx: *mut c_void) -> u32;
    }
}

#[cfg(windows)]
struct TbsTransport {
    ctx: *mut std::ffi::c_void,
}

// The TBS context handle may be used from any thread; access is serialised by
// `&mut self`.
#[cfg(windows)]
unsafe impl Send for TbsTransport {}

#[cfg(windows)]
impl TbsTransport {
    fn open() -> Result<Self, TpmError> {
        let params = tbs::TbsContextParams2 {
            version: tbs::TBS_CONTEXT_VERSION_TWO,
            flags: tbs::INCLUDE_TPM20,
        };
        let mut ctx = std::ptr::null_mut();
        // SAFETY: params is a valid TBS_CONTEXT_PARAMS2 and ctx a valid out pointer.
        let rc = unsafe { tbs::Tbsi_Context_Create(&params, &mut ctx) };
        if rc != 0 {
            return Err(TpmError::Unavailable(format!(
                "Tbsi_Context_Create failed: 0x{rc:08x} (no TPM 2.0, or TBS service stopped)"
            )));
        }
        Ok(Self { ctx })
    }
}

#[cfg(windows)]
impl Transport for TbsTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut buf = vec![0u8; 4096];
        let mut len = buf.len() as u32;
        // SAFETY: cmd/buf are valid for their stated lengths; ctx is open.
        let rc = unsafe {
            tbs::Tbsip_Submit_Command(
                self.ctx,
                tbs::TBS_COMMAND_LOCALITY_ZERO,
                tbs::TBS_COMMAND_PRIORITY_NORMAL,
                cmd.as_ptr(),
                cmd.len() as u32,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(TpmError::Unavailable(format!(
                "Tbsip_Submit_Command failed: 0x{rc:08x} (the command may be blocked for this user by TBS policy)"
            )));
        }
        buf.truncate(len as usize);
        Ok(buf)
    }
    fn name(&self) -> String {
        "tbs".into()
    }
}

#[cfg(windows)]
impl Drop for TbsTransport {
    fn drop(&mut self) {
        // SAFETY: ctx came from Tbsi_Context_Create and is closed exactly once.
        unsafe {
            tbs::Tbsip_Context_Close(self.ctx);
        }
    }
}

// ---- swtpm / MS simulator over TCP ----
struct SimTransport {
    addr: String,
    stream: std::net::TcpStream,
}

impl Transport for SimTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        use std::io::{Read, Write};
        let mut msg = Buf::default();
        msg.u32(8) // TPM_SEND_COMMAND
            .u8(0) // locality
            .u32(cmd.len() as u32)
            .bytes(cmd);
        self.stream.write_all(&msg.0)?;
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len)?;
        let mut rsp = vec![0u8; u32::from_be_bytes(len) as usize];
        self.stream.read_exact(&mut rsp)?;
        let mut ack = [0u8; 4];
        self.stream.read_exact(&mut ack)?;
        Ok(rsp)
    }
    fn name(&self) -> String {
        format!("swtpm:{}", self.addr)
    }
}

/// (TPMS_ATTEST, ECDSA r, ECDSA s) as returned by TPM2_Quote.
pub type QuoteParts = (Vec<u8>, Vec<u8>, Vec<u8>);

/// An open TPM.
pub struct Tpm {
    t: Box<dyn Transport>,
}

impl Tpm {
    pub fn open(spec: &str) -> Result<Self, TpmError> {
        let spec = spec.trim();
        if let Some(addr) = spec.strip_prefix("swtpm:") {
            let stream = std::net::TcpStream::connect(addr)
                .map_err(|e| TpmError::Unavailable(format!("swtpm at {addr}: {e}")))?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
            return Ok(Self {
                t: Box::new(SimTransport {
                    addr: addr.to_string(),
                    stream,
                }),
            });
        }
        #[cfg(windows)]
        {
            if spec.is_empty() || spec == "auto" || spec == "tbs" {
                return Ok(Self {
                    t: Box::new(TbsTransport::open()?),
                });
            }
            Err(TpmError::Unavailable(format!(
                "unsupported TPM device '{spec}' on Windows (use tbs or swtpm:HOST:PORT)"
            )))
        }
        #[cfg(unix)]
        {
            let candidates: Vec<&str> = if spec.is_empty() || spec == "auto" {
                vec!["/dev/tpmrm0", "/dev/tpm0"]
            } else {
                vec![spec]
            };
            let mut last = String::from("no TPM device found");
            for path in candidates {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                {
                    Ok(file) => {
                        return Ok(Self {
                            t: Box::new(DevTransport {
                                path: path.to_string(),
                                file,
                            }),
                        })
                    }
                    Err(e) => last = format!("{path}: {e}"),
                }
            }
            Err(TpmError::Unavailable(last))
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(TpmError::Unavailable(
                "no TPM transport on this platform".into(),
            ))
        }
    }

    pub fn device(&self) -> String {
        self.t.name()
    }

    /// Send a command, check the response code, return the bytes after the
    /// 10-byte response header.
    fn run(&mut self, name: &'static str, cmd: Vec<u8>) -> Result<Vec<u8>, TpmError> {
        let rsp = self.t.transact(&cmd)?;
        if rsp.len() < 10 {
            return Err(TpmError::Malformed(format!("{name}: short response")));
        }
        let code = u32::from_be_bytes([rsp[6], rsp[7], rsp[8], rsp[9]]);
        if code != 0 {
            return Err(TpmError::Command {
                command: name,
                code,
            });
        }
        Ok(rsp[10..].to_vec())
    }

    fn header(tag: u16, body: &[u8], cc: u32) -> Vec<u8> {
        let mut b = Buf::default();
        b.u16(tag).u32((10 + body.len()) as u32).u32(cc).bytes(body);
        b.0
    }

    /// Password session with an empty password (the AK and the hierarchies we
    /// use carry no authValue).
    fn empty_pw_auth() -> Vec<u8> {
        let mut a = Buf::default();
        a.u32(9).u32(TPM_RS_PW).tpm2b(&[]).u8(0).tpm2b(&[]);
        a.0
    }

    /// Create the attestation key. The endorsement hierarchy is tried first:
    /// a primary key there is derived from the TPM's endorsement seed, so the
    /// same template yields the *same* AK every time - a stable identity a
    /// verifier can pin. Falls back to the null hierarchy (ephemeral) when the
    /// platform has set an endorsement password.
    pub fn create_ak(&mut self) -> Result<(u32, Vec<u8>, &'static str), TpmError> {
        let mut last = None;
        for (hier, label) in [(TPM_RH_ENDORSEMENT, "endorsement"), (TPM_RH_NULL, "null")] {
            let tmpl = ak_template();
            let mut body = Buf::default();
            body.u32(hier)
                .bytes(&Self::empty_pw_auth())
                .u16(4)
                .tpm2b(&[])
                .tpm2b(&[]) // inSensitive: empty userAuth + data
                .tpm2b(&tmpl) // inPublic
                .tpm2b(&[]) // outsideInfo
                .u32(0); // creationPCR: none
            match self.run(
                "TPM2_CreatePrimary",
                Self::header(TPM_ST_SESSIONS, &body.0, CC_CREATE_PRIMARY),
            ) {
                Ok(rsp) => {
                    let mut r = Reader::new(&rsp);
                    let handle = r.u32()?;
                    let _param_size = r.u32()?;
                    let public = r.tpm2b()?.to_vec();
                    parse_ak_public(&public)?; // sanity: it is the AK we asked for
                    return Ok((handle, public, label));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| TpmError::Unavailable("CreatePrimary failed".into())))
    }

    pub fn flush(&mut self, handle: u32) {
        let mut body = Buf::default();
        body.u32(handle);
        let _ = self.run(
            "TPM2_FlushContext",
            Self::header(TPM_ST_NO_SESSIONS, &body.0, CC_FLUSH_CONTEXT),
        );
    }

    /// Read SHA-256 PCR values (re-reading any the TPM did not return in one go).
    pub fn pcr_read(&mut self, pcrs: &[u8]) -> Result<Vec<PcrValue>, TpmError> {
        let mut out: Vec<PcrValue> = Vec::new();
        let mut want: Vec<u8> = pcrs.to_vec();
        for _ in 0..pcrs.len().max(1) {
            if want.is_empty() {
                break;
            }
            let body = pcr_selection(&want);
            let rsp = self.run(
                "TPM2_PCR_Read",
                Self::header(TPM_ST_NO_SESSIONS, &body, CC_PCR_READ),
            )?;
            let mut r = Reader::new(&rsp);
            let _counter = r.u32()?;
            let sel = read_pcr_selection(&mut r)?;
            let n = r.u32()? as usize;
            let got: Vec<u8> = sel
                .into_iter()
                .filter(|(alg, _)| *alg == TPM_ALG_SHA256)
                .flat_map(|(_, i)| i)
                .collect();
            if got.is_empty() || n != got.len() {
                return Err(TpmError::Malformed(
                    "PCR_Read returned no SHA-256 values".into(),
                ));
            }
            for idx in got {
                let v = r.tpm2b()?;
                out.push(PcrValue {
                    index: idx,
                    value: hex::encode(v),
                });
                want.retain(|w| *w != idx);
            }
        }
        if !want.is_empty() {
            return Err(TpmError::Malformed(format!("PCRs {want:?} not readable")));
        }
        out.sort_by_key(|p| p.index);
        Ok(out)
    }

    /// TPM2_Quote: (attest, r, s).
    pub fn quote(
        &mut self,
        ak: u32,
        nonce: &[u8],
        pcrs: &[u8],
    ) -> Result<QuoteParts, TpmError> {
        let mut body = Buf::default();
        body.u32(ak)
            .bytes(&Self::empty_pw_auth())
            .tpm2b(nonce)
            .u16(TPM_ALG_NULL) // use the key's own scheme (ECDSA-SHA256)
            .bytes(&pcr_selection(pcrs));
        let rsp = self.run(
            "TPM2_Quote",
            Self::header(TPM_ST_SESSIONS, &body.0, CC_QUOTE),
        )?;
        let mut r = Reader::new(&rsp);
        let _param_size = r.u32()?;
        let attest = r.tpm2b()?.to_vec();
        let _sig_alg = r.u16()?;
        let _hash = r.u16()?;
        let sr = r.tpm2b()?.to_vec();
        let ss = r.tpm2b()?.to_vec();
        Ok((attest, sr, ss))
    }

    /// TPM_PT_MANUFACTURER as its 4-character vendor ID.
    pub fn manufacturer(&mut self) -> Option<String> {
        let mut body = Buf::default();
        body.u32(6) // TPM_CAP_TPM_PROPERTIES
            .u32(0x105) // TPM_PT_MANUFACTURER
            .u32(1);
        let rsp = self
            .run(
                "TPM2_GetCapability",
                Self::header(TPM_ST_NO_SESSIONS, &body.0, CC_GET_CAPABILITY),
            )
            .ok()?;
        let mut r = Reader::new(&rsp);
        let _more = r.u8().ok()?;
        let _cap = r.u32().ok()?;
        let count = r.u32().ok()?;
        if count == 0 {
            return None;
        }
        let _prop = r.u32().ok()?;
        let v = r.u32().ok()?.to_be_bytes();
        let s: String = v
            .iter()
            .filter(|c| c.is_ascii_graphic())
            .map(|&c| c as char)
            .collect();
        (!s.is_empty()).then_some(s)
    }
}

/// Open the TPM, create the AK, quote PCRs 0-7 with `nonce`, read the PCR
/// values, and flush the AK.
pub fn produce_quote(device: &str, nonce: &[u8]) -> Result<TpmQuote, TpmError> {
    let mut tpm = Tpm::open(device)?;
    let (ak, public, hierarchy) = tpm.create_ak()?;
    let result = (|| {
        let (attest, r, s) = tpm.quote(ak, nonce, &DEFAULT_PCRS)?;
        let pcrs = tpm.pcr_read(&DEFAULT_PCRS)?;
        Ok::<_, TpmError>((attest, r, s, pcrs))
    })();
    tpm.flush(ak);
    let (attest, r, s, pcrs) = result?;
    let manufacturer = tpm.manufacturer();
    Ok(TpmQuote {
        ak_public: hex::encode(public),
        attest: hex::encode(attest),
        signature_r: hex::encode(r),
        signature_s: hex::encode(s),
        pcr_bank: "sha256".into(),
        pcrs,
        hierarchy: hierarchy.into(),
        device: tpm.device(),
        manufacturer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs against a real TPM when QW_TEST_TPM is set ("auto", "tbs",
    /// "/dev/tpmrm0" or "swtpm:127.0.0.1:2321"); a no-op otherwise.
    #[test]
    fn real_tpm_quote_verifies() {
        let Ok(dev) = std::env::var("QW_TEST_TPM") else {
            return;
        };
        let nonce = crate::sha256(b"quantawatch real-tpm test");
        let q = produce_quote(&dev, &nonce).unwrap_or_else(|e| panic!("quote on {dev}: {e}"));
        eprintln!(
            "TPM {:?} via {} ({} hierarchy), {} PCRs",
            q.manufacturer,
            q.device,
            q.hierarchy,
            q.pcrs.len()
        );
        let v = crate::verify_quote(&q, &nonce).expect("real quote verifies");
        eprintln!("AK fingerprint {}", v.ak_fingerprint);
        // A second quote under the endorsement hierarchy reuses the same AK.
        if q.hierarchy == "endorsement" {
            let q2 = produce_quote(&dev, &nonce).unwrap();
            assert_eq!(q.ak_public, q2.ak_public, "endorsement AK must be stable");
        }
    }
}
