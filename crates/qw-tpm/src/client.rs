//! Talking to a TPM: transports plus the commands attestation needs (quote,
//! PCR read, EK certificate read, credential activation).
//!
//! Device spec strings (see [`Tpm::open`]):
//! * `""` / `"auto"` — Windows: TPM Base Services; Linux: `/dev/tpmrm0`, then `/dev/tpm0`.
//! * `"tbs"` — Windows TPM Base Services explicitly.
//! * `"/dev/..."` — a TPM character device.
//! * `"swtpm:HOST:PORT"` — a `swtpm socket --tpm2 --server type=tcp,port=PORT`
//!   simulator (MS-simulator wire protocol), for tests and CI.

use crate::ek::{ActivationChallenge, EkEntry, EkInfo, EkKind, EkPublic};
use crate::{
    ak_template, parse_ak_public, pcr_selection, read_pcr_selection, sha256, Buf, PcrValue, Reader,
    TpmError, TpmQuote, DEFAULT_PCRS, TPM_ALG_NULL, TPM_ALG_SHA256,
};

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_SE_POLICY: u8 = 0x01;
const TPMA_NV_OWNERREAD: u32 = 1 << 17;
const TPMA_NV_AUTHREAD: u32 = 1 << 18;
const TPM_PT_MANUFACTURER: u32 = 0x105;
const TPM_PT_NV_BUFFER_MAX: u32 = 0x12C;

const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const CC_ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
const CC_NV_READ: u32 = 0x0000_014E;
const CC_POLICY_SECRET: u32 = 0x0000_0151;
const CC_QUOTE: u32 = 0x0000_0158;
const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const CC_GET_CAPABILITY: u32 = 0x0000_017A;
const CC_PCR_READ: u32 = 0x0000_017E;
const CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
const CC_READ_PUBLIC: u32 = 0x0000_0173;
const CC_START_AUTH_SESSION: u32 = 0x0000_0176;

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

    /// TPM2_CreatePrimary with empty auth: (handle, TPMT_PUBLIC).
    fn create_primary(
        &mut self,
        hierarchy: u32,
        template: &[u8],
    ) -> Result<(u32, Vec<u8>), TpmError> {
        let mut body = Buf::default();
        body.u32(hierarchy)
            .bytes(&Self::empty_pw_auth())
            .u16(4)
            .tpm2b(&[])
            .tpm2b(&[]) // inSensitive: empty userAuth + data
            .tpm2b(template) // inPublic
            .tpm2b(&[]) // outsideInfo
            .u32(0); // creationPCR: none
        let rsp = self.run(
            "TPM2_CreatePrimary",
            Self::header(TPM_ST_SESSIONS, &body.0, CC_CREATE_PRIMARY),
        )?;
        let mut r = Reader::new(&rsp);
        let handle = r.u32()?;
        let _param_size = r.u32()?;
        let public = r.tpm2b()?.to_vec();
        Ok((handle, public))
    }

    /// Create the attestation key. The endorsement hierarchy is tried first:
    /// a primary key there is derived from the TPM's endorsement seed, so the
    /// same template yields the *same* AK every time - a stable identity a
    /// verifier can pin. Falls back to the null hierarchy (ephemeral) when the
    /// platform has set an endorsement password.
    pub fn create_ak(&mut self) -> Result<(u32, Vec<u8>, &'static str), TpmError> {
        let mut last = None;
        for (hier, label) in [(TPM_RH_ENDORSEMENT, "endorsement"), (TPM_RH_NULL, "null")] {
            match self.create_primary(hier, &ak_template()) {
                Ok((handle, public)) => {
                    if let Err(e) = parse_ak_public(&public) {
                        // Not the AK we asked for.
                        self.flush(handle);
                        return Err(e);
                    }
                    return Ok((handle, public, label));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| TpmError::Unavailable("CreatePrimary failed".into())))
    }

    /// TPM2_ReadPublic of a loaded or persistent object.
    pub fn read_public(&mut self, handle: u32) -> Result<Vec<u8>, TpmError> {
        let mut body = Buf::default();
        body.u32(handle);
        let rsp = self.run(
            "TPM2_ReadPublic",
            Self::header(TPM_ST_NO_SESSIONS, &body.0, CC_READ_PUBLIC),
        )?;
        let mut r = Reader::new(&rsp);
        Ok(r.tpm2b()?.to_vec())
    }

    /// Get an endorsement key: the persistent one when it carries the default
    /// template, otherwise derived with TPM2_CreatePrimary (same key - the EK
    /// is a function of the endorsement seed and the template). Returns
    /// (handle, TPMT_PUBLIC, transient: must be flushed).
    pub fn load_ek(&mut self, kind: EkKind) -> Result<(u32, Vec<u8>, bool), TpmError> {
        let handle = kind.persistent_handle();
        if let Ok(public) = self.read_public(handle) {
            if EkPublic::parse(&public)
                .map(|p| p.kind == kind && p.is_default_template())
                .unwrap_or(false)
            {
                return Ok((handle, public, false));
            }
        }
        let (handle, public) = self.create_primary(TPM_RH_ENDORSEMENT, &kind.template())?;
        Ok((handle, public, true))
    }

    /// TPM2_NV_ReadPublic: (attributes, data size).
    pub fn nv_read_public(&mut self, index: u32) -> Result<(u32, u16), TpmError> {
        let mut body = Buf::default();
        body.u32(index);
        let rsp = self.run(
            "TPM2_NV_ReadPublic",
            Self::header(TPM_ST_NO_SESSIONS, &body.0, CC_NV_READ_PUBLIC),
        )?;
        let mut r = Reader::new(&rsp);
        let _size = r.u16()?;
        let _index = r.u32()?;
        let _name_alg = r.u16()?;
        let attributes = r.u32()?;
        let _policy = r.tpm2b()?;
        let data_size = r.u16()?;
        Ok((attributes, data_size))
    }

    /// Read a whole NV index, in chunks the TPM accepts, authorising with the
    /// index's own (empty) auth or, failing that, the owner's.
    pub fn nv_read(&mut self, index: u32) -> Result<Vec<u8>, TpmError> {
        let (attrs, size) = self.nv_read_public(index)?;
        let chunk = self
            .property(TPM_PT_NV_BUFFER_MAX)
            .unwrap_or(512)
            .clamp(64, 1024) as u16;
        let mut auths = Vec::new();
        if attrs & TPMA_NV_AUTHREAD != 0 {
            auths.push(index);
        }
        if attrs & TPMA_NV_OWNERREAD != 0 {
            auths.push(TPM_RH_OWNER);
        }
        let mut last = TpmError::Unavailable(format!(
            "NV index 0x{index:08x} is not readable with index or owner authorisation"
        ));
        for auth in auths {
            let mut out = Vec::with_capacity(size as usize);
            let res = (|| {
                while out.len() < size as usize {
                    let n = chunk.min(size - out.len() as u16);
                    let mut body = Buf::default();
                    body.u32(auth)
                        .u32(index)
                        .bytes(&Self::empty_pw_auth())
                        .u16(n)
                        .u16(out.len() as u16);
                    let rsp = self.run(
                        "TPM2_NV_Read",
                        Self::header(TPM_ST_SESSIONS, &body.0, CC_NV_READ),
                    )?;
                    let mut r = Reader::new(&rsp);
                    let _param_size = r.u32()?;
                    let data = r.tpm2b()?;
                    if data.is_empty() {
                        return Err(TpmError::Malformed("NV_Read returned no data".into()));
                    }
                    out.extend_from_slice(data);
                }
                Ok(())
            })();
            match res {
                Ok(()) => return Ok(out),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// The manufacturer-provisioned EK certificate (DER, NV padding removed),
    /// or `None` when the TPM has none for this key type.
    pub fn read_ek_certificate(&mut self, kind: EkKind) -> Result<Option<Vec<u8>>, TpmError> {
        let index = kind.nv_cert_index();
        if self.nv_read_public(index).is_err() {
            return Ok(None);
        }
        let raw = self.nv_read(index)?;
        Ok(Some(crate::ek::der_prefix(&raw).to_vec()))
    }

    /// Start an unsalted, unbound policy session (SHA-256).
    fn start_policy_session(&mut self) -> Result<u32, TpmError> {
        let mut body = Buf::default();
        body.u32(TPM_RH_NULL) // tpmKey
            .u32(TPM_RH_NULL) // bind
            .tpm2b(&sha256(b"quantawatch policy session nonce")) // nonceCaller
            .tpm2b(&[]) // encryptedSalt
            .u8(TPM_SE_POLICY)
            .u16(TPM_ALG_NULL) // symmetric
            .u16(TPM_ALG_SHA256); // authHash
        let rsp = self.run(
            "TPM2_StartAuthSession",
            Self::header(TPM_ST_NO_SESSIONS, &body.0, CC_START_AUTH_SESSION),
        )?;
        Reader::new(&rsp).u32()
    }

    /// Satisfy the default EK policy: PolicySecret(TPM_RH_ENDORSEMENT).
    fn policy_secret_endorsement(&mut self, session: u32) -> Result<(), TpmError> {
        let mut body = Buf::default();
        body.u32(TPM_RH_ENDORSEMENT)
            .u32(session)
            .bytes(&Self::empty_pw_auth())
            .tpm2b(&[]) // nonceTPM (not needed: no expiration)
            .tpm2b(&[]) // cpHashA
            .tpm2b(&[]) // policyRef
            .u32(0); // expiration
        self.run(
            "TPM2_PolicySecret",
            Self::header(TPM_ST_SESSIONS, &body.0, CC_POLICY_SECRET),
        )?;
        Ok(())
    }

    /// TPM2_ActivateCredential: the AK (password auth) and the EK (the policy
    /// session, consumed by this command) recover the credential.
    fn activate(
        &mut self,
        ak: u32,
        ek: u32,
        session: u32,
        blob: &[u8],
        secret: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        let mut auth = Buf::default();
        auth.u32(TPM_RS_PW).tpm2b(&[]).u8(0).tpm2b(&[]); // AK: empty password
        auth.u32(session)
            .tpm2b(&sha256(b"quantawatch activation nonce"))
            .u8(0) // continueSession clear: the TPM flushes it
            .tpm2b(&[]); // EK: policy, no HMAC
        let mut body = Buf::default();
        body.u32(ak)
            .u32(ek)
            .u32(auth.0.len() as u32)
            .bytes(&auth.0)
            .tpm2b(blob)
            .tpm2b(secret);
        let rsp = self.run(
            "TPM2_ActivateCredential",
            Self::header(TPM_ST_SESSIONS, &body.0, CC_ACTIVATE_CREDENTIAL),
        )?;
        let mut r = Reader::new(&rsp);
        let _param_size = r.u32()?;
        Ok(r.tpm2b()?.to_vec())
    }

    fn activate_with_ek(
        &mut self,
        ak: u32,
        kind: EkKind,
        blob: &[u8],
        secret: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        let (ek, _, transient) = self.load_ek(kind)?;
        let result = self.start_policy_session().and_then(|session| {
            let r = self
                .policy_secret_endorsement(session)
                .and_then(|_| self.activate(ak, ek, session, blob, secret));
            if r.is_err() {
                self.flush(session);
            }
            r
        });
        if transient {
            self.flush(ek);
        }
        result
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
    pub fn quote(&mut self, ak: u32, nonce: &[u8], pcrs: &[u8]) -> Result<QuoteParts, TpmError> {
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

    /// A TPM_CAP_TPM_PROPERTIES value.
    pub fn property(&mut self, property: u32) -> Option<u32> {
        let mut body = Buf::default();
        body.u32(6) // TPM_CAP_TPM_PROPERTIES
            .u32(property)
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
        let prop = r.u32().ok()?;
        if prop != property {
            return None;
        }
        r.u32().ok()
    }

    /// TPM_PT_MANUFACTURER as its 4-character vendor ID.
    pub fn manufacturer(&mut self) -> Option<String> {
        let v = self.property(TPM_PT_MANUFACTURER)?.to_be_bytes();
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

/// Everything a verifier needs to certify this machine's AK: the AK public
/// area plus each endorsement key and its NV certificate, if any.
pub fn read_endorsement(device: &str) -> Result<EkInfo, TpmError> {
    let mut tpm = Tpm::open(device)?;
    let (ak, ak_public, hierarchy) = tpm.create_ak()?;
    tpm.flush(ak);
    let mut endorsement_keys = Vec::new();
    let mut last = None;
    for kind in [EkKind::Rsa, EkKind::Ecc] {
        let certificate = tpm
            .read_ek_certificate(kind)
            .ok()
            .flatten()
            .map(hex::encode);
        match tpm.load_ek(kind) {
            Ok((handle, public, transient)) => {
                if transient {
                    tpm.flush(handle);
                }
                endorsement_keys.push(EkEntry {
                    kind,
                    public: hex::encode(public),
                    certificate,
                });
            }
            Err(e) => last = Some(e),
        }
    }
    if endorsement_keys.is_empty() {
        return Err(last.unwrap_or_else(|| TpmError::Unavailable("no endorsement key".into())));
    }
    Ok(EkInfo {
        ak_public: hex::encode(ak_public),
        hierarchy: hierarchy.into(),
        manufacturer: tpm.manufacturer(),
        device: tpm.device(),
        endorsement_keys,
    })
}

/// Answer a verifier's credential-activation challenge with this TPM.
pub fn activate_credential(
    device: &str,
    challenge: &ActivationChallenge,
) -> Result<Vec<u8>, TpmError> {
    let blob = hex::decode(&challenge.credential_blob)
        .map_err(|_| TpmError::Malformed("credentialBlob is not hex".into()))?;
    let secret = hex::decode(&challenge.encrypted_secret)
        .map_err(|_| TpmError::Malformed("encryptedSecret is not hex".into()))?;
    if blob.len() > 1024 || secret.len() > 1024 {
        return Err(TpmError::Malformed(
            "activation challenge is too large".into(),
        ));
    }
    let mut tpm = Tpm::open(device)?;
    let (ak, _, _) = tpm.create_ak()?;
    let result = tpm.activate_with_ek(ak, challenge.ek_kind, &blob, &secret);
    tpm.flush(ak);
    result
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

    /// Credential activation against a real TPM, for every EK it has: the
    /// software MakeCredential must be recoverable by TPM2_ActivateCredential
    /// for this AK, and not for a different object name. With QW_TEST_EK_ROOTS
    /// (a vendor CA file or directory) it also runs the full enrollment.
    #[test]
    fn real_tpm_activates_credentials() {
        let Ok(dev) = std::env::var("QW_TEST_TPM") else {
            return;
        };
        let info = read_endorsement(&dev).unwrap_or_else(|e| panic!("EK info on {dev}: {e}"));
        let ak = hex::decode(&info.ak_public).unwrap();
        let mut blocked = false;
        for entry in &info.endorsement_keys {
            eprintln!(
                "{} EK: {}",
                entry.kind,
                entry
                    .certificate
                    .as_ref()
                    .map_or("no certificate in NV".into(), |c| {
                        crate::ek::describe_certificate(&hex::decode(c).unwrap())
                    })
            );
            let ek = EkPublic::parse(&hex::decode(&entry.public).unwrap()).unwrap();
            let secret = sha256(b"activation test secret");
            let (blob, enc) =
                crate::ek::make_credential(&ek, &crate::object_name(&ak), &secret).unwrap();
            let challenge = ActivationChallenge {
                ek_kind: entry.kind,
                credential_blob: hex::encode(&blob),
                encrypted_secret: hex::encode(&enc),
            };
            let got = match activate_credential(&dev, &challenge) {
                Ok(got) => got,
                Err(e) if e.is_blocked() => {
                    eprintln!("{} EK: ActivateCredential skipped: {e}", entry.kind);
                    blocked = true;
                    continue;
                }
                Err(e) => panic!("{} ActivateCredential: {e}", entry.kind),
            };
            assert_eq!(
                got,
                secret.to_vec(),
                "{} EK recovered the wrong secret",
                entry.kind
            );
            eprintln!("{} EK: credential activation OK", entry.kind);

            // Bound to some other object's name: the TPM must refuse.
            let (blob, enc) =
                crate::ek::make_credential(&ek, &crate::object_name(b"not the AK"), &secret)
                    .unwrap();
            let wrong = ActivationChallenge {
                ek_kind: entry.kind,
                credential_blob: hex::encode(&blob),
                encrypted_secret: hex::encode(&enc),
            };
            assert!(
                activate_credential(&dev, &wrong).is_err(),
                "{} EK activated a credential bound to another name",
                entry.kind
            );
        }
        if blocked {
            return;
        }

        if let Ok(roots) = std::env::var("QW_TEST_EK_ROOTS") {
            let store = crate::EkTrustStore::load(std::path::Path::new(&roots)).unwrap();
            let (challenge, pending) = crate::begin_enrollment(&info, &store, None, &dev)
                .unwrap_or_else(|e| panic!("{e}"));
            let secret = activate_credential(&dev, &challenge).unwrap();
            let record = crate::finish_enrollment(
                pending,
                &crate::ActivationResponse {
                    secret: hex::encode(secret),
                },
            )
            .unwrap();
            eprintln!(
                "enrolled AK {} via {} EK, chain {:?}",
                record.ak_fingerprint, record.ek_kind, record.ek_certificate.chain
            );
        }
    }
}
