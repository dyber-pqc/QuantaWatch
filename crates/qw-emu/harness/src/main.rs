//! QuantaWatch emulation harness: a UEFI application QuantaWatch boots in an
//! emulated machine (QuantaVirt QEMU with EDK II firmware).
//!
//! It reads `\QW\JOB.TXT` from the volume it was loaded from and runs each
//! line, reporting on the console (which the emulator connects to a serial
//! port) in lines that start with `QWH:`:
//!
//! * `VERIFY <path>` - load the image with `LoadImage` from a buffer, which
//!   makes the firmware's Secure Boot verifier decide on it, and report the
//!   status (`0` = admitted). Nothing is started.
//! * `DRIVER <n> <seconds> <path>` - load and start a firmware driver under
//!   a watchdog, reporting each protocol it looks up and each protocol it
//!   installs.
//! * `SECDRV <path>` - load and start an image's own security driver (the
//!   one that provides the Security2 architectural protocol) and keep the
//!   Security2 interface it installs; then signal End of DXE, which that
//!   driver waits for before it judges third-party images.
//! * `VVERIFY <path>` - ask that interface's `FileAuthentication` about the
//!   file, so the image's own verifier decides, and report the status.
//!
//! Then it reports `QWH:DONE` and powers the machine off.

#![no_std]
#![no_main]
#![allow(static_mut_refs, private_interfaces, dead_code)]

use core::ffi::c_void;
use core::ptr::{null, null_mut};

type Status = usize;
type Handle = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid(u32, u16, u16, [u8; 8]);

#[repr(C)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemTable {
    hdr: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    con_in: *mut c_void,
    console_out_handle: Handle,
    con_out: *mut TextOut,
    std_err_handle: Handle,
    std_err: *mut c_void,
    runtime: *mut RuntimeServices,
    boot: *mut BootServices,
}

#[repr(C)]
struct TextOut {
    reset: usize,
    output_string: extern "efiapi" fn(*mut TextOut, *const u16) -> Status,
}

#[repr(C)]
struct RuntimeServices {
    hdr: TableHeader,
    f: [usize; 14],
}
const RT_GET_VARIABLE: usize = 6;
const RT_RESET_SYSTEM: usize = 10;

#[repr(C)]
struct BootServices {
    hdr: TableHeader,
    f: [usize; 44],
}
const BS_ALLOCATE_POOL: usize = 5;
const BS_FREE_POOL: usize = 6;
const BS_SIGNAL_EVENT: usize = 10;
const BS_CLOSE_EVENT: usize = 11;
const BS_INSTALL_PROTOCOL_INTERFACE: usize = 13;
const BS_HANDLE_PROTOCOL: usize = 16;
const BS_REGISTER_PROTOCOL_NOTIFY: usize = 18;
const BS_LOCATE_HANDLE: usize = 19;
const BS_LOAD_IMAGE: usize = 22;
const BS_START_IMAGE: usize = 23;
const BS_UNLOAD_IMAGE: usize = 25;
const BS_SET_WATCHDOG: usize = 29;
const BS_OPEN_PROTOCOL: usize = 32;
const BS_PROTOCOLS_PER_HANDLE: usize = 35;
const BS_LOCATE_HANDLE_BUFFER: usize = 36;
const BS_LOCATE_PROTOCOL: usize = 37;
const BS_CALCULATE_CRC32: usize = 40;
const BS_CREATE_EVENT_EX: usize = 43;

const LOADED_IMAGE: Guid = Guid(0x5b1b31a1, 0x9562, 0x11d2, [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const SIMPLE_FS: Guid = Guid(0x964e5b22, 0x6459, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const FILE_INFO: Guid = Guid(0x09576e92, 0x6d3f, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const SECURITY2_ARCH: Guid = Guid(0x94ab2f58, 0x1438, 0x4ef1, [0x91, 0x52, 0x18, 0x94, 0x1a, 0x3a, 0x0e, 0x68]);
const END_OF_DXE: Guid = Guid(0x02ce967a, 0xdd7e, 0x4ffc, [0x9e, 0xe7, 0x81, 0x0c, 0xf0, 0x47, 0x08, 0x80]);
const GLOBAL_VARIABLE: Guid = Guid(0x8be4df61, 0x93ca, 0x11d2, [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]);

#[repr(C)]
struct LoadedImage {
    revision: u32,
    parent: Handle,
    system_table: *mut SystemTable,
    device: Handle,
}

#[repr(C)]
struct SimpleFs {
    revision: u64,
    open_volume: extern "efiapi" fn(*mut SimpleFs, *mut *mut File) -> Status,
}

#[repr(C)]
struct File {
    revision: u64,
    open: extern "efiapi" fn(*mut File, *mut *mut File, *const u16, u64, u64) -> Status,
    close: extern "efiapi" fn(*mut File) -> Status,
    delete: usize,
    read: extern "efiapi" fn(*mut File, *mut usize, *mut c_void) -> Status,
    write: usize,
    get_position: usize,
    set_position: usize,
    get_info: extern "efiapi" fn(*mut File, *const Guid, *mut usize, *mut c_void) -> Status,
}

#[repr(C)]
struct Security2 {
    file_authentication: extern "efiapi" fn(*const Security2, *const c_void, *mut c_void, usize, u8) -> Status,
}

static mut ST: *mut SystemTable = null_mut();
/// The Security2 interface the image's own security driver installed.
static mut VENDOR: *const Security2 = null();
static mut ORIG: [usize; 44] = [0; 44];
static mut TRACING: bool = false;
static mut DRIVER: u32 = 0;
/// Protocol lookups already reported for the current driver.
static mut SEEN: [(u8, Guid); 128] = [(0, Guid(0, 0, 0, [0; 8])); 128];
static mut SEEN_N: usize = 0;

fn bs() -> &'static mut BootServices {
    unsafe { &mut *(*ST).boot }
}

macro_rules! call {
    ($idx:expr, fn($($t:ty),*), $($a:expr),*) => {{
        let f: extern "efiapi" fn($($t),*) -> Status = unsafe { core::mem::transmute(ORIG[$idx]) };
        f($($a),*)
    }};
}

// ------------------------------------------------------------------ output

struct Line {
    buf: [u16; 400],
    n: usize,
}

impl Line {
    fn new() -> Self {
        let mut l = Line { buf: [0; 400], n: 0 };
        l.s("QWH:");
        l
    }
    fn s(&mut self, s: &str) -> &mut Self {
        for b in s.bytes() {
            self.c(b);
        }
        self
    }
    fn c(&mut self, b: u8) -> &mut Self {
        if self.n < self.buf.len() - 3 {
            self.buf[self.n] = u16::from(b);
            self.n += 1;
        }
        self
    }
    fn u16s(&mut self, s: *const u16) -> &mut Self {
        if !s.is_null() {
            let mut i = 0;
            loop {
                let c = unsafe { *s.add(i) };
                if c == 0 || i > 120 {
                    break;
                }
                self.c(if c < 0x80 { c as u8 } else { b'?' });
                i += 1;
            }
        }
        self
    }
    fn hex(&mut self, v: u64, digits: u32) -> &mut Self {
        for i in (0..digits).rev() {
            self.c(b"0123456789abcdef"[((v >> (i * 4)) & 0xf) as usize]);
        }
        self
    }
    fn num(&mut self, mut v: u64) -> &mut Self {
        let mut d = [0u8; 20];
        let mut i = 0;
        loop {
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            i += 1;
            if v == 0 {
                break;
            }
        }
        while i > 0 {
            i -= 1;
            self.c(d[i]);
        }
        self
    }
    fn guid(&mut self, g: &Guid) -> &mut Self {
        self.hex(u64::from(g.0), 8).c(b'-').hex(u64::from(g.1), 4).c(b'-').hex(u64::from(g.2), 4).c(b'-');
        for (i, b) in g.3.iter().enumerate() {
            if i == 2 {
                self.c(b'-');
            }
            self.hex(u64::from(*b), 2);
        }
        self
    }
    fn status(&mut self, s: Status) -> &mut Self {
        self.hex(s as u64, 16)
    }
    fn emit(&mut self) {
        self.buf[self.n] = u16::from(b'\r');
        self.buf[self.n + 1] = u16::from(b'\n');
        self.buf[self.n + 2] = 0;
        unsafe {
            let out = (*ST).con_out;
            ((*out).output_string)(out, self.buf.as_ptr());
        }
        self.n = 4;
    }
}

// ------------------------------------------------------------------ tracing

fn note(kind: u8, name: &str, g: *const Guid, status: Status) {
    unsafe {
        if !TRACING || g.is_null() {
            return;
        }
        let g = *g;
        for i in 0..SEEN_N {
            if SEEN[i].0 == kind && SEEN[i].1 == g {
                return;
            }
        }
        if SEEN_N < SEEN.len() {
            SEEN[SEEN_N] = (kind, g);
            SEEN_N += 1;
        }
        TRACING = false;
        Line::new().s("DRV ").num(u64::from(DRIVER)).s(" CALL ").s(name).c(b' ').guid(&g).c(b' ').status(status).emit();
        TRACING = true;
    }
}

extern "efiapi" fn h_locate_protocol(p: *const Guid, reg: *mut c_void, i: *mut *mut c_void) -> Status {
    let s = call!(BS_LOCATE_PROTOCOL, fn(*const Guid, *mut c_void, *mut *mut c_void), p, reg, i);
    note(1, "LocateProtocol", p, s);
    s
}
extern "efiapi" fn h_handle_protocol(h: Handle, p: *const Guid, i: *mut *mut c_void) -> Status {
    let s = call!(BS_HANDLE_PROTOCOL, fn(Handle, *const Guid, *mut *mut c_void), h, p, i);
    note(2, "HandleProtocol", p, s);
    s
}
extern "efiapi" fn h_open_protocol(h: Handle, p: *const Guid, i: *mut *mut c_void, a: Handle, c: Handle, attr: u32) -> Status {
    let s = call!(BS_OPEN_PROTOCOL, fn(Handle, *const Guid, *mut *mut c_void, Handle, Handle, u32), h, p, i, a, c, attr);
    note(3, "OpenProtocol", p, s);
    s
}
extern "efiapi" fn h_locate_handle_buffer(t: u32, p: *const Guid, k: *mut c_void, n: *mut usize, b: *mut *mut Handle) -> Status {
    let s = call!(BS_LOCATE_HANDLE_BUFFER, fn(u32, *const Guid, *mut c_void, *mut usize, *mut *mut Handle), t, p, k, n, b);
    note(4, "LocateHandleBuffer", p, s);
    s
}
extern "efiapi" fn h_locate_handle(t: u32, p: *const Guid, k: *mut c_void, n: *mut usize, b: *mut Handle) -> Status {
    let s = call!(BS_LOCATE_HANDLE, fn(u32, *const Guid, *mut c_void, *mut usize, *mut Handle), t, p, k, n, b);
    note(5, "LocateHandle", p, s);
    s
}
extern "efiapi" fn h_register_notify(p: *const Guid, e: *mut c_void, r: *mut *mut c_void) -> Status {
    let s = call!(BS_REGISTER_PROTOCOL_NOTIFY, fn(*const Guid, *mut c_void, *mut *mut c_void), p, e, r);
    note(6, "RegisterProtocolNotify", p, s);
    s
}

fn hook() {
    let b = bs();
    unsafe {
        ORIG = b.f;
    }
    b.f[BS_LOCATE_PROTOCOL] = h_locate_protocol as *const () as usize;
    b.f[BS_HANDLE_PROTOCOL] = h_handle_protocol as *const () as usize;
    b.f[BS_OPEN_PROTOCOL] = h_open_protocol as *const () as usize;
    b.f[BS_LOCATE_HANDLE_BUFFER] = h_locate_handle_buffer as *const () as usize;
    b.f[BS_LOCATE_HANDLE] = h_locate_handle as *const () as usize;
    b.f[BS_REGISTER_PROTOCOL_NOTIFY] = h_register_notify as *const () as usize;
    b.hdr.crc32 = 0;
    let mut crc = 0u32;
    call!(BS_CALCULATE_CRC32, fn(*const c_void, usize, *mut u32), b as *const _ as *const c_void, core::mem::size_of::<BootServices>(), &mut crc);
    b.hdr.crc32 = crc;
}

/// Protocol installations by GUID across all handles.
struct Census {
    g: *mut (Guid, u32),
    n: usize,
    cap: usize,
}

fn alloc(size: usize) -> *mut u8 {
    let mut p: *mut c_void = null_mut();
    if call!(BS_ALLOCATE_POOL, fn(u32, usize, *mut *mut c_void), 2, size, &mut p) != 0 {
        return null_mut();
    }
    p as *mut u8
}

fn free(p: *mut c_void) {
    if !p.is_null() {
        call!(BS_FREE_POOL, fn(*mut c_void), p);
    }
}

fn census() -> Census {
    let cap = 4096;
    let g = alloc(cap * core::mem::size_of::<(Guid, u32)>()) as *mut (Guid, u32);
    let mut c = Census { g, n: 0, cap };
    if g.is_null() {
        return c;
    }
    let mut n = 0usize;
    let mut hs: *mut Handle = null_mut();
    if call!(BS_LOCATE_HANDLE_BUFFER, fn(u32, *const Guid, *mut c_void, *mut usize, *mut *mut Handle), 0, null(), null_mut(), &mut n, &mut hs) != 0 {
        return c;
    }
    for i in 0..n {
        let h = unsafe { *hs.add(i) };
        let mut gs: *mut *const Guid = null_mut();
        let mut k = 0usize;
        if call!(BS_PROTOCOLS_PER_HANDLE, fn(Handle, *mut *mut *const Guid, *mut usize), h, &mut gs, &mut k) != 0 {
            continue;
        }
        for j in 0..k {
            let guid = unsafe { **gs.add(j) };
            let mut found = false;
            for x in 0..c.n {
                let e = unsafe { &mut *c.g.add(x) };
                if e.0 == guid {
                    e.1 += 1;
                    found = true;
                    break;
                }
            }
            if !found && c.n < c.cap {
                unsafe { *c.g.add(c.n) = (guid, 1) };
                c.n += 1;
            }
        }
        free(gs as *mut c_void);
    }
    free(hs as *mut c_void);
    c
}

fn count(c: &Census, g: &Guid) -> u32 {
    for x in 0..c.n {
        let e = unsafe { &*c.g.add(x) };
        if e.0 == *g {
            return e.1;
        }
    }
    0
}

// ------------------------------------------------------------------ files

fn wide(path: &[u8], out: &mut [u16; 128]) {
    let mut i = 0;
    for &b in path {
        if i >= out.len() - 1 {
            break;
        }
        out[i] = u16::from(if b == b'/' { b'\\' } else { b });
        i += 1;
    }
    out[i] = 0;
}

/// Read a whole file from the root of `vol`: (buffer, size).
fn read_file(vol: *mut File, path: &[u8]) -> Option<(*mut u8, usize)> {
    let mut name = [0u16; 128];
    wide(path, &mut name);
    let mut f: *mut File = null_mut();
    unsafe {
        if ((*vol).open)(vol, &mut f, name.as_ptr(), 1, 0) != 0 {
            return None;
        }
        let mut info = [0u64; 64];
        let mut isz = core::mem::size_of_val(&info);
        if ((*f).get_info)(f, &FILE_INFO, &mut isz, info.as_mut_ptr() as *mut c_void) != 0 {
            ((*f).close)(f);
            return None;
        }
        let size = info[1] as usize;
        let buf = alloc(size.max(1));
        if buf.is_null() {
            ((*f).close)(f);
            return None;
        }
        let mut n = size;
        let s = ((*f).read)(f, &mut n, buf as *mut c_void);
        ((*f).close)(f);
        (s == 0 && n == size).then_some((buf, size))
    }
}

// ------------------------------------------------------------------ jobs

fn verify(me: Handle, vol: *mut File, path: &[u8]) {
    let mut l = Line::new();
    l.s("VERIFY ");
    for &b in path {
        l.c(b);
    }
    let Some((buf, size)) = read_file(vol, path) else {
        l.s(" READ-FAILED").emit();
        return;
    };
    let mut h: Handle = null_mut();
    let s = call!(BS_LOAD_IMAGE, fn(u8, Handle, *const c_void, *const c_void, usize, *mut Handle), 0, me, null(), buf as *const c_void, size, &mut h);
    l.c(b' ').status(s).emit();
    if s == 0 {
        call!(BS_UNLOAD_IMAGE, fn(Handle), h);
    }
    free(buf as *mut c_void);
}

fn driver(me: Handle, vol: *mut File, n: u64, secs: u64, path: &[u8]) {
    unsafe {
        DRIVER = n as u32;
        SEEN_N = 0;
    }
    Line::new().s("DRV ").num(n).s(" BEGIN").emit();
    let Some((buf, size)) = read_file(vol, path) else {
        Line::new().s("DRV ").num(n).s(" READ-FAILED").emit();
        return;
    };
    let mut h: Handle = null_mut();
    let s = call!(BS_LOAD_IMAGE, fn(u8, Handle, *const c_void, *const c_void, usize, *mut Handle), 0, me, null(), buf as *const c_void, size, &mut h);
    Line::new().s("DRV ").num(n).s(" LOAD ").status(s).emit();
    free(buf as *mut c_void);
    if s != 0 {
        return;
    }
    let before = census();
    call!(BS_SET_WATCHDOG, fn(usize, u64, usize, *const u16), secs as usize, 0x10000, 0, null());
    unsafe { TRACING = true };
    let mut xs = 0usize;
    let mut xd: *mut u16 = null_mut();
    let s = call!(BS_START_IMAGE, fn(Handle, *mut usize, *mut *mut u16), h, &mut xs, &mut xd);
    unsafe { TRACING = false };
    call!(BS_SET_WATCHDOG, fn(usize, u64, usize, *const u16), 0, 0, 0, null());
    Line::new().s("DRV ").num(n).s(" START ").status(s).emit();
    let after = census();
    for x in 0..after.n {
        let (g, c) = unsafe { *after.g.add(x) };
        if c > count(&before, &g) {
            Line::new().s("DRV ").num(n).s(" INSTALL ").guid(&g).emit();
        }
    }
    free(before.g as *mut c_void);
    free(after.g as *mut c_void);
    Line::new().s("DRV ").num(n).s(" END").emit();
}

/// Handles carrying the Security2 architectural protocol: (buffer, count).
fn security2_handles() -> (*mut Handle, usize) {
    let mut n = 0usize;
    let mut hs: *mut Handle = null_mut();
    if call!(BS_LOCATE_HANDLE_BUFFER, fn(u32, *const Guid, *mut c_void, *mut usize, *mut *mut Handle), 2, &SECURITY2_ARCH, null_mut(), &mut n, &mut hs) != 0 {
        return (null_mut(), 0);
    }
    (hs, n)
}

extern "efiapi" fn no_op(_: *mut c_void, _: *mut c_void) {}

fn secdrv(me: Handle, vol: *mut File, path: &[u8]) {
    let Some((buf, size)) = read_file(vol, path) else {
        Line::new().s("SECDRV READ-FAILED").emit();
        return;
    };
    let mut h: Handle = null_mut();
    let s = call!(BS_LOAD_IMAGE, fn(u8, Handle, *const c_void, *const c_void, usize, *mut Handle), 0, me, null(), buf as *const c_void, size, &mut h);
    free(buf as *mut c_void);
    if s != 0 {
        Line::new().s("SECDRV LOAD ").status(s).emit();
        return;
    }
    let (before, nb) = security2_handles();
    call!(BS_SET_WATCHDOG, fn(usize, u64, usize, *const u16), 15, 0x10000, 0, null());
    let mut xs = 0usize;
    let mut xd: *mut u16 = null_mut();
    let started = call!(BS_START_IMAGE, fn(Handle, *mut usize, *mut *mut u16), h, &mut xs, &mut xd);
    call!(BS_SET_WATCHDOG, fn(usize, u64, usize, *const u16), 0, 0, 0, null());
    let (after, na) = security2_handles();
    let mut found = 0u64;
    for i in 0..na {
        let a = unsafe { *after.add(i) };
        if (0..nb).any(|j| unsafe { *before.add(j) } == a) {
            continue;
        }
        let mut iface: *mut c_void = null_mut();
        if call!(BS_HANDLE_PROTOCOL, fn(Handle, *const Guid, *mut *mut c_void), a, &SECURITY2_ARCH, &mut iface) == 0 {
            unsafe { VENDOR = iface as *const Security2 };
            found = 1;
        }
    }
    free(before as *mut c_void);
    free(after as *mut c_void);
    // End of DXE has passed on this platform, but the driver just started
    // and would otherwise defer every third-party image.
    let mut ev: *mut c_void = null_mut();
    let e = call!(BS_CREATE_EVENT_EX, fn(u32, usize, *const c_void, *const c_void, *const Guid, *mut *mut c_void), 0x200, 8, no_op as *const c_void, null(), &END_OF_DXE, &mut ev);
    if e == 0 {
        call!(BS_SIGNAL_EVENT, fn(*mut c_void), ev);
        call!(BS_CLOSE_EVENT, fn(*mut c_void), ev);
    }
    Line::new().s("SECDRV START ").status(started).s(" FOUND ").num(found).s(" ENDOFDXE ").status(e).emit();
}

fn vverify(vol: *mut File, path: &[u8]) {
    let mut l = Line::new();
    l.s("VVERIFY ");
    for &b in path {
        l.c(b);
    }
    let v = unsafe { VENDOR };
    if v.is_null() {
        l.s(" NO-VERIFIER").emit();
        return;
    }
    let Some((buf, size)) = read_file(vol, path) else {
        l.s(" READ-FAILED").emit();
        return;
    };
    call!(BS_SET_WATCHDOG, fn(usize, u64, usize, *const u16), 30, 0x10000, 0, null());
    let s = unsafe { ((*v).file_authentication)(v, null(), buf as *mut c_void, size, 0) };
    call!(BS_SET_WATCHDOG, fn(usize, u64, usize, *const u16), 0, 0, 0, null());
    l.c(b' ').status(s).emit();
    free(buf as *mut c_void);
}

fn parse_num(s: &[u8]) -> u64 {
    s.iter().take_while(|c| c.is_ascii_digit()).fold(0, |a, c| a * 10 + u64::from(c - b'0'))
}

#[no_mangle]
pub extern "efiapi" fn efi_main(image: Handle, st: *mut SystemTable) -> Status {
    unsafe {
        ST = st;
        ORIG = (*(*st).boot).f;
    }
    // Firmware identity and Secure Boot state.
    let mut sb = [0u8; 1];
    let mut sz = 1usize;
    let mut attr = 0u32;
    let gv: extern "efiapi" fn(*const u16, *const Guid, *mut u32, *mut usize, *mut c_void) -> Status =
        unsafe { core::mem::transmute((*(*st).runtime).f[RT_GET_VARIABLE]) };
    let name: [u16; 11] = [83, 101, 99, 117, 114, 101, 66, 111, 111, 116, 0]; // "SecureBoot"
    let sbs = gv(name.as_ptr(), &GLOBAL_VARIABLE, &mut attr, &mut sz, sb.as_mut_ptr() as *mut c_void);
    unsafe {
        Line::new()
            .s("READY vendor=")
            .u16s((*st).firmware_vendor)
            .s(" revision=")
            .hex(u64::from((*st).firmware_revision), 8)
            .s(" secureboot=")
            .num(if sbs == 0 { u64::from(sb[0]) } else { 255 })
            .emit();
    }

    let mut li: *mut c_void = null_mut();
    let mut fs: *mut c_void = null_mut();
    let mut vol: *mut File = null_mut();
    let ok = call!(BS_HANDLE_PROTOCOL, fn(Handle, *const Guid, *mut *mut c_void), image, &LOADED_IMAGE, &mut li) == 0
        && call!(BS_HANDLE_PROTOCOL, fn(Handle, *const Guid, *mut *mut c_void), unsafe { (*(li as *mut LoadedImage)).device }, &SIMPLE_FS, &mut fs) == 0
        && unsafe { ((*(fs as *mut SimpleFs)).open_volume)(fs as *mut SimpleFs, &mut vol) } == 0;
    let job = if ok { read_file(vol, b"\\QW\\JOB.TXT") } else { None };
    match job {
        None => Line::new().s("NO-JOB").emit(),
        Some((buf, size)) => {
            let text = unsafe { core::slice::from_raw_parts(buf, size) };
            if text.windows(6).any(|w| w == b"DRIVER") {
                hook();
            }
            for line in text.split(|&c| c == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let mut parts = line.split(|&c| c == b' ').filter(|p| !p.is_empty());
                match parts.next() {
                    Some(b"VERIFY") => {
                        if let Some(p) = parts.next() {
                            verify(image, vol, p);
                        }
                    }
                    Some(b"SECDRV") => {
                        if let Some(p) = parts.next() {
                            secdrv(image, vol, p);
                        }
                    }
                    Some(b"VVERIFY") => {
                        if let Some(p) = parts.next() {
                            vverify(vol, p);
                        }
                    }
                    Some(b"DRIVER") => {
                        let (Some(n), Some(t), Some(p)) = (parts.next(), parts.next(), parts.next()) else {
                            continue;
                        };
                        driver(image, vol, parse_num(n), parse_num(t), p);
                    }
                    _ => {}
                }
            }
        }
    }
    Line::new().s("DONE").emit();
    let reset: extern "efiapi" fn(u32, Status, usize, *const c_void) -> ! =
        unsafe { core::mem::transmute((*(*st).runtime).f[RT_RESET_SYSTEM]) };
    reset(2, 0, 0, null())
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    Line::new().s("PANIC").emit();
    loop {}
}
