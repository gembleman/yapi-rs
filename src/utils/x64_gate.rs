#![cfg(target_arch = "x86")]

use crate::{MemoryError, Result, YapiError};
use std::sync::{LazyLock, Mutex};
use windows_sys::Win32::{
    Foundation::{HANDLE, NTSTATUS},
    System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc},
};

const X64_CALL: &[u8] = &[
    0x55, 0x8b, 0xec, 0x8b, 0x4d, 0x10, 0x8d, 0x55, 0x14, 0x83, 0xec, 0x40, 0x53, 0x56, 0x57, 0x85,
    0xc9, 0x7e, 0x15, 0x8b, 0x45, 0x14, 0x8d, 0x55, 0x1c, 0x49, 0x89, 0x45, 0xf0, 0x8b, 0x45, 0x18,
    0x89, 0x4d, 0x10, 0x89, 0x45, 0xf4, 0xeb, 0x08, 0x0f, 0x57, 0xc0, 0x66, 0x0f, 0x13, 0x45, 0xf0,
    0x85, 0xc9, 0x7e, 0x15, 0x49, 0x83, 0xc2, 0x08, 0x89, 0x4d, 0x10, 0x8b, 0x42, 0xf8, 0x89, 0x45,
    0xe8, 0x8b, 0x42, 0xfc, 0x89, 0x45, 0xec, 0xeb, 0x08, 0x0f, 0x57, 0xc0, 0x66, 0x0f, 0x13, 0x45,
    0xe8, 0x85, 0xc9, 0x7e, 0x15, 0x49, 0x83, 0xc2, 0x08, 0x89, 0x4d, 0x10, 0x8b, 0x42, 0xf8, 0x89,
    0x45, 0xe0, 0x8b, 0x42, 0xfc, 0x89, 0x45, 0xe4, 0xeb, 0x08, 0x0f, 0x57, 0xc0, 0x66, 0x0f, 0x13,
    0x45, 0xe0, 0x85, 0xc9, 0x7e, 0x15, 0x49, 0x83, 0xc2, 0x08, 0x89, 0x4d, 0x10, 0x8b, 0x42, 0xf8,
    0x89, 0x45, 0xd8, 0x8b, 0x42, 0xfc, 0x89, 0x45, 0xdc, 0xeb, 0x08, 0x0f, 0x57, 0xc0, 0x66, 0x0f,
    0x13, 0x45, 0xd8, 0x8b, 0xc2, 0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x99, 0x0f, 0x57, 0xc0,
    0x89, 0x45, 0xc0, 0x8b, 0xc1, 0x89, 0x55, 0xc4, 0x99, 0x66, 0x0f, 0x13, 0x45, 0xc8, 0x89, 0x45,
    0xd0, 0x89, 0x55, 0xd4, 0xc7, 0x45, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x66, 0x8c, 0x65, 0xf8, 0xb8,
    0x2b, 0x00, 0x00, 0x00, 0x66, 0x8e, 0xe0, 0x89, 0x65, 0xfc, 0x83, 0xe4, 0xf0, 0x6a, 0x33, 0xe8,
    0x00, 0x00, 0x00, 0x00, 0x83, 0x04, 0x24, 0x05, 0xcb, 0x48, 0x8b, 0x4d, 0xf0, 0x48, 0x8b, 0x55,
    0xe8, 0xff, 0x75, 0xe0, 0x49, 0x58, 0xff, 0x75, 0xd8, 0x49, 0x59, 0x48, 0x8b, 0x45, 0xd0, 0xa8,
    0x01, 0x75, 0x03, 0x83, 0xec, 0x08, 0x57, 0x48, 0x8b, 0x7d, 0xc0, 0x48, 0x85, 0xc0, 0x74, 0x16,
    0x48, 0x8d, 0x7c, 0xc7, 0xf8, 0x48, 0x85, 0xc0, 0x74, 0x0c, 0xff, 0x37, 0x48, 0x83, 0xef, 0x08,
    0x48, 0x83, 0xe8, 0x01, 0xeb, 0xef, 0x48, 0x83, 0xec, 0x20, 0xff, 0x55, 0x08, 0x48, 0x8b, 0x4d,
    0xd0, 0x48, 0x8d, 0x64, 0xcc, 0x20, 0x5f, 0x48, 0x89, 0x45, 0xc8, 0xe8, 0x00, 0x00, 0x00, 0x00,
    0xc7, 0x44, 0x24, 0x04, 0x23, 0x00, 0x00, 0x00, 0x83, 0x04, 0x24, 0x0d, 0xcb, 0x66, 0x8c, 0xd8,
    0x66, 0x8e, 0xd0, 0x8b, 0x65, 0xfc, 0x66, 0x8b, 0x45, 0xf8, 0x66, 0x8e, 0xe0, 0x8b, 0x45, 0xc8,
    0x8b, 0x55, 0xcc, 0x5f, 0x5e, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3,
];

pub type X64GateFn = unsafe extern "C" fn(func: u64, arg_count: i32, ...) -> u64;

unsafe fn build_gate() -> Result<X64GateFn> {
    unsafe {
        let mem = VirtualAlloc(
            std::ptr::null(),
            X64_CALL.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
        let Some(mem) = std::ptr::NonNull::new(mem) else {
            return Err(YapiError::Memory(MemoryError::AllocationFailed));
        };
        std::ptr::copy_nonoverlapping(X64_CALL.as_ptr(), mem.as_ptr() as *mut u8, X64_CALL.len());
        Ok(std::mem::transmute_copy(&mem))
    }
}

static GATE: Mutex<Option<X64GateFn>> = Mutex::new(None);

fn cached_gate() -> Result<X64GateFn> {
    let mut cached = GATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(g) = *cached {
        return Ok(g);
    }
    let built = unsafe { build_gate() }?;
    *cached = Some(built);
    Ok(built)
}

fn resolve_local_ntdll_64_export(name: &[u8]) -> Option<u64> {
    let pid = unsafe {
        windows_sys::Win32::System::Threading::GetProcessId(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
        )
    };
    let handle = unsafe {
        windows_sys::Win32::System::Threading::OpenProcess(
            windows_sys::Win32::System::Threading::PROCESS_ALL_ACCESS,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return None;
    }

    let arch = crate::YapiArch::new(
        crate::Architecture::X64,
        crate::Architecture::X64,
        crate::Architecture::X64,
    );
    let ph = unsafe { crate::ProcessHandle::new(handle, arch) }.ok()?;
    let ntdll_base = ph.get_ntdll_64().ok()?;
    ph.get_proc_address(ntdll_base, core::str::from_utf8(name).ok()?)
        .ok()
}

static RTL_CREATE_USER_THREAD_64: LazyLock<Option<u64>> =
    LazyLock::new(|| resolve_local_ntdll_64_export(b"RtlCreateUserThread"));

pub unsafe fn x64_call(func: u64, args: &[u64]) -> Result<u64> {
    if args.len() > 10 {
        return Err(YapiError::Custom(
            "heaven's gate supports up to 10 arguments".to_string(),
        ));
    }

    let gate = cached_gate()?;

    unsafe {
        match args.len() {
            0 => Ok(gate(func, 0)),
            1 => Ok(gate(func, 1, args[0])),
            2 => Ok(gate(func, 2, args[0], args[1])),
            3 => Ok(gate(func, 3, args[0], args[1], args[2])),
            4 => Ok(gate(func, 4, args[0], args[1], args[2], args[3])),
            5 => Ok(gate(func, 5, args[0], args[1], args[2], args[3], args[4])),
            6 => Ok(gate(
                func, 6, args[0], args[1], args[2], args[3], args[4], args[5],
            )),
            7 => Ok(gate(
                func, 7, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
            )),
            8 => Ok(gate(
                func, 8, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7],
            )),
            9 => Ok(gate(
                func, 9, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7],
                args[8],
            )),
            10 => Ok(gate(
                func, 10, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7],
                args[8], args[9],
            )),
            _ => unreachable!(),
        }
    }
}

pub unsafe fn create_remote_thread_64(
    process: HANDLE,
    start_address: u64,
    parameter: u64,
) -> Result<HANDLE> {
    unsafe { create_remote_thread_64_suspended(process, false, start_address, parameter) }
}

pub unsafe fn create_remote_thread_64_suspended(
    process: HANDLE,
    suspended: bool,
    start_address: u64,
    parameter: u64,
) -> Result<HANDLE> {
    let func = *RTL_CREATE_USER_THREAD_64;
    let Some(func) = func else {
        return Err(YapiError::Custom(
            "RtlCreateUserThread not found in 64-bit ntdll".to_string(),
        ));
    };

    let mut thread_handle: u64 = 0;
    let mut stack_size: u64 = 0;
    let process = super::memory_reader::ensure_real_handle(process);

    let status_raw = unsafe {
        x64_call(
            func,
            &[
                process as usize as u64,
                0,
                suspended as u64,
                0,
                &mut stack_size as *mut u64 as usize as u64,
                &mut stack_size as *mut u64 as usize as u64,
                start_address,
                parameter,
                &mut thread_handle as *mut u64 as usize as u64,
                0,
            ],
        )?
    } as u32;

    let status = status_raw as NTSTATUS;
    if !super::nt_success(status) || thread_handle == 0 {
        return Err(YapiError::Thread(crate::ThreadError::CreationFailed {
            reason: format!("RtlCreateUserThread(64) failed with status {:#x}", status),
        }));
    }

    Ok(thread_handle as usize as HANDLE)
}
