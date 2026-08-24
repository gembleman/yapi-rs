use crate::{MemoryError, YapiError, types::*};
use std::{
    ffi::c_void,
    mem::zeroed,
    sync::{LazyLock, Mutex},
};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::{
    Win32::{
        Foundation::{HANDLE, NTSTATUS},
        System::{
            Diagnostics::Debug::ReadProcessMemory,
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Threading::{GetCurrentProcess, GetProcessId, OpenProcess, PROCESS_ALL_ACCESS},
        },
    },
    core::w,
};

use super::nt_success;

static SELF_REAL_HANDLE: Mutex<Option<usize>> = Mutex::new(None);

pub(crate) fn ensure_real_handle(process: HANDLE) -> HANDLE {
    if let Some(real) = self_real_handle_or_none(process) {
        real
    } else {
        process
    }
}

fn self_real_handle_or_none(process: HANDLE) -> Option<HANDLE> {
    let is_pseudo = process.is_null() || unsafe { process == GetCurrentProcess() };
    if is_pseudo { self_real_handle() } else { None }
}

pub(crate) fn self_real_handle() -> Option<HANDLE> {
    let mut cached = SELF_REAL_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
    if cached.is_none() {
        *cached = unsafe {
            let pseudo = GetCurrentProcess();
            let pid = GetProcessId(pseudo);
            let handle = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
            (!handle.is_null()).then_some(handle as usize)
        };
    }
    cached.map(|v| v as HANDLE)
}

pub trait MemoryReader {
    fn read<T: Sized>(&self, address: u64) -> Result<T>;
    fn read_array<T: Sized>(&self, address: u64, count: usize) -> Result<Vec<T>>;

    fn validate_read(bytes_read: usize, expected_size: usize, address: u64) -> Result<()> {
        if bytes_read != expected_size {
            return Err(YapiError::Memory(MemoryError::ReadFailed {
                address,
                size: expected_size,
            }));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ProcessReader {
    Reader32(Process32Reader),
    Reader64(Process64Reader),
}

impl MemoryReader for ProcessReader {
    #[inline]
    fn read<T: Sized>(&self, address: u64) -> Result<T> {
        match self {
            ProcessReader::Reader32(reader) => reader.read(address),
            ProcessReader::Reader64(reader) => reader.read(address),
        }
    }

    #[inline]
    fn read_array<T: Sized>(&self, address: u64, count: usize) -> Result<Vec<T>> {
        match self {
            ProcessReader::Reader32(reader) => reader.read_array(address, count),
            ProcessReader::Reader64(reader) => reader.read_array(address, count),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Process32Reader {
    pub process: ProcessHandleWrapper,
}

impl MemoryReader for Process32Reader {
    fn read<T: Sized>(&self, address: u64) -> Result<T> {
        unsafe {
            if address > u32::MAX as u64 {
                return Err(YapiError::Memory(MemoryError::ReadFailed {
                    address,
                    size: std::mem::size_of::<T>(),
                }));
            }

            let mut buffer: T = zeroed();
            let size = std::mem::size_of::<T>();
            let mut bytes_read = 0;

            if ReadProcessMemory(
                self.process.as_raw(),
                address as *const c_void,
                &mut buffer as *mut T as *mut c_void,
                size,
                &mut bytes_read,
            ) == 0
            {
                return Err(YapiError::Memory(MemoryError::ReadFailed { address, size }));
            }

            Self::validate_read(bytes_read, size, address)?;
            Ok(buffer)
        }
    }

    fn read_array<T: Sized>(&self, address: u64, count: usize) -> Result<Vec<T>> {
        unsafe {
            if address > u32::MAX as u64 {
                return Err(YapiError::Memory(MemoryError::ReadFailed {
                    address,
                    size: std::mem::size_of::<T>() * count,
                }));
            }

            let mut buffer: Vec<std::mem::MaybeUninit<T>> = Vec::with_capacity(count);
            buffer.resize_with(count, std::mem::MaybeUninit::uninit);
            let size = std::mem::size_of::<T>() * count;
            let mut bytes_read = 0;

            if ReadProcessMemory(
                self.process.as_raw(),
                address as *const c_void,
                buffer.as_mut_ptr() as *mut c_void,
                size,
                &mut bytes_read,
            ) == 0
            {
                return Err(YapiError::Memory(MemoryError::ReadFailed { address, size }));
            }

            Self::validate_read(bytes_read, size, address)?;
            Ok(buffer
                .into_iter()
                .map(|value| value.assume_init())
                .collect::<Vec<T>>())
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Process64Reader {
    pub process: ProcessHandleWrapper,
}

impl MemoryReader for Process64Reader {
    fn read<T: Sized>(&self, address: u64) -> Result<T> {
        unsafe {
            let mut buffer: T = zeroed();
            let size = std::mem::size_of::<T>();
            let mut bytes_read = 0u64;

            nt_wow64_read_virtual_memory64(
                self.process,
                address,
                &mut buffer as *mut T as *mut c_void,
                size as u64,
                &mut bytes_read,
            )?;

            if bytes_read != size as u64 {
                return Err(YapiError::Memory(MemoryError::ReadFailed { address, size }));
            }
            Ok(buffer)
        }
    }

    fn read_array<T: Sized>(&self, address: u64, count: usize) -> Result<Vec<T>> {
        unsafe {
            let mut buffer: Vec<std::mem::MaybeUninit<T>> = Vec::with_capacity(count);
            buffer.resize_with(count, std::mem::MaybeUninit::uninit);
            let size = std::mem::size_of::<T>() * count;
            let mut bytes_read = 0u64;

            nt_wow64_read_virtual_memory64(
                self.process,
                address,
                buffer.as_mut_ptr() as *mut c_void,
                size as u64,
                &mut bytes_read,
            )?;

            if bytes_read != size as u64 {
                return Err(YapiError::Memory(MemoryError::ReadFailed { address, size }));
            }
            Ok(buffer
                .into_iter()
                .map(|value| value.assume_init())
                .collect::<Vec<T>>())
        }
    }
}

type NtQueryProcessInformationFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

#[cfg(target_arch = "x86")]
type NtWow64ReadVirtualMemory64Fn = unsafe extern "system" fn(
    process_handle: HANDLE,
    base_address: u64,
    buffer: *mut c_void,
    buffer_size: u64,
    bytes_read: *mut u64,
) -> NTSTATUS;

#[cfg(target_arch = "x86")]
type NtWow64WriteVirtualMemory64Fn = unsafe extern "system" fn(
    process_handle: HANDLE,
    base_address: u64,
    buffer: *const c_void,
    buffer_size: u64,
    bytes_written: *mut u64,
) -> NTSTATUS;

unsafe fn resolve_ntdll_function<F>(name: &[u8]) -> Option<F> {
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll"));
        if ntdll.is_null() {
            return None;
        }
        let proc_addr = GetProcAddress(ntdll, name.as_ptr())?;
        Some(std::mem::transmute_copy(&proc_addr))
    }
}

#[cfg(target_arch = "x86_64")]
static NT_QUERY_PROCESS_INFO_64: LazyLock<Option<NtQueryProcessInformationFn>> =
    LazyLock::new(|| unsafe { resolve_ntdll_function(b"NtQueryInformationProcess\0") });

#[cfg(target_arch = "x86")]
static NT_QUERY_PROCESS_INFO_64: LazyLock<Option<NtQueryProcessInformationFn>> =
    LazyLock::new(|| unsafe { resolve_ntdll_function(b"NtWow64QueryInformationProcess64\0") });

#[cfg(target_arch = "x86")]
static NT_WOW64_READ_VIRTUAL_MEMORY_64: LazyLock<Option<NtWow64ReadVirtualMemory64Fn>> =
    LazyLock::new(|| unsafe { resolve_ntdll_function(b"NtWow64ReadVirtualMemory64\0") });

#[cfg(target_arch = "x86")]
static NT_WOW64_WRITE_VIRTUAL_MEMORY_64: LazyLock<Option<NtWow64WriteVirtualMemory64Fn>> =
    LazyLock::new(|| unsafe { resolve_ntdll_function(b"NtWow64WriteVirtualMemory64\0") });

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;

pub unsafe fn nt_wow64_query_information_process64(
    process: HANDLE,
) -> Result<ProcessBasicInformation64> {
    let func = *NT_QUERY_PROCESS_INFO_64;
    let Some(func) = func else {
        return Err(YapiError::Custom(
            "NtQueryInformationProcess/NtWow64QueryInformationProcess64 is not available"
                .to_string(),
        ));
    };

    let mut pbi: ProcessBasicInformation64 = unsafe { zeroed() };
    let status = unsafe {
        func(
            ensure_real_handle(process),
            PROCESS_BASIC_INFORMATION_CLASS,
            &mut pbi as *mut ProcessBasicInformation64 as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation64>() as u32,
            std::ptr::null_mut(),
        )
    };

    if !nt_success(status) {
        return Err(YapiError::Custom(format!(
            "querying 64-bit process basic information failed with NTSTATUS {status:?}"
        )));
    }
    Ok(pbi)
}

pub unsafe fn nt_wow64_read_virtual_memory64(
    process: ProcessHandleWrapper,
    base_address: u64,
    buffer: *mut c_void,
    buffer_size: u64,
    bytes_read: *mut u64,
) -> Result<()> {
    #[cfg(target_arch = "x86")]
    {
        let func = *NT_WOW64_READ_VIRTUAL_MEMORY_64;
        let Some(func) = func else {
            return Err(YapiError::Custom(
                "NtWow64ReadVirtualMemory64 is not available (requires a 64-bit OS)".to_string(),
            ));
        };

        let process = ensure_real_handle(process.into());
        let status = unsafe { func(process, base_address, buffer, buffer_size, bytes_read) };
        if !nt_success(status) {
            return Err(YapiError::Memory(MemoryError::ReadFailed {
                address: base_address,
                size: buffer_size as usize,
            }));
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        let mut bytes_read_32 = 0usize;
        unsafe {
            if ReadProcessMemory(
                process.into(),
                base_address as *const c_void,
                buffer,
                buffer_size as usize,
                &mut bytes_read_32,
            ) == 0
            {
                return Err(YapiError::Memory(MemoryError::ReadFailed {
                    address: base_address,
                    size: buffer_size as usize,
                }));
            }
            *bytes_read = bytes_read_32 as u64;
        }
    }

    Ok(())
}

pub unsafe fn nt_wow64_write_virtual_memory64(
    process: ProcessHandleWrapper,
    base_address: u64,
    buffer: *const c_void,
    buffer_size: u64,
    bytes_written: *mut u64,
) -> Result<()> {
    #[cfg(target_arch = "x86")]
    {
        let func = *NT_WOW64_WRITE_VIRTUAL_MEMORY_64;
        let Some(func) = func else {
            return Err(YapiError::Custom(
                "NtWow64WriteVirtualMemory64 is not available (requires a 64-bit OS)".to_string(),
            ));
        };

        let process = ensure_real_handle(process.into());
        let status = unsafe { func(process, base_address, buffer, buffer_size, bytes_written) };
        if !nt_success(status) {
            return Err(YapiError::Memory(MemoryError::WriteFailed {
                address: base_address,
                size: buffer_size as usize,
            }));
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        let mut bytes_written_32 = 0usize;
        unsafe {
            if WriteProcessMemory(
                process.into(),
                base_address as *const c_void,
                buffer,
                buffer_size as usize,
                &mut bytes_written_32,
            ) == 0
            {
                return Err(YapiError::Memory(MemoryError::WriteFailed {
                    address: base_address,
                    size: buffer_size as usize,
                }));
            }
            *bytes_written = bytes_written_32 as u64;
        }
    }

    Ok(())
}
