use crate::{MemoryError, Result, YapiError};
use std::{ffi::c_void, ptr};
use windows_sys::Win32::{
    Foundation::{GetLastError, HANDLE},
    System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_PROTECTION_FLAGS, VirtualAllocEx, VirtualFreeEx,
        VirtualProtectEx,
    },
};

#[cfg(target_arch = "x86")]
use super::x64_gate;

pub(crate) unsafe fn allocate(
    process: HANDLE,
    size: usize,
    protect: PAGE_PROTECTION_FLAGS,
) -> Result<u64> {
    #[cfg(target_arch = "x86")]
    if is_native_x64(process)? {
        return unsafe { x64_gate::allocate_virtual_memory_64(process, size as u64, protect) };
    }

    let address = unsafe {
        VirtualAllocEx(
            process,
            ptr::null(),
            size,
            MEM_COMMIT | MEM_RESERVE,
            protect,
        )
    };
    if address.is_null() {
        return Err(YapiError::Memory(MemoryError::AllocationFailed {
            code: unsafe { GetLastError() },
        }));
    }
    Ok(address as u64)
}

pub(crate) unsafe fn release(process: HANDLE, address: u64) -> Result<()> {
    #[cfg(target_arch = "x86")]
    if is_native_x64(process)? {
        return unsafe { x64_gate::free_virtual_memory_64(process, address) };
    }

    if unsafe { VirtualFreeEx(process, address as *mut c_void, 0, MEM_RELEASE) } == 0 {
        return Err(YapiError::Windows(unsafe { GetLastError() }));
    }
    Ok(())
}

pub(crate) unsafe fn protect(
    process: HANDLE,
    address: u64,
    size: usize,
    protect: PAGE_PROTECTION_FLAGS,
) -> Result<PAGE_PROTECTION_FLAGS> {
    #[cfg(target_arch = "x86")]
    if is_native_x64(process)? {
        return unsafe {
            x64_gate::protect_virtual_memory_64(process, address, size as u64, protect)
        };
    }

    let address = pointer_from_address(address)?;
    let mut old_protect = 0;
    if unsafe { VirtualProtectEx(process, address, size, protect, &mut old_protect) } == 0 {
        return Err(YapiError::Windows(unsafe { GetLastError() }));
    }
    Ok(old_protect)
}

pub(crate) fn pointer_from_address(address: u64) -> Result<*const c_void> {
    usize::try_from(address)
        .map(|address| address as *const c_void)
        .map_err(|_| {
            YapiError::Memory(MemoryError::OperationFailed {
                operation: format!("address {address:#x} does not fit in a host pointer"),
            })
        })
}

#[cfg(target_arch = "x86")]
fn is_native_x64(process: HANDLE) -> Result<bool> {
    let mut is_wow64 = 0;
    let process = super::memory_reader::ensure_real_handle(process);
    if unsafe { windows_sys::Win32::System::Threading::IsWow64Process(process, &mut is_wow64) } == 0
    {
        return Err(YapiError::Windows(unsafe { GetLastError() }));
    }
    Ok(is_wow64 == 0)
}
