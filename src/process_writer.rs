use crate::utils::nt_wow64_write_virtual_memory64;
use crate::{MemoryError, YapiError, types::*};
use std::ffi::c_void;
use std::ptr::NonNull;
use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_PROTECTION_FLAGS, VirtualAllocEx, VirtualFreeEx,
    },
};

#[derive(Debug, Clone)]
pub struct ProcessWriter {
    pub process: ProcessHandleWrapper,
    pub address: NonNull<c_void>,
    pub size: usize,
    pub should_free: bool,
}

impl ProcessWriter {
    pub fn new(process: HANDLE, content: &[u8], protect: PAGE_PROTECTION_FLAGS) -> Result<Self> {
        unsafe {
            let size = content.len();
            let address = VirtualAllocEx(
                process,
                std::ptr::null(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                protect,
            );

            let address = NonNull::new(address)
                .ok_or_else(|| YapiError::Memory(MemoryError::AllocationFailed))?;

            let mut written = 0u64;
            nt_wow64_write_virtual_memory64(
                process.into(),
                address.as_ptr() as u64,
                content.as_ptr() as *const c_void,
                size as u64,
                &mut written,
            )?;

            #[cfg(debug_assertions)]
            println!("Bytes written: {}, Expected: {}", written, size);

            if written != size as u64 {
                let _ = VirtualFreeEx(process, address.as_ptr(), 0, MEM_RELEASE);
                return Err(YapiError::Memory(MemoryError::WriteFailed {
                    address: address.as_ptr() as u64,
                    size,
                }));
            }

            #[cfg(debug_assertions)]
            println!(
                "Allocated {} bytes at 0x{:X}",
                size,
                address.as_ptr() as u64
            );

            Ok(Self {
                process: process.into(),
                address,
                size,
                should_free: true,
            })
        }
    }

    pub fn dont_free(&mut self) {
        self.should_free = false;
    }

    pub fn address(&self) -> NonNull<c_void> {
        self.address
    }
}

impl Drop for ProcessWriter {
    fn drop(&mut self) {
        if self.should_free {
            unsafe {
                let _ = VirtualFreeEx(self.process.as_raw(), self.address.as_ptr(), 0, MEM_RELEASE);
            }
        }
    }
}
