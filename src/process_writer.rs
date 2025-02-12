use crate::{types::*, MemoryError, YapiError};
use std::ffi::c_void;
use std::ptr::NonNull;
use windows::Win32::{
    Foundation::HANDLE,
    System::{
        Diagnostics::Debug::WriteProcessMemory,
        Memory::{
            VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_DECOMMIT, MEM_RESERVE,
            PAGE_PROTECTION_FLAGS,
        },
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
            let address = VirtualAllocEx(process, None, size, MEM_COMMIT | MEM_RESERVE, protect);

            let address = NonNull::new(address)
                .ok_or_else(|| YapiError::Memory(MemoryError::AllocationFailed))?;

            let mut written = 0;
            let success = WriteProcessMemory(
                process,
                address.as_ptr(),
                content.as_ptr() as *const c_void,
                size,
                Some(&mut written),
            );

            #[cfg(debug_assertions)]
            {
                println!("WriteProcessMemory result: {:?}", success);
                println!("Bytes written: {}, Expected: {}", written, size);
            }

            if !success.is_ok() || written != size {
                VirtualFreeEx(process, address.as_ptr(), size, MEM_DECOMMIT)?;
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
                let _ = VirtualFreeEx(
                    self.process.as_raw(),
                    self.address.as_ptr(),
                    self.size,
                    MEM_DECOMMIT,
                );
            }
        }
    }
}
