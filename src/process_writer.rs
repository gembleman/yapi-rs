use crate::utils::{nt_wow64_write_virtual_memory64, remote_memory};
use crate::{MemoryError, YapiError, types::*};
use std::ffi::c_void;
use windows_sys::Win32::{Foundation::HANDLE, System::Memory::PAGE_PROTECTION_FLAGS};

#[derive(Debug)]
pub struct ProcessWriter {
    pub process: ProcessHandleWrapper,
    pub address: u64,
    pub size: usize,
    pub should_free: bool,
}

impl ProcessWriter {
    pub unsafe fn new(
        process: HANDLE,
        content: &[u8],
        protect: PAGE_PROTECTION_FLAGS,
    ) -> Result<Self> {
        unsafe {
            let size = content.len();
            let writer = Self {
                process: process.into(),
                address: remote_memory::allocate(process, size, protect)?,
                size,
                should_free: true,
            };

            let mut written = 0u64;
            nt_wow64_write_virtual_memory64(
                process.into(),
                writer.address,
                content.as_ptr() as *const c_void,
                size as u64,
                &mut written,
            )?;

            #[cfg(debug_assertions)]
            println!("Bytes written: {}, Expected: {}", written, size);

            if written != size as u64 {
                return Err(YapiError::Memory(MemoryError::WriteFailed {
                    address: writer.address,
                    size,
                }));
            }

            #[cfg(debug_assertions)]
            println!("Allocated {} bytes at 0x{:X}", size, writer.address);

            Ok(writer)
        }
    }

    pub fn dont_free(&mut self) {
        self.should_free = false;
    }

    pub fn address(&self) -> u64 {
        self.address
    }
}

impl Drop for ProcessWriter {
    fn drop(&mut self) {
        if self.should_free {
            let _ = unsafe { remote_memory::release(self.process.as_raw(), self.address) };
        }
    }
}
