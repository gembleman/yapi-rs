use crate::Architecture::*;
use crate::ProcessWriter;
use crate::ShellCodeBuilder;
use crate::error::*;
use crate::types::*;
use crate::utils::*;

use std::ffi::c_void;
use std::marker::PhantomData;
use std::mem::zeroed;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::{
    Diagnostics::{Debug::ReadProcessMemory, ToolHelp::*},
    Memory::*,
    SystemInformation::*,
    Threading::*,
};

fn result_from_thread_exit_code<R>(exit_code: u32) -> Result<R>
where
    R: Copy + 'static + Default + std::fmt::Debug,
{
    match std::mem::size_of::<R>() {
        4 => Ok(unsafe { std::mem::transmute_copy(&exit_code) }),
        8 => {
            let widened = exit_code as u64;
            Ok(unsafe { std::mem::transmute_copy(&widened) })
        }
        size => Err(YapiError::Custom(format!(
            "thread exit code is 4 bytes (or zero-extended to 8), but the requested result type is {size} bytes"
        ))),
    }
}

#[derive(Debug)]
pub struct YAPICall<R = u64> {
    pub target_process_handle: ProcessHandle,
    pub shell_code_memory: Option<ProcessWriter>,
    pub function_address: u64,
    pub dw64_ret: bool,
    pub timeout: Option<Duration>,
    pub yapi_arch: YapiArch,
    shell_code_arg_count: Option<usize>,
    pub _phantom: PhantomData<R>,
}

impl<R> YAPICall<R>
where
    R: Copy + 'static + Default + std::fmt::Debug,
{
    fn detect_yapi_arch(target_process: HANDLE, is_64bit_func: bool) -> Result<YapiArch> {
        let host_arch = unsafe {
            let mut si: SYSTEM_INFO = zeroed();
            GetNativeSystemInfo(&mut si);
            match si.Anonymous.Anonymous.wProcessorArchitecture {
                PROCESSOR_ARCHITECTURE_AMD64 | PROCESSOR_ARCHITECTURE_IA64 => X64,
                _ => X86,
            }
        };

        let target_proc_arch = unsafe {
            let mut is_wow64 = 0;
            if IsWow64Process(target_process, &mut is_wow64) == 0 {
                return Err(YapiError::Windows(GetLastError()));
            }
            if host_arch == X64 && is_wow64 != 0 {
                X86
            } else {
                host_arch
            }
        };

        let func_arch = if is_64bit_func { X64 } else { target_proc_arch };

        Ok(YapiArch::new(host_arch, target_proc_arch, func_arch))
    }

    fn construct(
        process_handle: ProcessHandle,
        yapi_arch: YapiArch,
        module_base: u64,
        module_name: String,
        func_name: &str,
    ) -> Result<Self> {
        #[cfg(debug_assertions)]
        println!(
            "Looking for function {} in module {module_name} ({:?})",
            func_name, yapi_arch.func_arch
        );

        let function_address = process_handle.get_proc_address(module_base, func_name)?;

        #[cfg(debug_assertions)]
        println!(
            "Found function {} at 0x{:X} in {} (arch: {:?})",
            func_name, function_address, module_name, yapi_arch.func_arch
        );

        if function_address == 0 {
            return Err(YapiError::Process(ProcessError::FunctionNotFound {
                name: func_name.to_string(),
                module: module_name,
            }));
        }

        Ok(Self {
            target_process_handle: process_handle,
            shell_code_memory: None,
            shell_code_arg_count: None,
            function_address,
            dw64_ret: false,
            timeout: None,
            yapi_arch,
            _phantom: PhantomData,
        })
    }

    pub unsafe fn new(
        target_process: HANDLE,
        module_name: &str,
        func_name: &str,
        is_64bit_func: bool,
    ) -> Result<Self> {
        let yapi_arch = Self::detect_yapi_arch(target_process, is_64bit_func)?;
        let process_handle = unsafe { ProcessHandle::new(target_process, yapi_arch) }?;

        let module_info = if yapi_arch.func_arch == Architecture::X64 {
            process_handle.get_module_handle_64(module_name)?
        } else {
            process_handle.get_module_handle(module_name)?
        };
        let module_display = module_info.name.clone();

        Self::construct(
            process_handle,
            yapi_arch,
            module_info.base_address,
            module_display,
            func_name,
        )
    }

    pub unsafe fn new_with_module_base(
        target_process: HANDLE,
        module_base: u64,
        func_name: &str,
        is_64bit_func: bool,
    ) -> Result<Self> {
        let yapi_arch = Self::detect_yapi_arch(target_process, is_64bit_func)?;
        let process_handle = unsafe { ProcessHandle::new(target_process, yapi_arch) }?;

        Self::construct(
            process_handle,
            yapi_arch,
            module_base,
            format!("{module_base:#x}"),
            func_name,
        )
    }

    pub unsafe fn new_ntdll_64(target_process: HANDLE, func_name: &str) -> Result<Self> {
        let yapi_arch = Self::detect_yapi_arch(target_process, true)?;
        let process_handle = unsafe { ProcessHandle::new(target_process, yapi_arch) }?;
        let ntdll_base = process_handle.get_ntdll_64()?;

        Self::construct(
            process_handle,
            yapi_arch,
            ntdll_base,
            "ntdll.dll(64-bit)".to_string(),
            func_name,
        )
    }

    pub unsafe fn call_function(&mut self, params: &[u64]) -> Result<R> {
        if self.function_address == 0 {
            return Err(YapiError::Process(ProcessError::OperationFailed {
                operation: "call_function: function address is zero",
            }));
        }

        unsafe {
            self.init_shell_code(params.len())?;

            let mut param_buffer = self.prepare_params(params)?;

            #[cfg(debug_assertions)]
            {
                println!("Param Buffer Details:");

                let buffer_bytes = {
                    let mut buffer = vec![0u8; param_buffer.size];
                    let mut bytes_read = 0;

                    let ok = ReadProcessMemory(
                        self.target_process_handle.as_raw(),
                        param_buffer.address().as_ptr(),
                        buffer.as_mut_ptr() as *mut c_void,
                        buffer.len(),
                        &mut bytes_read,
                    );
                    if ok != 0 { buffer } else { Vec::new() }
                };

                if buffer_bytes.is_empty() {
                    println!("Param buffer dump unavailable (read failed)");
                } else {
                    println!(
                        "Raw Buffer (bytes): {}",
                        buffer_bytes
                            .iter()
                            .map(|b| format!("0x{:02x}", b))
                            .collect::<Vec<_>>()
                            .join(" ")
                    );
                }

                if let Some(shell_code_mem) = &self.shell_code_memory {
                    println!(
                        "Shell Code Memory Address: 0x{:X}",
                        shell_code_mem.address().as_ptr() as u64
                    );
                    println!("Shell Code Size: {}", shell_code_mem.size);
                }
            }

            self.execute_remote_thread(&mut param_buffer)
        }
    }

    unsafe fn execute_remote_thread(&mut self, param_buffer: &mut ProcessWriter) -> Result<R> {
        let param_address = param_buffer.address().as_ptr();
        let thread_handle = match (self.yapi_arch.func_arch, self.yapi_arch.target_proc_arch) {
            (Architecture::X64, Architecture::X64) => unsafe {
                let start_address =
                    self.shell_code_memory.as_ref().unwrap().address().as_ptr() as u64;

                #[cfg(debug_assertions)]
                println!("func is 64bit, shell_code_addr: 0x{start_address:X}");

                #[cfg(target_arch = "x86")]
                {
                    crate::utils::x64_gate::create_remote_thread_64(
                        self.target_process_handle.as_raw(),
                        start_address,
                        param_address as u64,
                    )?
                }

                #[cfg(target_arch = "x86_64")]
                {
                    let thread_handle = CreateRemoteThread(
                        self.target_process_handle.as_raw(),
                        std::ptr::null(),
                        0,
                        Some(std::mem::transmute::<
                            u64,
                            unsafe extern "system" fn(*mut c_void) -> u32,
                        >(start_address)),
                        param_address,
                        0,
                        std::ptr::null_mut(),
                    );
                    if thread_handle.is_null() {
                        return Err(YapiError::Windows(GetLastError()));
                    }
                    thread_handle
                }
            },
            (Architecture::X64, Architecture::X86) => {
                return Err(YapiError::Custom(
                    "calling a 64-bit function inside a WOW64 target process is not supported: \
                     threads in WOW64 processes always start in 32-bit mode"
                        .to_string(),
                ));
            }
            (Architecture::X86, Architecture::X64) => {
                return Err(YapiError::Custom(
                    "cannot call a 32-bit function in a 64-bit process".to_string(),
                ));
            }
            (Architecture::X86, Architecture::X86) => unsafe {
                let start_address =
                    self.shell_code_memory.as_ref().unwrap().address().as_ptr() as u64;

                #[cfg(debug_assertions)]
                println!("func is 32bit, shell_code_addr: 0x{start_address:X}");

                #[cfg(target_arch = "x86_64")]
                {
                    let thread_handle = CreateRemoteThread(
                        self.target_process_handle.as_raw(),
                        std::ptr::null(),
                        0,
                        Some(std::mem::transmute::<
                            u64,
                            unsafe extern "system" fn(*mut c_void) -> u32,
                        >(start_address)),
                        param_address,
                        0,
                        std::ptr::null_mut(),
                    );
                    if thread_handle.is_null() {
                        return Err(YapiError::Windows(GetLastError()));
                    }
                    thread_handle
                }

                #[cfg(target_arch = "x86")]
                {
                    self.target_process_handle.create_thread(
                        false,
                        None,
                        start_address,
                        param_address as u64,
                    )?
                }
            },
        };

        let timeout_ms = self
            .timeout
            .map(|d| u32::try_from(d.as_millis()).unwrap_or(INFINITE))
            .unwrap_or(INFINITE);

        let _thread_guard = scopeguard::guard(thread_handle, |h| {
            let _ = unsafe { CloseHandle(h) };
        });

        let wait = unsafe { WaitForSingleObject(thread_handle, timeout_ms) };
        if wait != WAIT_OBJECT_0 {
            param_buffer.dont_free();
            if let Some(sc) = self.shell_code_memory.as_mut() {
                sc.dont_free();
            }
            if wait == WAIT_TIMEOUT {
                return Err(YapiError::Thread(ThreadError::TimeoutError {
                    ms: timeout_ms,
                }));
            }
            let last_error = unsafe { GetLastError() };
            return Err(YapiError::Thread(ThreadError::WaitFailed {
                reason: format!("GetLastError=0x{:08X}", last_error),
            }));
        }

        let result = if self.yapi_arch.func_arch == Architecture::X86 || !self.dw64_ret {
            #[cfg(debug_assertions)]
            println!("32bit or dw64_ret is false");

            let mut exit_code = 0u32;
            if unsafe { GetExitCodeThread(thread_handle, &mut exit_code) } == 0 {
                return Err(YapiError::Windows(unsafe { GetLastError() }));
            }
            result_from_thread_exit_code(exit_code)?
        } else {
            if std::mem::size_of::<R>() > 8 {
                return Err(YapiError::Custom(format!(
                    "64-bit result buffer holds 8 bytes, but the requested result type is {} bytes",
                    std::mem::size_of::<R>()
                )));
            }

            #[cfg(debug_assertions)]
            println!("64bit and dw64_ret is true");

            let mut result: R = R::default();
            unsafe {
                let ok = ReadProcessMemory(
                    self.target_process_handle.as_raw(),
                    param_address,
                    &mut result as *mut R as *mut c_void,
                    std::mem::size_of::<R>(),
                    std::ptr::null_mut(),
                );
                if ok == 0 {
                    return Err(YapiError::Windows(GetLastError()));
                }
            }
            result
        };

        Ok(result)
    }

    fn init_shell_code(&mut self, arg_count: usize) -> Result<()> {
        if arg_count > 6 {
            return Err(YapiError::Custom(
                "Maximum 6 parameters supported".to_string(),
            ));
        }

        if self.shell_code_arg_count == Some(arg_count) && self.shell_code_memory.is_some() {
            return Ok(());
        }

        let code: Vec<u8> = ShellCodeBuilder::new(self.yapi_arch)
            .make_shell_code(arg_count as u8)?
            .build();

        #[cfg(debug_assertions)]
        println!(
            "Shell code: {:?}",
            code.iter()
                .map(|b| format!("0x{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ")
        );

        self.shell_code_memory = Some(unsafe {
            ProcessWriter::new(
                self.target_process_handle.as_raw(),
                &code,
                PAGE_EXECUTE_READWRITE,
            )?
        });
        self.shell_code_arg_count = Some(arg_count);

        #[cfg(debug_assertions)]
        println!(
            "Shell code memory allocated at 0x{:X}",
            self.shell_code_memory.as_ref().unwrap().address().as_ptr() as u64
        );

        Ok(())
    }

    unsafe fn prepare_params(&self, params: &[u64]) -> Result<ProcessWriter> {
        let mut buffer = Vec::new();
        match self.yapi_arch.func_arch {
            X86 => {
                let func_addr = u32::try_from(self.function_address).map_err(|_| {
                    YapiError::Custom(format!(
                        "function address 0x{:X} exceeds 4GB but the function is 32-bit",
                        self.function_address
                    ))
                })?;
                buffer.extend_from_slice(&func_addr.to_le_bytes());
                for &param in params {
                    buffer.extend_from_slice(&(param as u32).to_le_bytes());
                }
            }
            X64 => {
                buffer.extend_from_slice(&(self.dw64_ret as u64).to_le_bytes());
                buffer.extend_from_slice(&self.function_address.to_le_bytes());
                for &param in params {
                    buffer.extend_from_slice(&param.to_le_bytes());
                }
            }
        }

        unsafe { ProcessWriter::new(self.target_process_handle.as_raw(), &buffer, PAGE_READWRITE) }
    }
    pub fn set_dw64_ret(mut self, dw64_ret: bool) -> Self {
        self.dw64_ret = dw64_ret;
        self
    }

    pub fn with_timeout(mut self, duration: Duration) -> Self {
        self.timeout = Some(duration);
        self
    }

    pub fn virtual_query(&self, address: u64) -> Result<MEMORY_BASIC_INFORMATION> {
        unsafe {
            let mut mbi: MEMORY_BASIC_INFORMATION = zeroed();
            let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

            if VirtualQueryEx(
                self.target_process_handle.as_raw(),
                address as *const c_void,
                &mut mbi,
                size,
            ) == 0
            {
                return Err(YapiError::Memory(MemoryError::ReadFailed { address, size }));
            }

            Ok(mbi)
        }
    }

    pub unsafe fn virtual_protect(
        &self,
        address: u64,
        size: usize,
        protect: PAGE_PROTECTION_FLAGS,
    ) -> Result<PAGE_PROTECTION_FLAGS> {
        let mut old_protect = 0;
        unsafe {
            let ok = VirtualProtectEx(
                self.target_process_handle.as_raw(),
                address as *const c_void,
                size,
                protect,
                &mut old_protect,
            );
            if ok == 0 {
                return Err(YapiError::Windows(GetLastError()));
            }
        }
        Ok(old_protect)
    }

    pub fn enum_modules(&self) -> Result<Vec<ModuleInfo>> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                GetProcessId(self.target_process_handle.as_raw()),
            );
            if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
                return Err(YapiError::Windows(GetLastError()));
            }

            let _guard = scopeguard::guard(snapshot, |h| {
                let _ = CloseHandle(h);
            });
            let mut modules = Vec::new();
            let mut me32: MODULEENTRY32W = zeroed();
            me32.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;

            if Module32FirstW(snapshot, &mut me32) == 0 {
                return Err(YapiError::Windows(GetLastError()));
            }
            loop {
                let module_name = String::from_utf16_lossy(
                    &me32.szModule[..me32
                        .szModule
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(me32.szModule.len())],
                );

                modules.push(ModuleInfo {
                    base_address: me32.modBaseAddr as u64,
                    size: me32.modBaseSize,
                    name: module_name,
                });

                if Module32NextW(snapshot, &mut me32) == 0 {
                    break;
                }
            }

            Ok(modules)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::result_from_thread_exit_code;

    #[test]
    fn rejects_unsupported_result_size() {
        let result = result_from_thread_exit_code::<u16>(0x1234_5678);

        assert!(result.is_err());
    }

    #[test]
    fn preserves_four_byte_thread_exit_code() {
        let result = result_from_thread_exit_code::<u32>(0x1234_5678);

        assert_eq!(result.unwrap(), 0x1234_5678);
    }

    #[test]
    fn zero_extends_eight_byte_result_like_cpp_original() {
        let result = result_from_thread_exit_code::<u64>(0x1234_5678);

        assert_eq!(result.unwrap(), 0x0000_0000_1234_5678);
    }
}
