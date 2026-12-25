use super::memory_reader::*;
use crate::{MemoryError, ProcessError, ThreadError, YapiError, types::*};
use std::{ffi::c_void, mem::zeroed};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::{
            Diagnostics::{Debug::*, ToolHelp::*},
            SystemServices::*,
            Threading::*,
        },
    },
    core::{s, w},
};

type RtlCreateUserThreadFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    thread_security_descriptor: *const c_void,
    create_suspended: u8,
    zero_bits: u32,
    maximum_stack_size: *mut usize,
    committed_stack_size: *mut usize,
    start_address: usize,
    parameter: usize,
    thread_handle: *mut HANDLE,
    client_id: *mut c_void,
) -> NTSTATUS;

#[derive(Debug, Clone)]
pub struct ProcessHandle {
    handle: ProcessHandleWrapper,
    reader: ProcessReader,
    yapi_arch: YapiArch,
    rtl_create_user_thread: Option<RtlCreateUserThreadFn>,
}

impl ProcessHandle {
    pub unsafe fn new(handle: HANDLE, yapi_arch: YapiArch) -> Result<Self> {
        let current_pseudo = unsafe { GetCurrentProcess() };
        let handle = if handle.is_null() || handle == current_pseudo {
            match crate::utils::memory_reader::self_real_handle() {
                Some(real) => real,
                None => {
                    let pid = unsafe { GetProcessId(current_pseudo) };
                    let opened = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
                    if opened.is_null() {
                        return Err(YapiError::Process(ProcessError::OperationFailed {
                            operation: "OpenProcess",
                        }));
                    }
                    opened
                }
            }
        } else {
            handle
        };

        let reader = if yapi_arch.host_arch == Architecture::X64 {
            ProcessReader::Reader64(Process64Reader {
                process: handle.into(),
            })
        } else {
            ProcessReader::Reader32(Process32Reader {
                process: handle.into(),
            })
        };

        let rtl_create_user_thread = unsafe {
            let ntdll =
                windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(w!("ntdll.dll"));
            if ntdll.is_null() {
                return Err(YapiError::Process(ProcessError::FunctionNotFound {
                    name: "RtlCreateUserThread".to_string(),
                    module: "ntdll.dll".to_string(),
                }));
            }

            let func: RtlCreateUserThreadFn = std::mem::transmute(
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                    ntdll,
                    s!("RtlCreateUserThread"),
                )
                .ok_or_else(|| {
                    YapiError::Process(ProcessError::FunctionNotFound {
                        name: "RtlCreateUserThread".to_string(),
                        module: "ntdll.dll".to_string(),
                    })
                })?,
            );
            Some(func)
        };

        Ok(Self {
            handle: handle.into(),
            reader,
            yapi_arch,
            rtl_create_user_thread,
        })
    }

    pub unsafe fn create_thread(
        &self,
        create_suspended: bool,
        stack_size: Option<usize>,
        start_address: u64,
        parameter: u64,
    ) -> Result<HANDLE> {
        let rtl_create_user_thread = self.rtl_create_user_thread.ok_or_else(|| {
            YapiError::Process(ProcessError::FunctionNotFound {
                name: "RtlCreateUserThread".to_string(),
                module: "ntdll.dll".to_string(),
            })
        })?;

        let mut thread_handle: HANDLE = std::ptr::null_mut();
        let mut stack_size_value = stack_size.unwrap_or(0);

        #[cfg(debug_assertions)]
        {
            println!(
                "Creating thread - Process: {:?}, Address: 0x{:X}, Param: 0x{:X}",
                self.handle, start_address, parameter
            );
            println!(
                "start adr u32 : 0x{:X}, parameter u32 0x{:X}",
                start_address as u32, parameter as u32
            );
        }

        let committed_stack_size_ptr = if stack_size.is_some() {
            &mut stack_size_value
        } else {
            std::ptr::null_mut()
        };

        #[cfg(target_arch = "x86")]
        if start_address > u32::MAX as u64 || parameter > u32::MAX as u64 {
            return Err(YapiError::Custom(
                "start address and parameter must be below 4GB on 32-bit hosts".to_string(),
            ));
        }

        let security_descriptor = std::ptr::null();
        let zero_bits = 0;
        let default_reserved_stack_size = std::ptr::null_mut();
        let client_id = std::ptr::null_mut();

        let status = unsafe {
            rtl_create_user_thread(
                self.handle.into(),
                security_descriptor,
                create_suspended as u8,
                zero_bits,
                default_reserved_stack_size,
                committed_stack_size_ptr,
                start_address as usize,
                parameter as usize,
                &mut thread_handle,
                client_id,
            )
        };

        if status >= 0 && !thread_handle.is_null() {
            Ok(thread_handle)
        } else {
            Err(YapiError::Thread(ThreadError::CreationFailed {
                reason: format!(
                    "RtlCreateUserThread failed with status: {status:?} (or returned a null handle)"
                ),
            }))
        }
    }

    pub fn get_module_handle(&self, module_name: &str) -> Result<ModuleInfo> {
        if module_name.is_empty() {
            return Err(YapiError::Process(ProcessError::ModuleNotFound {
                name: String::from("<empty>"),
            }));
        }

        match self.get_module_handle_with_snapshot(module_name) {
            Ok(info) => Ok(info),
            Err(_) => Err(YapiError::Process(ProcessError::ModuleNotFound {
                name: module_name.to_string(),
            })),
        }
    }

    pub fn get_ntdll_64(&self) -> Result<u64> {
        Ok(self.get_module_handle_64("ntdll.dll")?.base_address)
    }

    pub fn get_module_handle_64(&self, module_name: &str) -> Result<ModuleInfo> {
        if module_name.is_empty() {
            return Err(YapiError::Process(ProcessError::ModuleNotFound {
                name: String::from("<empty>"),
            }));
        }

        match self.get_module_handle_64_with_peb(module_name) {
            Ok(info) => Ok(info),
            Err(_) => Err(YapiError::Process(ProcessError::ModuleNotFound {
                name: module_name.to_string(),
            })),
        }
    }

    fn get_module_handle_64_with_peb(&self, module_name: &str) -> Result<ModuleInfo> {
        let pbi = unsafe { nt_wow64_query_information_process64(self.as_raw())? };

        let peb: Peb64 = self.reader.read(pbi.peb_base_address)?;
        if peb.ldr == 0 {
            return Err(YapiError::Memory(MemoryError::OperationFailed {
                operation: "get_module_handle_64: target PEB has no loader data".into(),
            }));
        }

        let ldr: PebLdrData64 = self.reader.read(peb.ldr)?;

        let list_head_address =
            peb.ldr + std::mem::offset_of!(PebLdrData64, in_load_order_module_list) as u64;

        let mut flink = ldr.in_load_order_module_list.flink;
        const MAX_LDR_ENTRIES: usize = 4096;
        const MAX_DLL_NAME_BYTES: usize = 520;
        for _ in 0..MAX_LDR_ENTRIES {
            if flink == 0 || flink == list_head_address {
                break;
            }
            let head: LdrDataTableEntry64 = self.reader.read(flink)?;

            let maximum_length =
                unsafe { head.base_dll_name.header.fields.maximum_length } as usize;
            let name_buffer = head.base_dll_name.buffer;

            if maximum_length > 0
                && maximum_length <= MAX_DLL_NAME_BYTES
                && (maximum_length & 1) == 0
                && name_buffer != 0
            {
                let chars: Vec<u16> = self.reader.read_array(name_buffer, maximum_length / 2)?;
                let current_name = String::from_utf16_lossy(&chars)
                    .trim_end_matches('\0')
                    .to_string();

                if current_name.to_uppercase() == module_name.to_uppercase() {
                    return Ok(ModuleInfo {
                        base_address: head.dll_base,
                        size: head.size_of_image,
                        name: current_name,
                    });
                }
            }

            flink = head.in_load_order_links.flink;
        }

        Err(YapiError::Process(ProcessError::ModuleNotFound {
            name: module_name.to_string(),
        }))
    }
    fn get_module_handle_with_snapshot(&self, module_name: &str) -> Result<ModuleInfo> {
        unsafe {
            let process_id = GetProcessId(self.handle.into());
            let snapshot =
                CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id);
            if snapshot.is_null() {
                return Err(YapiError::Process(ProcessError::ModuleNotFound {
                    name: module_name.to_string(),
                }));
            }
            let mut me32: MODULEENTRY32W = zeroed();
            me32.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;

            if Module32FirstW(snapshot, &mut me32) == 0 {
                CloseHandle(snapshot);
                return Err(YapiError::Process(ProcessError::ModuleNotFound {
                    name: module_name.to_string(),
                }));
            }

            let result = loop {
                let name_len = me32
                    .szModule
                    .iter()
                    .position(|&ch| ch == 0)
                    .unwrap_or(me32.szModule.len());
                let current_str = String::from_utf16_lossy(&me32.szModule[..name_len]);
                if current_str.to_uppercase() == module_name.to_uppercase() {
                    break Ok(ModuleInfo {
                        base_address: me32.modBaseAddr as u64,
                        size: me32.modBaseSize,
                        name: current_str,
                    });
                }

                if Module32NextW(snapshot, &mut me32) == 0 {
                    break Err(YapiError::Process(ProcessError::ModuleNotFound {
                        name: module_name.to_string(),
                    }));
                }
            };

            CloseHandle(snapshot);
            result
        }
    }

    pub fn get_proc_address(&self, module_base: u64, func_name: &str) -> Result<u64> {
        self.get_proc_address_remote(module_base, func_name)
    }

    fn get_proc_address_remote(&self, module_base: u64, func_name: &str) -> Result<u64> {
        if module_base == 0 || func_name.is_empty() {
            return Err(YapiError::Memory(MemoryError::OperationFailed {
                operation: "get_proc_address: invalid module base or empty function name".into(),
            }));
        }

        let idh: IMAGE_DOS_HEADER = self.reader.read(module_base)?;
        let idd = if self.yapi_arch.func_arch == Architecture::X64 {
            let inh64: IMAGE_NT_HEADERS64 = self.reader.read(module_base + idh.e_lfanew as u64)?;
            inh64.OptionalHeader.DataDirectory[0]
        } else {
            let inh32: IMAGE_NT_HEADERS32 = self.reader.read(module_base + idh.e_lfanew as u64)?;
            inh32.OptionalHeader.DataDirectory[0]
        };

        if idd.VirtualAddress == 0 {
            return Err(YapiError::Memory(MemoryError::OperationFailed {
                operation: "get_proc_address: no export directory".into(),
            }));
        }

        let ied: IMAGE_EXPORT_DIRECTORY =
            self.reader.read(module_base + idd.VirtualAddress as u64)?;
        if ied.NumberOfNames == 0 || ied.NumberOfNames > 100_000 {
            return Err(YapiError::Memory(MemoryError::OperationFailed {
                operation: "get_proc_address: invalid number of names".into(),
            }));
        }

        let name_table: Vec<u32> = self.reader.read_array(
            module_base + ied.AddressOfNames as u64,
            ied.NumberOfNames as usize,
        )?;

        let target = func_name.strip_suffix('\0').unwrap_or(func_name);

        for i in 0..ied.NumberOfNames {
            let candidate: Vec<u8> = match self.reader.read_array(
                module_base + name_table[i as usize] as u64,
                target.len() + 1,
            ) {
                Ok(v) => v,
                Err(_) => continue,
            };

            if candidate.len() == target.len() + 1
                && candidate[target.len()] == 0
                && &candidate[..target.len()] == target.as_bytes()
            {
                let ord: u16 = match self
                    .reader
                    .read(module_base + ied.AddressOfNameOrdinals as u64 + i as u64 * 2)
                {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                let rva: u32 = match self
                    .reader
                    .read(module_base + ied.AddressOfFunctions as u64 + ord as u64 * 4)
                {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                return Ok(module_base + (rva as u64));
            }
        }

        Err(YapiError::Memory(MemoryError::OperationFailed {
            operation: "get_proc_address: function not found".into(),
        }))
    }

    pub fn as_raw(&self) -> HANDLE {
        self.handle.as_raw()
    }
}
