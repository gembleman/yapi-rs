use std::ffi::c_void;

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::{
            Debug::ReadProcessMemory,
            ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
        },
        Memory::PAGE_READWRITE,
        Threading::{IsWow64Process, OpenProcess, PROCESS_ALL_ACCESS},
    },
};
use yapi::{
    Architecture, ProcessError, ProcessHandle, ProcessWriter, Result, YAPICall, YapiArch, YapiError,
};

pub unsafe fn find_explorer_process(target_process_name: &str) -> Result<(HANDLE, u32)> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return Err(YapiError::Process(ProcessError::OperationFailed {
            operation: "CreateToolhelp32Snapshot",
        }));
    }
    let _guard = scopeguard::guard(snapshot, |h| {
        let _ = unsafe { CloseHandle(h) };
    });
    let mut pe32: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe32.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut pe32) } != 0 {
        loop {
            let process_name = String::from_utf16_lossy(
                &pe32.szExeFile[..pe32
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe32.szExeFile.len())],
            );

            if process_name.to_lowercase() == target_process_name {
                let process = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pe32.th32ProcessID) };
                if !process.is_null() {
                    return Ok((process, pe32.th32ProcessID));
                }
            }

            if unsafe { Process32NextW(snapshot, &mut pe32) } == 0 {
                break;
            }
        }
    }

    Err(YapiError::Process(ProcessError::OperationFailed {
        operation: "FindExplorerProcess",
    }))
}

#[ignore]
#[test]
fn test_message_box() -> Result<()> {
    unsafe {
        let (process, pid) = find_explorer_process("explorer.exe")?;
        println!("[{}] explorer.exe process found", pid);

        let mut msg_box_a = YAPICall::<i32>::new(process, "user32.dll", "MessageBoxA", false)?
            .with_timeout(std::time::Duration::from_secs(50));

        let message_str = "MessageBoxA : Hello World!\0";
        let caption_str = "From Rust YAPI\0";

        println!("Attempting to allocate memory for message");
        let message = ProcessWriter::new(process, message_str.as_bytes(), PAGE_READWRITE)?;

        println!("Attempting to allocate memory for caption");
        let caption = ProcessWriter::new(process, caption_str.as_bytes(), PAGE_READWRITE)?;

        let text_ptr = message.address().as_ptr() as u64;
        let caption_ptr = caption.address().as_ptr() as u64;

        println!(
            "MessageBoxA text_ptr: 0x{:X}, caption_ptr: 0x{:X}",
            text_ptr, caption_ptr
        );

        let mut verify_buffer = vec![0u8; message_str.len()];
        let mut bytes_read = 0usize;
        let read_result = ReadProcessMemory(
            process,
            text_ptr as *const c_void,
            verify_buffer.as_mut_ptr() as *mut c_void,
            verify_buffer.len(),
            &mut bytes_read,
        );

        println!("Memory read result: {:?}", read_result);
        println!("Bytes read: {}", bytes_read);
        println!(
            "Verified message: {:?}",
            String::from_utf8_lossy(&verify_buffer)
        );

        println!("Parameters:");
        println!("  hWnd: 0");
        println!("  lpText: 0x{:X}", text_ptr);
        println!("  lpCaption: 0x{:X}", caption_ptr);
        println!("  uType: 0");

        let result: i32 = msg_box_a.call_function(&[
            0,
            text_ptr,
            caption_ptr,
            0,
        ])?;

        println!("MessageBoxA result: {} (0x{:X})", result, result as u32);

        if result == -1073741819 {
            println!("Access Violation Error (0xC0000005)");

            println!("Function Address: 0x{:X}", msg_box_a.function_address);

            let text_mbi = msg_box_a.virtual_query(text_ptr)?;
            let caption_mbi = msg_box_a.virtual_query(caption_ptr)?;

            println!("Text Pointer Memory Info:");
            println!("  Base Address: 0x{:X}", text_mbi.BaseAddress as u64);
            println!("  Allocation Base: 0x{:X}", text_mbi.AllocationBase as u64);
            println!("  Allocation Protect: {:?}", text_mbi.AllocationProtect);
            println!("  State: {:?}", text_mbi.State);

            println!("Caption Pointer Memory Info:");
            println!("  Base Address: 0x{:X}", caption_mbi.BaseAddress as u64);
            println!(
                "  Allocation Base: 0x{:X}",
                caption_mbi.AllocationBase as u64
            );
            println!("  Allocation Protect: {:?}", caption_mbi.AllocationProtect);
            println!("  State: {:?}", caption_mbi.State);
        }

        assert!(result == 1 || result == 0, "Unexpected MessageBoxA result");
        Ok(())
    }
}

#[test]
fn test_get_process_id() -> Result<()> {
    unsafe {
        let (process, pid) = find_explorer_process("explorer.exe")?;

        let mut get_pid =
            YAPICall::<u32>::new(process, "kernel32.dll", "GetCurrentProcessId", false)?;

        let target_pid = get_pid.call_function(&[])?;

        println!("[{}] explorer.exe => {}", pid, target_pid);
        assert!(target_pid > 0);
        Ok(())
    }
}

#[test]
fn test_module_enumeration() -> Result<()> {
    unsafe {
        let (process, pid) = find_explorer_process("explorer.exe")?;
        println!("[{}] Testing module enumeration", pid);

        let mut is_wow64 = 0;
        if IsWow64Process(process, &mut is_wow64) == 0 {
            return Err(YapiError::Process(ProcessError::OperationFailed {
                operation: "IsWow64Process",
            }));
        }
        let target_arch = if is_wow64 != 0 {
            Architecture::X86
        } else {
            Architecture::X64
        };

        let handle = ProcessHandle::new(
            process,
            YapiArch::new(Architecture::X64, target_arch, target_arch),
        )?;

        let module_info = if target_arch == Architecture::X64 {
            handle.get_module_handle_64("kernel32.dll")?
        } else {
            handle.get_module_handle("kernel32.dll")?
        };
        println!("kernel32.dll base address: {:#x}", module_info.base_address);
        assert!(module_info.base_address > 0);

        let proc_addr =
            handle.get_proc_address(module_info.base_address, "GetCurrentProcessId\0")?;
        println!("GetCurrentProcessId address: {:#x}", proc_addr);
        assert!(proc_addr > 0);

        Ok(())
    }
}
