use std::ffi::c_void;

use windows::Win32::{
    Foundation::{CloseHandle, HANDLE, HMODULE, WAIT_OBJECT_0},
    System::{
        Diagnostics::{
            Debug::ReadProcessMemory,
            ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
        },
        Memory::PAGE_READWRITE,
        Threading::{
            CreateRemoteThread, GetExitCodeThread, IsWow64Process, OpenProcess,
            WaitForSingleObject, PROCESS_ALL_ACCESS,
        },
    },
};
use yapi::{
    Architecture, ProcessError, ProcessHandle, ProcessWriter, Result, YAPICall, YapiArch, YapiError,
};

pub unsafe fn find_explorer_process(target_process_name: &str) -> Result<(HANDLE, u32)> {
    let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
    let mut pe32: PROCESSENTRY32W = std::mem::zeroed();
    pe32.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if Process32FirstW(snapshot, &mut pe32).is_ok() {
        loop {
            let process_name = String::from_utf16_lossy(
                &pe32.szExeFile[..pe32
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe32.szExeFile.len())],
            );

            if process_name.to_lowercase() == target_process_name {
                let process = OpenProcess(PROCESS_ALL_ACCESS, false, pe32.th32ProcessID)?;
                return Ok((process, pe32.th32ProcessID));
            }

            if !Process32NextW(snapshot, &mut pe32).is_ok() {
                break;
            }
        }
    }

    Err(YapiError::Process(ProcessError::OperationFailed {
        operation: "FindExplorerProcess",
    }))
}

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
        let mut bytes_read = 0;
        let read_result = ReadProcessMemory(
            process,
            text_ptr as *const c_void,
            verify_buffer.as_mut_ptr() as *mut c_void,
            verify_buffer.len(),
            Some(&mut bytes_read),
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
fn test_loadlibrary() -> Result<()> {
    unsafe {
        let (process, pid) = find_explorer_process("x86-for-test.exe")?;

        let mut load_library =
            YAPICall::<HMODULE>::new(process, "kernel32.dll", "LoadLibraryW", false)?
                .set_dw64_ret(true)
                .with_timeout(std::time::Duration::from_secs(50));

        let dll_path = "dll_path_here.dll\0".encode_utf16().collect::<Vec<u16>>();

        let dll_path_writer = ProcessWriter::new(
            process,
            unsafe {
                std::slice::from_raw_parts(dll_path.as_ptr() as *const u8, dll_path.len() * 2)
            },
            PAGE_READWRITE,
        )?;

        let dll_path_ptr = dll_path_writer.address().as_ptr() as u64;

        let mut verify_buffer = vec![0u8; dll_path.len() * 2];
        let mut bytes_read = 0;
        let read_result = ReadProcessMemory(
            process,
            dll_path_ptr as *const c_void,
            verify_buffer.as_mut_ptr() as *mut c_void,
            verify_buffer.len(),
            Some(&mut bytes_read),
        );
        println!("Memory read result: {:?}", read_result);
        println!("Bytes read: {}", bytes_read);

        let result = load_library.call_function(&[
            dll_path_ptr,
        ])?;

        println!("LoadLibraryW result: {:?}", result);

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

        let mut is_wow64 = false.into();
        IsWow64Process(process, &mut is_wow64)?;
        let target_arch = if is_wow64.as_bool() {
            Architecture::X86
        } else {
            Architecture::X64
        };

        let handle = ProcessHandle::new(
            process,
            YapiArch::new(Architecture::X64, target_arch, target_arch),
        )?;

        let module_info = handle.get_module_handle("kernel32.dll")?;
        println!("kernel32.dll base address: {:#x}", module_info.base_address);
        assert!(module_info.base_address > 0);

        let proc_addr =
            handle.get_proc_address(module_info.base_address, "GetCurrentProcessId\0")?;
        println!("GetCurrentProcessId address: {:#x}", proc_addr);
        assert!(proc_addr > 0);

        Ok(())
    }
}
