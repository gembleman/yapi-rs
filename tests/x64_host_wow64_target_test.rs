use std::time::Duration;
use windows::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Memory::PAGE_READWRITE,
        Threading::{OpenProcess, PROCESS_ALL_ACCESS},
    },
    UI::WindowsAndMessaging::MB_OK,
};
use yapi::{ProcessError, ProcessWriter, Result, YAPICall, YapiError};

unsafe fn find_target_process(target_process_name: &str) -> Result<(HANDLE, u32)> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let _guard = scopeguard::guard(snapshot, |h| {
        let _ = unsafe { CloseHandle(h) };
    });

    let mut pe32: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe32.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut pe32) }.is_ok() {
        loop {
            let process_name = String::from_utf16_lossy(
                &pe32.szExeFile[..pe32
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe32.szExeFile.len())],
            );

            if process_name.to_lowercase() == target_process_name.to_lowercase() {
                let process =
                    unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, pe32.th32ProcessID) }?;
                return Ok((process, pe32.th32ProcessID));
            }

            if !unsafe { Process32NextW(snapshot, &mut pe32) }.is_ok() {
                break;
            }
        }
    }

    Err(YapiError::Process(ProcessError::OperationFailed {
        operation: "FindTargetProcess",
    }))
}

#[test]
fn test_wow64_injection() -> Result<()> {
    unsafe {
        let _process = std::process::Command::new(
            "tests/x86-for-test/target/i686-pc-windows-msvc/release/x86-for-test.exe",
        )
        .spawn()
        .expect("Failed to start test process");

        let (process_handle, process_id) = find_target_process("x86-for-test.exe")?;
        println!("Process handle opened successfully. PID: {}", process_id);

        let mut message_box = YAPICall::<i32>::new(
            process_handle,
            "user32.dll",
            "MessageBoxA",
            false,
        )?
        .set_dw64_ret(false)
        .with_timeout(Duration::from_secs(500000));

        let message = "MessageBoxA : Hello from Rust YAPI!\0";
        let caption = "WOW64 Test\0";

        println!("Allocating memory for message and caption...");
        let message_mem = ProcessWriter::new(process_handle, message.as_bytes(), PAGE_READWRITE)?;
        let caption_mem = ProcessWriter::new(process_handle, caption.as_bytes(), PAGE_READWRITE)?;

        let params = vec![
            0u64,
            message_mem.address().as_ptr() as u64,
            caption_mem.address().as_ptr() as u64,
            MB_OK.0 as u64,
        ];

        println!("MessageBoxA parameters:");
        println!("  hWnd: NULL");
        println!("  lpText: 0x{:X}", message_mem.address().as_ptr() as u64);
        println!("  lpCaption: 0x{:X}", caption_mem.address().as_ptr() as u64);
        println!("  uType: MB_OK ({})", MB_OK.0);

        println!("Executing MessageBoxA in target process...");
        let result = message_box.call_function(&params)?;
        println!("MessageBoxA returned: {}", result);

        CloseHandle(process_handle)?;

        Ok(())
    }
}

#[test]
fn test_process_writer_wow64() -> Result<()> {
    unsafe {
        let (process_handle, _) = find_target_process("x86-for-test.exe")?;
        let test_data = "Test Data\0";

        let writer = ProcessWriter::new(process_handle, test_data.as_bytes(), PAGE_READWRITE)?;
        assert!(writer.address().as_ptr() != std::ptr::null_mut());

        let address = writer.address().as_ptr() as u64;
        assert!(
            address < 0x100000000,
            "Memory allocated above 4GB in WOW64 process"
        );

        println!("Memory allocated at 0x{:X}", address);

        CloseHandle(process_handle)?;
        Ok(())
    }
}

#[test]
fn test_find_process() -> Result<()> {
    unsafe {
        let (handle, pid) = find_target_process("x86-for-test.exe")?;
        println!("Found test process. PID: {}", pid);
        assert!(pid > 0, "Invalid process ID");
        CloseHandle(handle)?;
        Ok(())
    }
}
