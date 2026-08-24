use std::{
    process::Stdio,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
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

            if process_name.to_lowercase() == target_process_name.to_lowercase() {
                let process = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pe32.th32ProcessID) };
                if process.is_null() {
                    continue;
                }
                return Ok((process, pe32.th32ProcessID));
            }

            if unsafe { Process32NextW(snapshot, &mut pe32) } == 0 {
                break;
            }
        }
    }

    Err(YapiError::Process(ProcessError::OperationFailed {
        operation: "FindTargetProcess",
    }))
}

fn x86_test_exe_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("YAPI_TEST_X86_EXE") {
        let p = std::path::PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/x86-for-test/target/i686-pc-windows-msvc/release/x86-for-test.exe");
    p.is_file().then_some(p)
}

static SPAWNED_CHILD: OnceLock<Mutex<Option<std::process::Child>>> = OnceLock::new();

fn spawned_child_slot() -> &'static Mutex<Option<std::process::Child>> {
    SPAWNED_CHILD.get_or_init(|| Mutex::new(None))
}

static TARGET_USERS: AtomicUsize = AtomicUsize::new(0);

struct TargetGuard;

impl TargetGuard {
    fn acquire() -> Self {
        TARGET_USERS.fetch_add(1, Ordering::SeqCst);
        TargetGuard
    }
}

impl Drop for TargetGuard {
    fn drop(&mut self) {
        if TARGET_USERS.fetch_sub(1, Ordering::SeqCst) != 1 {
            return;
        }
        let Some(slot) = SPAWNED_CHILD.get() else {
            return;
        };
        let mut child_slot = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = child_slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

unsafe fn ensure_x86_target() -> Result<Option<(HANDLE, u32, TargetGuard)>> {
    unsafe {
        let mut slot = spawned_child_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if let Ok((process, pid)) = find_target_process("x86-for-test.exe") {
            return Ok(Some((process, pid, TargetGuard::acquire())));
        }

        let Some(exe_path) = x86_test_exe_path() else {
            eprintln!("x86-for-test.exe를 찾을 수 없어 테스트를 건너뛴다");
            return Ok(None);
        };

        let child = std::process::Command::new(&exe_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| YapiError::Custom(format!("테스트 대상 시작 실패: {e}")))?;
        *slot = Some(child);

        for _ in 0..50 {
            if let Ok((process, pid)) = find_target_process("x86-for-test.exe") {
                return Ok(Some((process, pid, TargetGuard::acquire())));
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        if let Some(mut child) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Err(YapiError::Process(ProcessError::OperationFailed {
            operation: "FindTargetProcessAfterSpawn",
        }))
    }
}

#[ignore]
#[test]
fn test_wow64_injection() -> Result<()> {
    unsafe {
        let Some((process_handle, process_id, _target_guard)) = ensure_x86_target()? else {
            return Ok(());
        };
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
            MB_OK as u64,
        ];

        println!("MessageBoxA parameters:");
        println!("  hWnd: NULL");
        println!("  lpText: 0x{:X}", message_mem.address().as_ptr() as u64);
        println!("  lpCaption: 0x{:X}", caption_mem.address().as_ptr() as u64);
        println!("  uType: MB_OK ({})", MB_OK);

        println!("Executing MessageBoxA in target process...");
        let result = message_box.call_function(&params)?;
        println!("MessageBoxA returned: {}", result);

        assert_ne!(CloseHandle(process_handle), 0);

        Ok(())
    }
}

#[test]
fn test_process_writer_wow64() -> Result<()> {
    unsafe {
        let Some((process_handle, _, _target_guard)) = ensure_x86_target()? else {
            return Ok(());
        };
        let test_data = "Test Data\0";

        let writer = ProcessWriter::new(process_handle, test_data.as_bytes(), PAGE_READWRITE)?;
        assert!(writer.address().as_ptr() != std::ptr::null_mut());

        let address = writer.address().as_ptr() as u64;
        assert!(
            address < 0x100000000,
            "Memory allocated above 4GB in WOW64 process"
        );

        println!("Memory allocated at 0x{:X}", address);

        assert_ne!(CloseHandle(process_handle), 0);
        Ok(())
    }
}

#[test]
fn test_find_process() -> Result<()> {
    unsafe {
        let Some((handle, pid, _target_guard)) = ensure_x86_target()? else {
            return Ok(());
        };
        println!("Found test process. PID: {}", pid);
        assert!(pid > 0, "Invalid process ID");
        assert_ne!(CloseHandle(handle), 0);
        Ok(())
    }
}
