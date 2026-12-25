use std::ffi::c_void;
use windows_sys::Win32::System::{Memory::PAGE_READWRITE, Threading::GetCurrentProcess};
use yapi::{Architecture, ProcessHandle, ProcessWriter, YapiArch};

#[test]
fn test_process_writer() {
    unsafe {
        let process = GetCurrentProcess();
        let data = vec![1u8, 2, 3, 4];
        let writer = ProcessWriter::new(process, &data, PAGE_READWRITE).unwrap();

        let mut read_back = vec![0u8; 4];
        let mut bytes_read = 0usize;

        let success = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
            process,
            writer.address() as *const c_void,
            read_back.as_mut_ptr() as *mut c_void,
            4,
            &mut bytes_read,
        );

        assert_ne!(success, 0);
        assert_eq!(bytes_read, 4);
        assert_eq!(&read_back, &data);
    }
}

#[test]
fn test_get_module_handle_64_on_self() {
    let arch = YapiArch::new(Architecture::X64, Architecture::X64, Architecture::X64);
    let handle = unsafe { ProcessHandle::new(GetCurrentProcess(), arch) }.unwrap();

    let module = handle.get_module_handle_64("ntdll.dll").unwrap();
    assert!(module.base_address != 0, "ntdll base address is zero");
    assert!(module.size > 0, "ntdll size is zero");

    let func = handle
        .get_proc_address(module.base_address, "NtQueryInformationProcess")
        .unwrap();
    assert!(func > module.base_address, "export outside of module range");
}
#[test]
fn test_virtual_protect_on_self() {
    use windows_sys::Win32::System::Memory::PAGE_READONLY;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use yapi::{Architecture, ProcessHandle, ProcessWriter, YAPICall, YapiArch};

    unsafe {
        let data = [1u8, 2, 3, 4];
        let writer = ProcessWriter::new(GetCurrentProcess(), &data, PAGE_READWRITE).unwrap();

        let arch = YapiArch::new(Architecture::X64, Architecture::X64, Architecture::X64);
        let ph = ProcessHandle::new(GetCurrentProcess(), arch).unwrap();
        let ntdll = ph.get_ntdll_64().unwrap();

        let call = YAPICall::<()>::new_with_module_base(
            GetCurrentProcess(),
            ntdll,
            "NtGetCurrentProcessorNumber",
            true,
        )
        .unwrap();

        let old = call
            .virtual_protect(writer.address(), 4, PAGE_READONLY)
            .expect("virtual_protect failed");
        assert_eq!(old, PAGE_READWRITE);

        let restored = call
            .virtual_protect(writer.address(), 4, PAGE_READWRITE)
            .expect("virtual_protect restore failed");
        assert_eq!(restored, PAGE_READONLY);
    }
}

#[test]
fn test_call_64bit_ntdll_function_in_self() {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use yapi::YAPICall;

    unsafe {
        let mut call =
            YAPICall::<u32>::new_ntdll_64(GetCurrentProcess(), "NtGetCurrentProcessorNumber")
                .expect("new_ntdll_64 failed");

        match call.call_function(&[]) {
            Ok(n) => {
                println!("NtGetCurrentProcessorNumber = {n}");
                assert!(n < 65536);
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("WOW64"),
                    "unexpected error on wow64 self-call: {msg}"
                );
                println!("documented WOW64 limitation returned: {msg}");
            }
        }
    }
}
#[cfg(target_arch = "x86")]
#[test]
fn test_gate_suspended_thread_diag() {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use yapi::{Architecture, ProcessHandle, YapiArch};

    unsafe {
        let arch = YapiArch::new(Architecture::X64, Architecture::X64, Architecture::X64);
        let ph = ProcessHandle::new(GetCurrentProcess(), arch).unwrap();
        let base = ph.get_ntdll_64().unwrap();
        let f = ph
            .get_proc_address(base, "NtGetCurrentProcessorNumber")
            .unwrap();

        let h = yapi::utils::x64_gate::create_remote_thread_64_suspended(
            GetCurrentProcess(),
            true,
            f,
            0,
        )
        .expect("suspended create failed");
        println!("suspended thread handle created: {:?}", h);
    }
}

#[test]
fn test_call_64bit_function_in_native_x64_target() {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::Threading::{OpenProcess, PROCESS_ALL_ACCESS},
    };
    use yapi::YAPICall;

    unsafe {
        let snapshot = windows_sys::Win32::System::Diagnostics::ToolHelp::CreateToolhelp32Snapshot(
            windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPPROCESS,
            0,
        );
        assert!(!snapshot.is_null());
        let _guard = scopeguard::guard(snapshot, |h| {
            let _ = CloseHandle(h);
        });

        let mut pe32: windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W =
            std::mem::zeroed();
        pe32.dwSize = std::mem::size_of::<
            windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W,
        >() as u32;

        let mut target: Option<HANDLE> = None;
        if windows_sys::Win32::System::Diagnostics::ToolHelp::Process32FirstW(snapshot, &mut pe32)
            != 0
        {
            loop {
                let name = String::from_utf16_lossy(
                    &pe32.szExeFile[..pe32
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe32.szExeFile.len())],
                );
                if name.eq_ignore_ascii_case("explorer.exe") {
                    let h = OpenProcess(PROCESS_ALL_ACCESS, 0, pe32.th32ProcessID);
                    if !h.is_null() {
                        target = Some(h);
                        break;
                    }
                }
                if windows_sys::Win32::System::Diagnostics::ToolHelp::Process32NextW(
                    snapshot, &mut pe32,
                ) == 0
                {
                    break;
                }
            }
        }

        let Some(handle) = target else {
            println!("explorer.exe not found; skipping");
            return;
        };

        let mut call = YAPICall::<u32>::new_ntdll_64(handle, "NtGetCurrentProcessorNumber")
            .expect("new_ntdll_64 failed");
        let r = call.call_function(&[]).expect("remote 64bit call failed");
        println!("remote processor number = {r}");
        assert!(r < 65536);

        assert_ne!(CloseHandle(handle), 0);
    }
}

#[cfg(target_arch = "x86")]
#[test]
fn test_x64_target_with_full_low_address_space() {
    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Memory::{
        MEM_RESERVE, PAGE_NOACCESS, PAGE_READONLY, VirtualAllocEx,
    };
    use yapi::YAPICall;

    let system_root = std::env::var("SystemRoot").unwrap();
    let mut child = scopeguard::guard(
        Command::new(format!("{system_root}\\Sysnative\\cmd.exe"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
        |mut child| {
            let _ = child.kill();
            let _ = child.wait();
        },
    );
    let mut first_output = [0u8; 1];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut first_output)
        .unwrap();
    let process = child.as_raw_handle();

    unsafe {
        let mut size = 1usize << 30;
        while size >= 1 << 12 {
            while !VirtualAllocEx(process, std::ptr::null(), size, MEM_RESERVE, PAGE_NOACCESS)
                .is_null()
            {}
            size >>= 1;
        }

        let writer = ProcessWriter::new(process, &[1, 2, 3, 4], PAGE_READWRITE).unwrap();
        assert!(writer.address() > u32::MAX as u64);

        let mut call =
            YAPICall::<u64>::new_ntdll_64(process, "NtGetCurrentProcessorNumber").unwrap();
        assert!(call.call_function(&[]).unwrap() < 65536);

        let mut call = call.set_dw64_ret(true);
        assert!(call.call_function(&[]).unwrap() < 65536);

        let old = call
            .virtual_protect(writer.address(), 4, PAGE_READONLY)
            .unwrap();
        assert_eq!(old, PAGE_READWRITE);
        let old = call
            .virtual_protect(writer.address(), 4, PAGE_READWRITE)
            .unwrap();
        assert_eq!(old, PAGE_READONLY);
        assert!(call.virtual_query(writer.address()).is_err());

        let released = writer.address();
        drop(writer);
        assert!(call.virtual_protect(released, 4, PAGE_READONLY).is_err());
    }
}
