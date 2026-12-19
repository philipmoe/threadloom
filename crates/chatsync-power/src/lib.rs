use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    EnteringSleep,
    Resumed,
    PowerStatusChanged { on_battery: bool },
}

#[derive(Debug, Clone, Copy)]
pub struct DebouncePolicy {
    pub lan_quiet: Duration,
    pub lan_max_wait: Duration,
    pub cloud_quiet: Duration,
    pub cloud_max_wait: Duration,
    pub cloud_poll_active: Duration,
    pub cloud_poll_idle: Duration,
    pub lazy_r2_checkpoint: Duration,
}

impl DebouncePolicy {
    /// Adaptive timing that keeps 2-PC Wi-Fi snappy while slashing battery & R2 ops.
    pub fn for_power(on_battery: bool, keep_fast_cloud_on_battery: bool) -> Self {
        if on_battery && !keep_fast_cloud_on_battery {
            Self {
                lan_quiet: Duration::from_millis(1500),
                lan_max_wait: Duration::from_secs(6),
                cloud_quiet: Duration::from_secs(60),
                cloud_max_wait: Duration::from_secs(300),
                cloud_poll_active: Duration::from_secs(120),
                cloud_poll_idle: Duration::from_secs(600),
                lazy_r2_checkpoint: Duration::from_secs(600),
            }
        } else {
            Self {
                lan_quiet: Duration::from_millis(1500),
                lan_max_wait: Duration::from_secs(6),
                cloud_quiet: Duration::from_secs(20),
                cloud_max_wait: Duration::from_secs(90),
                cloud_poll_active: Duration::from_secs(30),
                cloud_poll_idle: Duration::from_secs(180),
                lazy_r2_checkpoint: Duration::from_secs(300),
            }
        }
    }
}

/// Apply Windows EcoQoS (Efficiency Mode) + below-normal priority so the background
/// daemon stays parked on efficiency cores with negligible battery/frame impact.
#[cfg(windows)]
pub fn enable_efficiency_mode() -> bool {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
        BELOW_NORMAL_PRIORITY_CLASS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    };

    unsafe {
        let proc = GetCurrentProcess();
        let _ = SetPriorityClass(proc, BELOW_NORMAL_PRIORITY_CLASS);
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        };
        let ok = SetProcessInformation(
            proc,
            ProcessPowerThrottling,
            &state as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        ok != 0
    }
}

#[cfg(not(windows))]
pub fn enable_efficiency_mode() -> bool {
    false
}

/// Query whether the machine is currently running on battery power.
#[cfg(windows)]
pub fn is_on_battery() -> bool {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    unsafe {
        let mut status: SYSTEM_POWER_STATUS = std::mem::zeroed();
        if GetSystemPowerStatus(&mut status) != 0 {
            // ACLineStatus: 0 = offline (battery), 1 = online (AC), 255 = unknown.
            status.ACLineStatus == 0
        } else {
            false
        }
    }
}

#[cfg(not(windows))]
pub fn is_on_battery() -> bool {
    false
}

/// Spawn a lightweight OS power-event listener (Windows `WM_POWERBROADCAST`).
/// Uses a blocking message loop — zero polling CPU usage!
#[cfg(windows)]
pub fn spawn_power_listener(tx: mpsc::UnboundedSender<PowerEvent>) {
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, HWND_MESSAGE, MSG, PBT_APMPOWERSTATUSCHANGE, PBT_APMRESUMEAUTOMATIC,
        PBT_APMSUSPEND, WM_POWERBROADCAST, WNDCLASSW,
    };

    static SENDER: OnceLock<mpsc::UnboundedSender<PowerEvent>> = OnceLock::new();
    let _ = SENDER.set(tx);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_POWERBROADCAST {
            if let Some(tx) = SENDER.get() {
                match wparam as u32 {
                    PBT_APMSUSPEND => {
                        let _ = tx.send(PowerEvent::EnteringSleep);
                    }
                    PBT_APMRESUMEAUTOMATIC => {
                        let _ = tx.send(PowerEvent::Resumed);
                    }
                    PBT_APMPOWERSTATUSCHANGE => {
                        let _ = tx.send(PowerEvent::PowerStatusChanged {
                            on_battery: is_on_battery(),
                        });
                    }
                    _ => {}
                }
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    let _ = std::thread::Builder::new()
        .name("chatsync-power-hwnd".into())
        .spawn(move || unsafe {
            let class_name: Vec<u16> = "ChatsyncPowerMsgWnd\0".encode_utf16().collect();
            let hinst = GetModuleHandleW(std::ptr::null());
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name.as_ptr(),
                ..std::mem::zeroed()
            };
            let _ = RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                tracing::warn!("Could not create power broadcast message window");
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
}

#[cfg(not(windows))]
pub fn spawn_power_listener(_tx: mpsc::UnboundedSender<PowerEvent>) {}
