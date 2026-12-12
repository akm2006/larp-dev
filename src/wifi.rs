use crate::config::Mode;
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, WPARAM};
use windows::Win32::NetworkManagement::WiFi::{
    wlan_interface_state_connected, wlan_intf_opcode_current_connection,
    wlan_notification_acm_connection_complete, wlan_notification_acm_disconnected,
    WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
    WlanRegisterNotification, L2_NOTIFICATION_DATA, WLAN_CONNECTION_ATTRIBUTES,
    WLAN_INTERFACE_INFO_LIST, WLAN_NOTIFICATION_SOURCE_ACM, WLAN_NOTIFICATION_SOURCE_NONE,
};
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiDecision {
    NoAction,
    Engage(Mode),
    ClearManualOverride,
}

/// Pure, non-fighting Wi-Fi Auto-Protect decision engine.
pub fn evaluate_wifi_autoprotect(
    enabled: bool,
    protect_mode: Mode,
    current_ssid: Option<&str>,
    trusted_ssids: &[String],
    manual_override_ssid: Option<&str>,
    active_mode: Mode,
) -> WifiDecision {
    let Some(ssid) = current_ssid.filter(|s| !s.is_empty()) else {
        return if manual_override_ssid.is_some() {
            WifiDecision::ClearManualOverride
        } else {
            WifiDecision::NoAction
        };
    };

    if let Some(ov) = manual_override_ssid {
        if ov != ssid {
            if !enabled || trusted_ssids.iter().any(|t| t == ssid) || active_mode != Mode::Normal {
                return WifiDecision::ClearManualOverride;
            }
            return WifiDecision::Engage(protect_mode);
        }
        return WifiDecision::NoAction;
    }

    if !enabled {
        return WifiDecision::NoAction;
    }
    if trusted_ssids.iter().any(|t| t == ssid) {
        return WifiDecision::NoAction;
    }
    if active_mode != Mode::Normal {
        return WifiDecision::NoAction;
    }

    WifiDecision::Engage(match protect_mode {
        Mode::Vpn => Mode::Vpn,
        _ => Mode::Warp,
    })
}

/// Returns the currently connected Wi-Fi SSID (if any). Safe on desktops without Wi-Fi adapters.
pub fn current_wifi_ssid() -> Option<String> {
    unsafe {
        let mut neg_ver: u32 = 0;
        let mut handle = HANDLE::default();
        if WlanOpenHandle(2, None, &mut neg_ver, &mut handle) != 0 || handle.is_invalid() {
            return None;
        }

        let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let rc = WlanEnumInterfaces(handle, None, &mut list_ptr);
        if rc != 0 || list_ptr.is_null() {
            let _ = WlanCloseHandle(handle, None);
            return None;
        }

        let count = (*list_ptr).dwNumberOfItems as usize;
        let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
        let mut found = None;

        for info in infos {
            if info.isState != wlan_interface_state_connected {
                continue;
            }
            let mut data_size: u32 = 0;
            let mut data_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let qrc = WlanQueryInterface(
                handle,
                &info.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                None,
                &mut data_size,
                &mut data_ptr,
                None,
            );
            if qrc == 0
                && !data_ptr.is_null()
                && (data_size as usize) >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>()
            {
                let attrs = &*(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
                let raw_ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
                let len = (raw_ssid.uSSIDLength as usize).min(raw_ssid.ucSSID.len());
                if len > 0 {
                    found = Some(String::from_utf8_lossy(&raw_ssid.ucSSID[..len]).into_owned());
                }
            }
            if !data_ptr.is_null() {
                WlanFreeMemory(data_ptr);
            }
            if found.is_some() {
                break;
            }
        }

        WlanFreeMemory(list_ptr as *const core::ffi::c_void);
        let _ = WlanCloseHandle(handle, None);
        found
    }
}

struct WifiWatchCtx {
    hwnd_raw: isize,
    msg_id: u32,
}

unsafe extern "system" fn wlan_notify_callback(
    data: *mut L2_NOTIFICATION_DATA,
    context: *mut core::ffi::c_void,
) {
    if data.is_null() || context.is_null() {
        return;
    }
    let d = &*data;
    if d.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM {
        return;
    }
    let code = d.NotificationCode as i32;
    if code == wlan_notification_acm_connection_complete.0
        || code == wlan_notification_acm_disconnected.0
    {
        let ctx = &*(context as *const WifiWatchCtx);
        let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
        let _ = PostMessageW(hwnd, ctx.msg_id, WPARAM(0), LPARAM(0));
    }
}

pub struct WifiWatcher {
    handle: HANDLE,
    ctx_ptr: *mut WifiWatchCtx,
}

impl Drop for WifiWatcher {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_invalid() {
                // Unregister BEFORE closing handle or freeing ctx_ptr to prevent callback UAF
                let _ = WlanRegisterNotification(
                    self.handle,
                    WLAN_NOTIFICATION_SOURCE_NONE,
                    true,
                    None,
                    None,
                    None,
                    None,
                );
                let _ = WlanCloseHandle(self.handle, None);
            }
            if !self.ctx_ptr.is_null() {
                drop(Box::from_raw(self.ctx_ptr));
                self.ctx_ptr = std::ptr::null_mut();
            }
        }
    }
}

pub fn register_wifi_watcher(hwnd_raw: isize, msg_id: u32) -> Option<WifiWatcher> {
    unsafe {
        let mut neg_ver: u32 = 0;
        let mut handle = HANDLE::default();
        if WlanOpenHandle(2, None, &mut neg_ver, &mut handle) != 0 || handle.is_invalid() {
            return None;
        }
        let ctx_ptr = Box::into_raw(Box::new(WifiWatchCtx { hwnd_raw, msg_id }));
        let rc = WlanRegisterNotification(
            handle,
            WLAN_NOTIFICATION_SOURCE_ACM,
            true,
            Some(wlan_notify_callback),
            Some(ctx_ptr as *const core::ffi::c_void),
            None,
            None,
        );
        if rc == 0 {
            Some(WifiWatcher { handle, ctx_ptr })
        } else {
            let _ = WlanCloseHandle(handle, None);
            drop(Box::from_raw(ctx_ptr));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engages_on_untrusted_wifi_when_enabled_and_normal() {
        let trusted = vec!["HomeWiFi".to_string()];
        assert_eq!(
            evaluate_wifi_autoprotect(true, Mode::Warp, Some("Airport_Free"), &trusted, None, Mode::Normal),
            WifiDecision::Engage(Mode::Warp)
        );
        assert_eq!(
            evaluate_wifi_autoprotect(true, Mode::Vpn, Some("HomeWiFi"), &trusted, None, Mode::Normal),
            WifiDecision::NoAction
        );
        assert_eq!(
            evaluate_wifi_autoprotect(false, Mode::Warp, Some("Airport_Free"), &trusted, None, Mode::Normal),
            WifiDecision::NoAction
        );
        assert_eq!(
            evaluate_wifi_autoprotect(true, Mode::Warp, Some("Airport_Free"), &trusted, None, Mode::Vpn),
            WifiDecision::NoAction
        );
    }

    #[test]
    fn respects_manual_override_until_ssid_changes() {
        let trusted = vec!["HomeWiFi".to_string()];
        // Staying on Airport_Free after user clicked Normal -> do not fight user
        assert_eq!(
            evaluate_wifi_autoprotect(
                true,
                Mode::Warp,
                Some("Airport_Free"),
                &trusted,
                Some("Airport_Free"),
                Mode::Normal
            ),
            WifiDecision::NoAction
        );
        // Moved to CafeWiFi -> manual override is stale, engage protection
        assert_eq!(
            evaluate_wifi_autoprotect(
                true,
                Mode::Vpn,
                Some("CafeWiFi"),
                &trusted,
                Some("Airport_Free"),
                Mode::Normal
            ),
            WifiDecision::Engage(Mode::Vpn)
        );
        // Moved home or disconnected -> clear override cleanly
        assert_eq!(
            evaluate_wifi_autoprotect(
                true,
                Mode::Warp,
                Some("HomeWiFi"),
                &trusted,
                Some("Airport_Free"),
                Mode::Normal
            ),
            WifiDecision::ClearManualOverride
        );
        assert_eq!(
            evaluate_wifi_autoprotect(true, Mode::Warp, None, &trusted, Some("Airport_Free"), Mode::Normal),
            WifiDecision::ClearManualOverride
        );
    }

    #[test]
    fn treats_empty_ssid_as_disconnected() {
        assert_eq!(
            evaluate_wifi_autoprotect(true, Mode::Warp, Some(""), &[], None, Mode::Normal),
            WifiDecision::NoAction
        );
        assert_eq!(
            evaluate_wifi_autoprotect(true, Mode::Warp, Some(""), &[], Some("Old"), Mode::Normal),
            WifiDecision::ClearManualOverride
        );
    }
}
