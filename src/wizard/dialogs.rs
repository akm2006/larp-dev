use super::*;

struct OvpnPromptState {
    user_edit: HWND,
    pass_edit: HWND,
    done: bool,
    result: Option<(String, String)>,
}

const ID_CRED_OK: usize = 9001;
const ID_CRED_CANCEL: usize = 9002;

unsafe extern "system" fn cred_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut OvpnPromptState;
    match msg {
        WM_CREATE => {
            let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xffff;
            if !ptr.is_null() {
                if id == ID_CRED_OK {
                    let mut ubuf = [0u16; 256];
                    let mut pbuf = [0u16; 256];
                    let ulen = GetWindowTextW((*ptr).user_edit, &mut ubuf);
                    let plen = GetWindowTextW((*ptr).pass_edit, &mut pbuf);
                    let u = String::from_utf16_lossy(&ubuf[..ulen as usize]).trim().to_string();
                    let p = String::from_utf16_lossy(&pbuf[..plen as usize]).to_string();
                    if !u.is_empty() && !p.is_empty() {
                        (*ptr).result = Some((u, p));
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    }
                } else if id == ID_CRED_CANCEL {
                    (*ptr).done = true;
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).done = true;
            }
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Prompts natively for OpenVPN username/password (used by Proton VPN / commercial `.ovpn` profiles).
pub unsafe fn prompt_ovpn_credentials(owner: HWND, filename_hint: &str) -> Option<(String, String)> {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let cls = to_wide("LarpOvpnCredDlg");
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(cred_wnd_proc),
        hInstance: hinst.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: windows::Win32::Graphics::Gdi::HBRUSH(
            (windows::Win32::Graphics::Gdi::COLOR_WINDOW.0 + 1) as *mut core::ffi::c_void,
        ),
        lpszClassName: PCWSTR(cls.as_ptr()),
        ..Default::default()
    };
    RegisterClassW(&wc);

    let state = Box::into_raw(Box::new(OvpnPromptState {
        user_edit: HWND::default(),
        pass_edit: HWND::default(),
        done: false,
        result: None,
    }));

    let dpi = if !owner.0.is_null() {
        GetDpiForWindow(owner).max(96)
    } else {
        96
    };
    let w = s(400, dpi);
    let h = s(228, dpi);
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);
    let title = to_wide("OpenVPN Credentials Required");
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;

    let Ok(dlg) = CreateWindowExW(
        Default::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        (sx - w) / 2,
        (sy - h) / 2,
        w,
        h,
        owner,
        HMENU::default(),
        hinst,
        Some(state as *const core::ffi::c_void),
    ) else {
        drop(Box::from_raw(state));
        return None;
    };

    let font = make_font(s(12, dpi), 400, "Segoe UI Variable Text");
    let make_ctrl = |class: &str, text: &str, cstyle: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let wc_name = to_wide(class);
        let wt = to_wide(text);
        let h_ctrl = CreateWindowExW(
            Default::default(),
            PCWSTR(wc_name.as_ptr()),
            PCWSTR(wt.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(cstyle),
            s(x, dpi),
            s(y, dpi),
            s(cw, dpi),
            s(ch, dpi),
            dlg,
            HMENU(id as *mut core::ffi::c_void),
            hinst,
            None,
        )
        .unwrap_or_default();
        let _ = SendMessageW(h_ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        h_ctrl
    };

    let hint = format!(
        "Profile: {filename_hint}\nFor Proton VPN, use your OpenVPN/IKEv2 credentials from account.protonvpn.com (not your login password)."
    );
    make_ctrl(
        "STATIC",
        &hint,
        WS_CHILD.0 | WS_VISIBLE.0,
        16,
        12,
        352,
        44,
        0,
    );
    make_ctrl("STATIC", "Username:", WS_CHILD.0 | WS_VISIBLE.0, 16, 66, 84, 20, 0);
    let u_edit = make_ctrl(
        "EDIT",
        "",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
        104,
        64,
        264,
        24,
        101,
    );
    make_ctrl("STATIC", "Password:", WS_CHILD.0 | WS_VISIBLE.0, 16, 100, 84, 20, 0);
    let p_edit = make_ctrl(
        "EDIT",
        "",
        WS_CHILD.0
            | WS_VISIBLE.0
            | WS_BORDER.0
            | WS_TABSTOP.0
            | (ES_AUTOHSCROLL as u32)
            | (ES_PASSWORD as u32),
        104,
        98,
        264,
        24,
        102,
    );
    make_ctrl(
        "BUTTON",
        "Continue",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON as u32),
        200,
        142,
        80,
        28,
        ID_CRED_OK,
    );
    make_ctrl(
        "BUTTON",
        "Cancel",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
        288,
        142,
        80,
        28,
        ID_CRED_CANCEL,
    );

    (*state).user_edit = u_edit;
    (*state).pass_edit = p_edit;
    if !owner.0.is_null() {
        let _ = EnableWindow(owner, false);
    }
    let _ = ShowWindow(dlg, SW_SHOWNORMAL);
    let _ = SetFocus(u_edit);

    let mut msg = MSG::default();
    while !(*state).done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
        if msg.message == WM_KEYDOWN {
            if msg.wParam.0 as u16 == VK_RETURN.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_CRED_OK), LPARAM(0));
                continue;
            } else if msg.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_CRED_CANCEL), LPARAM(0));
                continue;
            }
        }
        let _ = TranslateMessage(&msg);
        let _ = DispatchMessageW(&msg);
    }

    if !owner.0.is_null() {
        let _ = EnableWindow(owner, true);
        let _ = SetForegroundWindow(owner);
    }
    let res = (*state).result.clone();
    let _ = DeleteObject(font);
    drop(Box::from_raw(state));
    res
}

struct CustomRulePromptState {
    dom_edit: HWND,
    region_edit: HWND,
    region_lbl: HWND,
    lane_btn: HWND,
    plane: AdaptivePlane,
    test_mode: bool,
    dark: bool,
    bg_brush: HBRUSH,
    edit_brush: HBRUSH,
    done: bool,
    result: Option<(String, AdaptivePlane, Option<String>)>,
}

const ID_RULE_OK: usize = 9101;
const ID_RULE_CANCEL: usize = 9102;
const ID_RULE_LANE: usize = 9103;

pub(super) unsafe fn show_selection_menu(
    hwnd: HWND,
    anchor: RECT,
    items: &[(&str, bool)],
    selected_idx: Option<usize>,
) -> Option<usize> {
    if items.is_empty() {
        return None;
    }
    let menu = CreatePopupMenu().ok()?;
    for (idx, (label, enabled)) in items.iter().enumerate() {
        let w = to_wide(label);
        let flags = if *enabled {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let _ = AppendMenuW(menu, flags, idx + 1, PCWSTR(w.as_ptr()));
    }
    if let Some(sel) = selected_idx {
        if sel < items.len() {
            let _ = CheckMenuRadioItem(menu, 1, items.len() as u32, (sel + 1) as u32, MF_BYCOMMAND.0);
        }
    }
    let mut pt_scr = POINT {
        x: anchor.left,
        y: anchor.bottom + 2,
    };
    let _ = ClientToScreen(hwnd, &mut pt_scr);
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_LEFTBUTTON,
        pt_scr.x,
        pt_scr.y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(menu);
    if cmd.0 > 0 {
        Some((cmd.0 as usize) - 1)
    } else {
        None
    }
}

pub(super) unsafe fn show_selection_menu_screen(
    hwnd: HWND,
    screen_x: i32,
    screen_y: i32,
    items: &[(&str, bool)],
    selected_idx: Option<usize>,
) -> Option<usize> {
    if items.is_empty() {
        return None;
    }
    let menu = CreatePopupMenu().ok()?;
    for (idx, (label, enabled)) in items.iter().enumerate() {
        let w = to_wide(label);
        let flags = if *enabled {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let _ = AppendMenuW(menu, flags, idx + 1, PCWSTR(w.as_ptr()));
    }
    if let Some(sel) = selected_idx {
        if sel < items.len() {
            let _ = CheckMenuRadioItem(menu, 1, items.len() as u32, (sel + 1) as u32, MF_BYCOMMAND.0);
        }
    }
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_LEFTBUTTON,
        screen_x,
        screen_y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(menu);
    if cmd.0 > 0 {
        Some((cmd.0 as usize) - 1)
    } else {
        None
    }
}

unsafe extern "system" fn rule_dlg_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut CustomRulePromptState;
    match msg {
        WM_CREATE => {
            let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            LRESULT(0)
        }
        WM_ERASEBKGND => {
            if !ptr.is_null() {
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                FillRect(HDC(wparam.0 as *mut core::ffi::c_void), &rc, (*ptr).bg_brush);
                return LRESULT(1);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => {
            if !ptr.is_null() {
                let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                let (fg, bg) = if (*ptr).dark {
                    (COLORREF(0x00F3_F3F3), COLORREF(0x0020_2020))
                } else {
                    (COLORREF(0x001A_1A1A), COLORREF(0x00F3_F3F3))
                };
                SetTextColor(hdc, fg);
                SetBkColor(hdc, bg);
                return LRESULT((*ptr).bg_brush.0 as isize);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLOREDIT => {
            if !ptr.is_null() {
                let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                let (fg, bg) = if (*ptr).dark {
                    (COLORREF(0x00F3_F3F3), COLORREF(0x002D_2D2D))
                } else {
                    (COLORREF(0x001A_1A1A), COLORREF(0x00FF_FFFF))
                };
                SetTextColor(hdc, fg);
                SetBkColor(hdc, bg);
                return LRESULT((*ptr).edit_brush.0 as isize);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xffff;
            if !ptr.is_null() {
                if id == ID_RULE_LANE && !(*ptr).test_mode {
                    let choices = [
                        ("Direct (ISP)", true),
                        ("ISP Bypass (DPI Split)", true),
                        ("Cloudflare WARP", true),
                        ("VPN", true),
                    ];
                    let cur = match (*ptr).plane {
                        AdaptivePlane::Direct => 0,
                        AdaptivePlane::DpiDirect => 1,
                        AdaptivePlane::Warp => 2,
                        AdaptivePlane::Vpn => 3,
                    };
                    let mut brc = RECT::default();
                    let _ = GetWindowRect((*ptr).lane_btn, &mut brc);
                    if let Some(pick) =
                        show_selection_menu_screen(hwnd, brc.left, brc.bottom + 2, &choices, Some(cur))
                    {
                        (*ptr).plane = match pick {
                            0 => AdaptivePlane::Direct,
                            1 => AdaptivePlane::DpiDirect,
                            2 => AdaptivePlane::Warp,
                            _ => AdaptivePlane::Vpn,
                        };
                        let wlbl = to_wide(&format!(
                            "Route via: {} ▾",
                            (*ptr).plane.short_label()
                        ));
                        let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                            (*ptr).lane_btn,
                            PCWSTR(wlbl.as_ptr()),
                        );
                        let is_vpn = (*ptr).plane == AdaptivePlane::Vpn;
                        if !(*ptr).region_edit.0.is_null() {
                            let _ = EnableWindow((*ptr).region_edit, is_vpn);
                        }
                        if !(*ptr).region_lbl.0.is_null() {
                            let rlbl = to_wide(if is_vpn {
                                "Optional VPN region/ID pin (e.g. SG, NL, protonjp):"
                            } else {
                                "Optional VPN region/ID pin (select VPN above):"
                            });
                            let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                                (*ptr).region_lbl,
                                PCWSTR(rlbl.as_ptr()),
                            );
                        }
                    }
                } else if id == ID_RULE_OK {
                    let mut buf = [0u16; 256];
                    let len = GetWindowTextW((*ptr).dom_edit, &mut buf);
                    let raw = String::from_utf16_lossy(&buf[..len as usize]);
                    let parsed = if (*ptr).test_mode {
                        normalize_domain_pattern(&raw)
                    } else {
                        canonical_pin_pattern(&raw)
                    };
                    if let Some(clean) = parsed {
                        let target_vpn = if !(*ptr).test_mode
                            && (*ptr).plane == AdaptivePlane::Vpn
                            && !(*ptr).region_edit.0.is_null()
                        {
                            let mut rbuf = [0u16; 128];
                            let rlen = GetWindowTextW((*ptr).region_edit, &mut rbuf);
                            let rraw = String::from_utf16_lossy(&rbuf[..rlen as usize]);
                            normalize_vpn_target(&rraw)
                        } else {
                            None
                        };
                        (*ptr).result = Some((clean, (*ptr).plane, target_vpn));
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    }
                } else if id == ID_RULE_CANCEL {
                    (*ptr).done = true;
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).done = true;
            }
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub unsafe fn prompt_custom_rule(
    owner: HWND,
    dark: bool,
) -> Option<(String, AdaptivePlane, Option<String>)> {
    prompt_rule_or_test(owner, dark, false)
}

pub(super) unsafe fn prompt_test_domain(owner: HWND, dark: bool) -> Option<String> {
    prompt_rule_or_test(owner, dark, true).map(|(host, _, _)| host)
}

pub(super) unsafe fn prompt_app_search(owner: HWND, dark: bool, current: &str) -> Option<String> {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let cls = to_wide("LarpAppSearchDlg");
    let bg_brush = CreateSolidBrush(COLORREF(if dark { 0x0020_2020 } else { 0x00F3_F3F3 }));
    let edit_brush = CreateSolidBrush(COLORREF(if dark { 0x002D_2D2D } else { 0x00FF_FFFF }));

    struct SearchDlgState {
        edit: HWND,
        dark: bool,
        bg_brush: HBRUSH,
        edit_brush: HBRUSH,
        done: bool,
        result: Option<String>,
    }

    unsafe extern "system" fn search_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut SearchDlgState;
        match msg {
            WM_CREATE => {
                let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
                LRESULT(0)
            }
            WM_ERASEBKGND => {
                if !ptr.is_null() {
                    let mut rc = RECT::default();
                    let _ = GetClientRect(hwnd, &mut rc);
                    FillRect(HDC(wparam.0 as *mut core::ffi::c_void), &rc, (*ptr).bg_brush);
                    return LRESULT(1);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => {
                if !ptr.is_null() {
                    let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                    let (fg, bg) = if (*ptr).dark {
                        (COLORREF(0x00F3_F3F3), COLORREF(0x0020_2020))
                    } else {
                        (COLORREF(0x001A_1A1A), COLORREF(0x00F3_F3F3))
                    };
                    SetTextColor(hdc, fg);
                    SetBkColor(hdc, bg);
                    return LRESULT((*ptr).bg_brush.0 as isize);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CTLCOLOREDIT => {
                if !ptr.is_null() {
                    let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                    let (fg, bg) = if (*ptr).dark {
                        (COLORREF(0x00F3_F3F3), COLORREF(0x002D_2D2D))
                    } else {
                        (COLORREF(0x001A_1A1A), COLORREF(0x00FF_FFFF))
                    };
                    SetTextColor(hdc, fg);
                    SetBkColor(hdc, bg);
                    return LRESULT((*ptr).edit_brush.0 as isize);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xffff;
                if !ptr.is_null() {
                    if id == ID_RULE_OK {
                        let mut buf = [0u16; 256];
                        let len = GetWindowTextW((*ptr).edit, &mut buf);
                        let raw = String::from_utf16_lossy(&buf[..len as usize]);
                        (*ptr).result = Some(raw.trim().to_string());
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    } else if id == ID_RULE_CANCEL {
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    (*ptr).done = true;
                }
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(search_wnd_proc),
        hInstance: hinst.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: HBRUSH::default(),
        lpszClassName: PCWSTR(cls.as_ptr()),
        ..Default::default()
    };
    RegisterClassW(&wc);

    let state = Box::into_raw(Box::new(SearchDlgState {
        edit: HWND::default(),
        dark,
        bg_brush,
        edit_brush,
        done: false,
        result: None,
    }));

    let dpi = if !owner.0.is_null() {
        GetDpiForWindow(owner).max(96)
    } else {
        96
    };
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let cw = s(400, dpi);
    let ch = s(128, dpi);
    let mut wr = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    let _ = AdjustWindowRectExForDpi(&mut wr, style, false, WINDOW_EX_STYLE(0), dpi);
    let w = wr.right - wr.left;
    let h = wr.bottom - wr.top;
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);
    let mut or = RECT::default();
    let (dx, dy) = if !owner.0.is_null() && GetWindowRect(owner, &mut or).is_ok() {
        let px = or.left + ((or.right - or.left) - w) / 2;
        let py = or.top + ((or.bottom - or.top) - h) / 2;
        (px.clamp(16, (sx - w - 16).max(16)), py.clamp(16, (sy - h - 16).max(16)))
    } else {
        (((sx - w) / 2).max(16), ((sy - h) / 2).max(16))
    };

    let title = to_wide("Filter Installed Apps");
    let Ok(dlg) = CreateWindowExW(
        Default::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        dx,
        dy,
        w,
        h,
        owner,
        HMENU::default(),
        hinst,
        Some(state as *const core::ffi::c_void),
    ) else {
        let _ = DeleteObject(bg_brush);
        let _ = DeleteObject(edit_brush);
        drop(Box::from_raw(state));
        return None;
    };
    apply_fluent_dwm_chrome(dlg, dark, false);

    let font = make_font(s(14, dpi), 400, "Segoe UI Variable Text");
    let make_ctrl = |class: &str, text: &str, cstyle: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let wc_name = to_wide(class);
        let wt = to_wide(text);
        let h_ctrl = CreateWindowExW(
            Default::default(),
            PCWSTR(wc_name.as_ptr()),
            PCWSTR(wt.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(cstyle),
            s(x, dpi),
            s(y, dpi),
            s(cw, dpi),
            s(ch, dpi),
            dlg,
            HMENU(id as *mut core::ffi::c_void),
            hinst,
            None,
        )
        .unwrap_or_default();
        let _ = SendMessageW(h_ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        h_ctrl
    };

    make_ctrl(
        "STATIC",
        "App name or executable (leave empty to show all):",
        WS_CHILD.0 | WS_VISIBLE.0,
        16,
        14,
        368,
        20,
        0,
    );
    let edit = make_ctrl(
        "EDIT",
        current,
        WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
        16,
        38,
        368,
        26,
        301,
    );
    make_ctrl(
        "BUTTON",
        "Filter",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON as u32),
        204,
        80,
        86,
        32,
        ID_RULE_OK,
    );
    make_ctrl(
        "BUTTON",
        "Cancel",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
        298,
        80,
        86,
        32,
        ID_RULE_CANCEL,
    );

    (*state).edit = edit;
    if !owner.0.is_null() {
        let _ = EnableWindow(owner, false);
    }
    let _ = ShowWindow(dlg, SW_SHOWNORMAL);
    let _ = SetFocus(edit);
    let _ = SendMessageW(edit, 0x00B1, WPARAM(0), LPARAM(-1)); // EM_SETSEL all

    let mut msg = MSG::default();
    while !(*state).done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
        if msg.message == WM_KEYDOWN {
            if msg.wParam.0 as u16 == VK_RETURN.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_OK), LPARAM(0));
                continue;
            } else if msg.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_CANCEL), LPARAM(0));
                continue;
            }
        }
        let _ = TranslateMessage(&msg);
        let _ = DispatchMessageW(&msg);
    }

    if !owner.0.is_null() {
        let _ = EnableWindow(owner, true);
        let _ = SetForegroundWindow(owner);
    }
    let res = (*state).result.clone();
    let _ = DeleteObject(font);
    let _ = DeleteObject(bg_brush);
    let _ = DeleteObject(edit_brush);
    drop(Box::from_raw(state));
    res
}

unsafe fn prompt_rule_or_test(
    owner: HWND,
    dark: bool,
    test_mode: bool,
) -> Option<(String, AdaptivePlane, Option<String>)> {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let cls = to_wide("LarpAdaptiveRuleDlg");
    let bg_brush = CreateSolidBrush(COLORREF(if dark { 0x0020_2020 } else { 0x00F3_F3F3 }));
    let edit_brush = CreateSolidBrush(COLORREF(if dark { 0x002D_2D2D } else { 0x00FF_FFFF }));
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(rule_dlg_wnd_proc),
        hInstance: hinst.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: HBRUSH::default(),
        lpszClassName: PCWSTR(cls.as_ptr()),
        ..Default::default()
    };
    RegisterClassW(&wc);

    let state = Box::into_raw(Box::new(CustomRulePromptState {
        dom_edit: HWND::default(),
        region_edit: HWND::default(),
        region_lbl: HWND::default(),
        lane_btn: HWND::default(),
        plane: AdaptivePlane::Direct,
        test_mode,
        dark,
        bg_brush,
        edit_brush,
        done: false,
        result: None,
    }));

    let dpi = if !owner.0.is_null() {
        GetDpiForWindow(owner).max(96)
    } else {
        96
    };
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let cw = s(460, dpi);
    let ch = s(if test_mode { 132 } else { 232 }, dpi);
    let mut wr = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    let _ = AdjustWindowRectExForDpi(&mut wr, style, false, WINDOW_EX_STYLE(0), dpi);
    let w = wr.right - wr.left;
    let h = wr.bottom - wr.top;
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);
    let mut or = RECT::default();
    let (dx, dy) = if !owner.0.is_null() && GetWindowRect(owner, &mut or).is_ok() {
        let px = or.left + ((or.right - or.left) - w) / 2;
        let py = or.top + ((or.bottom - or.top) - h) / 2;
        (px.clamp(16, (sx - w - 16).max(16)), py.clamp(16, (sy - h - 16).max(16)))
    } else {
        (((sx - w) / 2).max(16), ((sy - h) / 2).max(16))
    };

    let title = to_wide(if test_mode {
        "Test Adaptive Domain / IP"
    } else {
        "Add Adaptive Rule"
    });

    let Ok(dlg) = CreateWindowExW(
        Default::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        dx,
        dy,
        w,
        h,
        owner,
        HMENU::default(),
        hinst,
        Some(state as *const core::ffi::c_void),
    ) else {
        let _ = DeleteObject(bg_brush);
        let _ = DeleteObject(edit_brush);
        drop(Box::from_raw(state));
        return None;
    };
    apply_fluent_dwm_chrome(dlg, dark, false);

    let font = make_font(s(14, dpi), 400, "Segoe UI Variable Text");
    let make_ctrl = |class: &str, text: &str, cstyle: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let wc_name = to_wide(class);
        let wt = to_wide(text);
        let h_ctrl = CreateWindowExW(
            Default::default(),
            PCWSTR(wc_name.as_ptr()),
            PCWSTR(wt.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(cstyle),
            s(x, dpi),
            s(y, dpi),
            s(cw, dpi),
            s(ch, dpi),
            dlg,
            HMENU(id as *mut core::ffi::c_void),
            hinst,
            None,
        )
        .unwrap_or_default();
        let _ = SendMessageW(h_ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        h_ctrl
    };

    make_ctrl(
        "STATIC",
        if test_mode {
            "Enter domain, wildcard, or IP (e.g. instagram.com):"
        } else {
            "Domain, *.domain, IP, or CIDR (e.g. openai.com or 198.51.100.0/24):"
        },
        WS_CHILD.0 | WS_VISIBLE.0,
        16,
        14,
        428,
        20,
        0,
    );
    let d_edit = make_ctrl(
        "EDIT",
        "",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
        16,
        38,
        428,
        26,
        201,
    );

    let (l_btn, r_lbl, r_edit, btn_y) = if test_mode {
        (HWND::default(), HWND::default(), HWND::default(), 84)
    } else {
        let lb = make_ctrl(
            "BUTTON",
            "Route via: Direct ▾",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
            16,
            74,
            428,
            30,
            ID_RULE_LANE,
        );
        let rl = make_ctrl(
            "STATIC",
            "Optional VPN region/ID pin (select VPN above):",
            WS_CHILD.0 | WS_VISIBLE.0,
            16,
            114,
            428,
            20,
            0,
        );
        let re = make_ctrl(
            "EDIT",
            "",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
            16,
            138,
            428,
            26,
            202,
        );
        let _ = EnableWindow(re, false);
        (lb, rl, re, 182)
    };

    make_ctrl(
        "BUTTON",
        if test_mode { "Test" } else { "Add Rule" },
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON as u32),
        254,
        btn_y,
        90,
        32,
        ID_RULE_OK,
    );
    make_ctrl(
        "BUTTON",
        "Cancel",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
        354,
        btn_y,
        90,
        32,
        ID_RULE_CANCEL,
    );

    (*state).dom_edit = d_edit;
    (*state).region_lbl = r_lbl;
    (*state).region_edit = r_edit;
    (*state).lane_btn = l_btn;
    if !owner.0.is_null() {
        let _ = EnableWindow(owner, false);
    }
    let _ = ShowWindow(dlg, SW_SHOWNORMAL);
    let _ = SetFocus(d_edit);

    let mut msg = MSG::default();
    while !(*state).done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
        if msg.message == WM_KEYDOWN {
            if msg.wParam.0 as u16 == VK_RETURN.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_OK), LPARAM(0));
                continue;
            } else if msg.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_CANCEL), LPARAM(0));
                continue;
            }
        }
        let _ = TranslateMessage(&msg);
        let _ = DispatchMessageW(&msg);
    }

    if !owner.0.is_null() {
        let _ = EnableWindow(owner, true);
        let _ = SetForegroundWindow(owner);
    }
    let res = (*state).result.clone();
    let _ = DeleteObject(font);
    let _ = DeleteObject(bg_brush);
    let _ = DeleteObject(edit_brush);
    drop(Box::from_raw(state));
    res
}
