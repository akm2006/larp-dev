use crate::config::to_wide;
use crate::icons::{render_brand_rgba, render_icon_rgba, IconState};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HWND, RECT};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR,
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW,
    GdiFlush, SelectObject, SetBkMode, SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS,
    DRAW_TEXT_FORMAT, DT_CALCRECT, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FF_SWISS, HBITMAP, HBRUSH, HDC, HFONT, HGDIOBJ,
    OUT_DEFAULT_PRECIS, SRCCOPY, TRANSPARENT,
};
use windows::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_NORMAL, HICON};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_VALUE_TYPE,
};

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
}

#[inline]
const fn unpack_colorref(c: u32) -> (f32, f32, f32) {
    (
        (c & 0xff) as f32,
        ((c >> 8) & 0xff) as f32,
        ((c >> 16) & 0xff) as f32,
    )
}

#[inline]
const fn colorref_to_bgra(c: u32) -> u32 {
    let r = c & 0xff;
    let g = (c >> 8) & 0xff;
    let b = (c >> 16) & 0xff;
    0xff00_0000 | (r << 16) | (g << 8) | b
}

pub fn s(dip: i32, dpi: u32) -> i32 {
    (dip * (dpi as i32) + 48) / 96
}

pub fn pt(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

pub fn pt_in_rect(rc: &RECT, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

fn rel_luminance(r: u8, g: u8, b: u8) -> f32 {
    0.2126 * (r as f32 / 255.0) + 0.7152 * (g as f32 / 255.0) + 0.0722 * (b as f32 / 255.0)
}

fn read_windows_accent_rgb() -> Option<(u8, u8, u8)> {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(r"Software\Microsoft\Windows\DWM");
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let val_name = to_wide("AccentColor");
        let mut val: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let mut kind = REG_VALUE_TYPE(0);
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);

        if ok && kind == REG_DWORD && len == 4 {
            let r = (val & 0xff) as u8;
            let g = ((val >> 8) & 0xff) as u8;
            let b = ((val >> 16) & 0xff) as u8;
            Some((r, g, b))
        } else {
            None
        }
    }
}

fn accent_for_theme(raw: Option<(u8, u8, u8)>, dark: bool) -> (u8, u8, u8) {
    let Some((mut r, mut g, mut b)) = raw else {
        return if dark { (96, 205, 255) } else { (0, 95, 184) };
    };
    let max_c = r.max(g).max(b);
    let min_c = r.min(g).min(b);
    if max_c - min_c < 18 {
        return if dark { (96, 205, 255) } else { (0, 95, 184) };
    }
    let lum = rel_luminance(r, g, b);
    if dark {
        if lum < 0.34 {
            let t = 0.44f32;
            r = ((r as f32) + (255.0 - r as f32) * t).round().clamp(0.0, 255.0) as u8;
            g = ((g as f32) + (255.0 - g as f32) * t).round().clamp(0.0, 255.0) as u8;
            b = ((b as f32) + (255.0 - b as f32) * t).round().clamp(0.0, 255.0) as u8;
        }
    } else if lum > 0.36 {
        let factor = 0.72f32;
        r = ((r as f32) * factor).round().clamp(0.0, 255.0) as u8;
        g = ((g as f32) * factor).round().clamp(0.0, 255.0) as u8;
        b = ((b as f32) * factor).round().clamp(0.0, 255.0) as u8;
    }
    (r, g, b)
}

fn contrast_fg_for_rgb(r: u8, g: u8, b: u8) -> u32 {
    if rel_luminance(r, g, b) > 0.42 {
        rgb(12, 12, 12)
    } else {
        rgb(255, 255, 255)
    }
}

fn shift_rgb(r: u8, g: u8, b: u8, delta: i16) -> u32 {
    let clamp_c = |v: u8| -> u8 { ((v as i16) + delta).clamp(0, 255) as u8 };
    rgb(clamp_c(r), clamp_c(g), clamp_c(b))
}

#[derive(Clone, Copy)]
pub struct FluentPalette {
    pub dark: bool,
    pub canvas: u32,
    pub layer: u32,
    pub card: u32,
    pub card_hover: u32,
    pub card_pressed: u32,
    pub card_active: u32,
    pub stroke: u32,
    pub stroke_strong: u32,
    pub divider: u32,
    pub text: u32,
    pub text_sec: u32,
    pub text_muted: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_pressed: u32,
    pub accent_fg: u32,
    pub status_ok: u32,
    pub status_warn: u32,
    pub status_err: u32,
    pub status_warp: u32,
    pub status_adaptive: u32,
    pub status_connecting: u32,
}

pub fn fluent_palette(dark: bool) -> FluentPalette {
    let (ar, ag, ab) = accent_for_theme(read_windows_accent_rgb(), dark);
    let accent = rgb(ar, ag, ab);
    let accent_hover = if dark {
        shift_rgb(ar, ag, ab, -14)
    } else {
        shift_rgb(ar, ag, ab, 14)
    };
    let accent_pressed = if dark {
        shift_rgb(ar, ag, ab, -28)
    } else {
        shift_rgb(ar, ag, ab, -18)
    };
    let accent_fg = contrast_fg_for_rgb(ar, ag, ab);

    if dark {
        FluentPalette {
            dark: true,
            canvas: rgb(32, 32, 32),        // #202020 Mica Alt dark canvas
            layer: rgb(38, 38, 38),         // #262626
            card: rgb(44, 44, 44),          // #2C2C2C ControlFillColorDefault
            card_hover: rgb(53, 53, 53),    // #353535
            card_pressed: rgb(40, 40, 40),  // #282828
            card_active: rgb(56, 56, 56),   // #383838
            stroke: rgb(58, 58, 58),        // #3A3A3A
            stroke_strong: rgb(80, 80, 80), // #505050
            divider: rgb(50, 50, 50),       // #323232
            text: rgb(255, 255, 255),
            text_sec: rgb(204, 204, 204),
            text_muted: rgb(154, 154, 154),
            accent,
            accent_hover,
            accent_pressed,
            accent_fg,
            status_ok: rgb(108, 203, 95),        // #6CCB5F WinUI Success
            status_warn: rgb(252, 225, 0),       // #FCE100 WinUI Caution
            status_err: rgb(255, 153, 164),      // #FF99A4 WinUI Critical
            status_warp: rgb(246, 130, 31),      // #F6821F Cloudflare Orange
            status_adaptive: rgb(167, 139, 250), // #A78BFA Violet (Smart Routing)
            status_connecting: rgb(96, 165, 250),// #60A5FA Blue (Connecting)
        }
    } else {
        FluentPalette {
            dark: false,
            canvas: rgb(243, 243, 243),      // #F3F3F3
            layer: rgb(235, 235, 235),       // #EBEBEB
            card: rgb(255, 255, 255),        // #FFFFFF
            card_hover: rgb(247, 247, 247),  // #F7F7F7
            card_pressed: rgb(240, 240, 240),
            card_active: rgb(238, 244, 251), // #EEF4FB
            stroke: rgb(226, 226, 226),      // #E2E2E2
            stroke_strong: rgb(194, 194, 194),
            divider: rgb(224, 224, 224),
            text: rgb(26, 26, 26),
            text_sec: rgb(92, 92, 92),
            text_muted: rgb(120, 120, 120),
            accent,
            accent_hover,
            accent_pressed,
            accent_fg,
            status_ok: rgb(15, 123, 15),
            status_warn: rgb(157, 93, 0),
            status_err: rgb(196, 43, 28),
            status_warp: rgb(217, 107, 18),
            status_adaptive: rgb(124, 58, 237),
            status_connecting: rgb(37, 99, 235),
        }
    }
}

/// 32-bit DIB backbuffer allowing sub-pixel anti-aliased SDF shapes + native ClearType GDI text.
pub struct DibCanvas {
    pub hdc: HDC,
    dib: HBITMAP,
    old_bmp: HGDIOBJ,
    bits: *mut u32,
    pub w: i32,
    pub h: i32,
}

impl DibCanvas {
    pub unsafe fn new(ref_hdc: HDC, w: i32, h: i32) -> Option<Self> {
        let w = w.max(1);
        let h = h.max(1);
        let mem_dc = CreateCompatibleDC(ref_hdc);
        if mem_dc.is_invalid() {
            return None;
        }
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits_void: *mut core::ffi::c_void = std::ptr::null_mut();
        let Ok(dib) = CreateDIBSection(ref_hdc, &bmi, DIB_RGB_COLORS, &mut bits_void, None, 0)
        else {
            let _ = DeleteDC(mem_dc);
            return None;
        };
        if dib.is_invalid() || bits_void.is_null() {
            if !dib.is_invalid() {
                let _ = DeleteObject(dib);
            }
            let _ = DeleteDC(mem_dc);
            return None;
        }
        let old_bmp = SelectObject(mem_dc, dib);
        SetBkMode(mem_dc, TRANSPARENT);
        Some(Self {
            hdc: mem_dc,
            dib,
            old_bmp,
            bits: bits_void as *mut u32,
            w,
            h,
        })
    }

    #[inline]
    unsafe fn pixels_mut(&mut self) -> &mut [u32] {
        std::slice::from_raw_parts_mut(self.bits, (self.w * self.h) as usize)
    }

    #[inline]
    fn blend_at(px: &mut u32, r: f32, g: f32, b: f32, alpha: f32) {
        if alpha <= 0.002 {
            return;
        }
        if alpha >= 0.998 {
            *px = 0xff00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
            return;
        }
        let dst = *px;
        let dr = ((dst >> 16) & 0xff) as f32;
        let dg = ((dst >> 8) & 0xff) as f32;
        let db = (dst & 0xff) as f32;
        let inv = 1.0 - alpha;
        let or = (dr * inv + r * alpha).round() as u32;
        let og = (dg * inv + g * alpha).round() as u32;
        let ob = (db * inv + b * alpha).round() as u32;
        *px = 0xff00_0000 | (or << 16) | (og << 8) | ob;
    }

    pub unsafe fn fill_rect(&mut self, rc: RECT, color: u32) {
        let _ = GdiFlush();
        let x0 = rc.left.clamp(0, self.w);
        let x1 = rc.right.clamp(0, self.w);
        let y0 = rc.top.clamp(0, self.h);
        let y1 = rc.bottom.clamp(0, self.h);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let bgra = colorref_to_bgra(color);
        let stride = self.w as usize;
        let buf = self.pixels_mut();
        for y in y0..y1 {
            let row = &mut buf[(y as usize) * stride..((y + 1) as usize) * stride];
            row[(x0 as usize)..(x1 as usize)].fill(bgra);
        }
    }

    pub unsafe fn dim_rect(&mut self, rc: RECT, alpha: f32) {
        let _ = GdiFlush();
        let a = alpha.clamp(0.0, 1.0);
        if a <= 0.002 {
            return;
        }
        let x0 = rc.left.clamp(0, self.w);
        let x1 = rc.right.clamp(0, self.w);
        let y0 = rc.top.clamp(0, self.h);
        let y1 = rc.bottom.clamp(0, self.h);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let stride = self.w as usize;
        let buf = self.pixels_mut();
        for y in y0..y1 {
            let row = &mut buf[(y as usize) * stride..((y + 1) as usize) * stride];
            for px in &mut row[(x0 as usize)..(x1 as usize)] {
                Self::blend_at(px, 0.0, 0.0, 0.0, a);
            }
        }
    }

    /// Anti-aliased SDF rounded rectangle with optional 1px border & Fluent 2 top-edge sheen.
    pub unsafe fn round_box(
        &mut self,
        rc: RECT,
        radius_px: f32,
        fill: u32,
        stroke: u32,
        stroke_w: f32,
        top_sheen: f32,
    ) {
        let _ = GdiFlush();
        if rc.right <= rc.left || rc.bottom <= rc.top {
            return;
        }
        let cx = (rc.left + rc.right) as f32 * 0.5;
        let cy = (rc.top + rc.bottom) as f32 * 0.5;
        let hw = (rc.right - rc.left) as f32 * 0.5;
        let hh = (rc.bottom - rc.top) as f32 * 0.5;
        let r = radius_px.min(hw).min(hh).max(0.0);

        let (fr, fg, fb) = unpack_colorref(fill);
        let fill_bgra = colorref_to_bgra(fill);
        let (sr, sg, sb) = unpack_colorref(stroke);
        let inner_margin = stroke_w + 1.0;

        let x0 = (rc.left - 1).clamp(0, self.w);
        let x1 = (rc.right + 1).clamp(0, self.w);
        let y0 = (rc.top - 1).clamp(0, self.h);
        let y1 = (rc.bottom + 1).clamp(0, self.h);
        let stride = self.w as usize;
        let top_y = rc.top as f32;
        let buf = self.pixels_mut();

        for py in y0..y1 {
            let fy = py as f32 + 0.5;
            let qy = (fy - cy).abs() - (hh - r);
            let sheen_t = if top_sheen > 0.0 && fy < top_y + 1.6 {
                top_sheen * (1.0 - ((fy - top_y - 0.5).max(0.0) / 1.2).clamp(0.0, 1.0))
            } else {
                0.0
            };
            let qy_interior = qy < -inner_margin && sheen_t == 0.0;
            let row_off = (py as usize) * stride;
            for px in x0..x1 {
                let fx = px as f32 + 0.5;
                let qx = (fx - cx).abs() - (hw - r);
                if qy_interior && qx < -inner_margin {
                    buf[row_off + px as usize] = fill_bgra;
                    continue;
                }
                let out_d = if qx > 0.0 || qy > 0.0 {
                    (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt()
                } else {
                    0.0
                };
                let in_d = qx.max(qy).min(0.0);
                let d = out_d + in_d - r;
                let cov_outer = (0.5 - d).clamp(0.0, 1.0);
                if cov_outer <= 0.002 {
                    continue;
                }

                if stroke_w <= 0.001 {
                    Self::blend_at(&mut buf[row_off + px as usize], fr, fg, fb, cov_outer);
                } else {
                    let cov_inner = (0.5 - (d + stroke_w)).clamp(0.0, 1.0);
                    let w_fill = cov_inner;
                    let w_stroke = (cov_outer - cov_inner).max(0.0);
                    let mut br = sr;
                    let mut bg = sg;
                    let mut bb = sb;
                    if sheen_t > 0.0 {
                        br += (255.0 - br) * sheen_t;
                        bg += (255.0 - bg) * sheen_t;
                        bb += (255.0 - bb) * sheen_t;
                    }
                    let tot = w_fill + w_stroke;
                    if tot > 0.002 {
                        let mr = (fr * w_fill + br * w_stroke) / tot;
                        let mg = (fg * w_fill + bg * w_stroke) / tot;
                        let mb = (fb * w_fill + bb * w_stroke) / tot;
                        Self::blend_at(&mut buf[row_off + px as usize], mr, mg, mb, tot);
                    }
                }
            }
        }
    }

    pub unsafe fn circle(&mut self, cx: f32, cy: f32, radius: f32, color: u32) {
        let _ = GdiFlush();
        let (cr, cg, cb) = unpack_colorref(color);
        let pad = radius.ceil() as i32 + 2;
        let x0 = (cx as i32 - pad).clamp(0, self.w);
        let x1 = (cx as i32 + pad).clamp(0, self.w);
        let y0 = (cy as i32 - pad).clamp(0, self.h);
        let y1 = (cy as i32 + pad).clamp(0, self.h);
        let stride = self.w as usize;
        let buf = self.pixels_mut();
        for py in y0..y1 {
            let dy = py as f32 + 0.5 - cy;
            let row_off = (py as usize) * stride;
            for px in x0..x1 {
                let dx = px as f32 + 0.5 - cx;
                let d = (dx * dx + dy * dy).sqrt() - radius;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.002 {
                    Self::blend_at(&mut buf[row_off + px as usize], cr, cg, cb, cov);
                }
            }
        }
    }

    /// Composites a premultiplied BGRA sprite (`0xAARRGGBB`) cleanly onto the canvas.
    pub unsafe fn blit_premul_rgba(&mut self, x: i32, y: i32, size: i32, pixels: &[u32]) {
        let _ = GdiFlush();
        let (cw, ch) = (self.w, self.h);
        let stride = cw as usize;
        let buf = self.pixels_mut();
        for sy in 0..size {
            let dy = y + sy;
            if dy < 0 || dy >= ch {
                continue;
            }
            for sx in 0..size {
                let dx = x + sx;
                if dx < 0 || dx >= cw {
                    continue;
                }
                let src_idx = (sy * size + sx) as usize;
                if src_idx >= pixels.len() {
                    continue;
                }
                let sp = pixels[src_idx];
                let sa = (sp >> 24) & 0xff;
                if sa == 0 {
                    continue;
                }
                let dst_slot = &mut buf[(dy as usize) * stride + dx as usize];
                if sa == 255 {
                    *dst_slot = sp | 0xff00_0000;
                } else {
                    let inv = 255 - sa;
                    let dp = *dst_slot;
                    let sr = (sp >> 16) & 0xff;
                    let sg = (sp >> 8) & 0xff;
                    let sb = sp & 0xff;
                    let dr = (dp >> 16) & 0xff;
                    let dg = (dp >> 8) & 0xff;
                    let db = dp & 0xff;
                    let or = (sr + (dr * inv + 127) / 255).min(255);
                    let og = (sg + (dg * inv + 127) / 255).min(255);
                    let ob = (sb + (db * inv + 127) / 255).min(255);
                    *dst_slot = 0xff00_0000 | (or << 16) | (og << 8) | ob;
                }
            }
        }
    }

    pub unsafe fn measure_text_w(&self, text: &str, font: HFONT) -> i32 {
        let mut w: Vec<u16> = text.encode_utf16().collect();
        if w.is_empty() {
            return 0;
        }
        let old_f = SelectObject(self.hdc, font);
        let mut rc = RECT::default();
        let _ = DrawTextW(
            self.hdc,
            &mut w,
            &mut rc,
            DT_CALCRECT | DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
        );
        SelectObject(self.hdc, old_f);
        (rc.right - rc.left).max(0)
    }

    pub unsafe fn text_line(
        &mut self,
        mut rc: RECT,
        text: &str,
        color: u32,
        font: HFONT,
        align: u32,
    ) {
        let old_f = SelectObject(self.hdc, font);
        SetTextColor(self.hdc, COLORREF(color));
        let mut w: Vec<u16> = text.encode_utf16().collect();
        if !w.is_empty() {
            let flags = DRAW_TEXT_FORMAT(align)
                | DT_VCENTER
                | DT_SINGLELINE
                | DT_END_ELLIPSIS
                | DT_NOPREFIX;
            let _ = DrawTextW(self.hdc, &mut w, &mut rc, flags);
        }
        SelectObject(self.hdc, old_f);
    }

    pub unsafe fn text_wrap(&mut self, mut rc: RECT, text: &str, color: u32, font: HFONT) {
        let old_f = SelectObject(self.hdc, font);
        SetTextColor(self.hdc, COLORREF(color));
        let mut w: Vec<u16> = text.encode_utf16().collect();
        if !w.is_empty() {
            let _ = DrawTextW(
                self.hdc,
                &mut w,
                &mut rc,
                DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
            );
        }
        SelectObject(self.hdc, old_f);
    }

    pub unsafe fn draw_hicon(&mut self, x: i32, y: i32, size: i32, hicon: HICON) {
        if hicon.is_invalid() || size <= 0 {
            return;
        }
        let _ = GdiFlush();
        let _ = DrawIconEx(
            self.hdc,
            x,
            y,
            hicon,
            size,
            size,
            0,
            HBRUSH::default(),
            DI_NORMAL,
        );
    }

    pub unsafe fn present_and_drop(self, dst_hdc: HDC) {
        let _ = GdiFlush();
        let _ = BitBlt(dst_hdc, 0, 0, self.w, self.h, self.hdc, 0, 0, SRCCOPY);
        SelectObject(self.hdc, self.old_bmp);
        let _ = DeleteObject(self.dib);
        let _ = DeleteDC(self.hdc);
    }
}

pub unsafe fn make_font(px_height: i32, weight: i32, face: &str) -> HFONT {
    let wface = to_wide(face);
    CreateFontW(
        -px_height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET.0 as u32,
        OUT_DEFAULT_PRECIS.0 as u32,
        CLIP_DEFAULT_PRECIS.0 as u32,
        CLEARTYPE_QUALITY.0 as u32,
        DEFAULT_PITCH.0 as u32 | FF_SWISS.0 as u32,
        PCWSTR(wface.as_ptr()),
    )
}

/// Crisp 3px Windows 11 NavigationView / QuickSettings active accent pill indicator.
pub unsafe fn draw_nav_indicator(cv: &mut DibCanvas, x: i32, cy: i32, w: i32, h: i32, color: u32) {
    let rc = pt(x, cy - h / 2, w, h);
    cv.round_box(rc, w as f32 * 0.5, color, color, 0.0, 0.0);
}

pub unsafe fn draw_status_dot(cv: &mut DibCanvas, cx: i32, cy: i32, diam: i32, color: u32) {
    cv.circle(cx as f32, cy as f32, diam as f32 * 0.5, color);
}

/// Compact 18x18 DIP click-to-open info icon button for TeachingTip-style popovers.
pub unsafe fn draw_info_button(
    cv: &mut DibCanvas,
    rc: RECT,
    hovered: bool,
    active: bool,
    dpi: u32,
    pal: FluentPalette,
) {
    if active || hovered {
        let fill = if active { pal.card_active } else { pal.card_hover };
        let stroke = if active { pal.accent } else { pal.stroke };
        cv.round_box(rc, s(4, dpi) as f32, fill, stroke, 1.0, 0.0);
    }
    let fg = if active || hovered {
        pal.accent
    } else {
        pal.text_muted
    };
    draw_glyph(
        cv,
        (rc.left + rc.right) / 2,
        (rc.top + rc.bottom) / 2,
        s(12, dpi),
        GlyphKind::Info,
        fg,
        dpi,
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    Accent,
    Standard,
    Subtle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiState {
    pub hovered: bool,
    pub pressed: bool,
    pub disabled: bool,
}

#[derive(Clone, Copy)]
pub struct ButtonStyle {
    pub kind: ButtonKind,
    pub dpi: u32,
    pub font: HFONT,
    pub pal: FluentPalette,
}

pub unsafe fn draw_fluent_button(
    cv: &mut DibCanvas,
    rc: RECT,
    label: &str,
    state: UiState,
    style: ButtonStyle,
) {
    let UiState { hovered, pressed, disabled } = state;
    let ButtonStyle { kind, dpi, font, pal } = style;
    let r = s(4, dpi) as f32;
    match kind {
        ButtonKind::Accent => {
            let (fill, fg) = if disabled {
                (pal.layer, pal.text_muted)
            } else if pressed {
                (pal.accent_pressed, pal.accent_fg)
            } else if hovered {
                (pal.accent_hover, pal.accent_fg)
            } else {
                (pal.accent, pal.accent_fg)
            };
            let stroke = if disabled { pal.stroke } else { fill };
            let sheen = if !disabled && !pressed { 0.14 } else { 0.0 };
            cv.round_box(rc, r, fill, stroke, if disabled { 1.0 } else { 0.0 }, sheen);
            cv.text_line(rc, label, fg, font, DT_CENTER.0);
        }
        ButtonKind::Standard => {
            let fill = if disabled {
                pal.layer
            } else if pressed {
                pal.card_pressed
            } else if hovered {
                pal.card_hover
            } else {
                pal.card
            };
            let stroke = if disabled {
                pal.stroke
            } else if hovered && !pressed {
                pal.stroke_strong
            } else {
                pal.stroke
            };
            let sheen = if pal.dark && !disabled && !pressed {
                0.09
            } else {
                0.0
            };
            let fg = if disabled {
                pal.text_muted
            } else if pressed {
                pal.text_sec
            } else {
                pal.text
            };
            cv.round_box(rc, r, fill, stroke, 1.0, sheen);
            cv.text_line(rc, label, fg, font, DT_CENTER.0);
        }
        ButtonKind::Subtle => {
            if !disabled && (hovered || pressed) {
                let fill = if pressed {
                    pal.card_pressed
                } else {
                    pal.card_hover
                };
                cv.round_box(rc, r, fill, fill, 0.0, 0.0);
            }
            let fg = if disabled {
                pal.text_muted
            } else if hovered || pressed {
                pal.text
            } else {
                pal.text_sec
            };
            cv.text_line(rc, label, fg, font, DT_CENTER.0);
        }
    }
}

/// Fluent 2 ComboBox / dropdown selector with optional status dot and trailing chevron.
#[allow(clippy::too_many_arguments)]
pub unsafe fn draw_fluent_dropdown(
    cv: &mut DibCanvas,
    rc: RECT,
    label: &str,
    dot_color: Option<u32>,
    hovered: bool,
    pressed: bool,
    disabled: bool,
    dpi: u32,
    font: HFONT,
    pal: FluentPalette,
) {
    let r = s(4, dpi) as f32;
    let sheen = if pal.dark && !disabled { 0.08 } else { 0.0 };
    let (bg, border, fg) = if disabled {
        (pal.layer, pal.stroke, pal.text_muted)
    } else if pressed {
        (pal.card_pressed, pal.stroke, pal.text_sec)
    } else if hovered {
        (pal.card_hover, pal.stroke_strong, pal.text)
    } else {
        (pal.card, pal.stroke, pal.text)
    };
    cv.round_box(rc, r, bg, border, 1.0, sheen);

    let mid_y = (rc.top + rc.bottom) / 2;
    let text_left = if let Some(col) = dot_color {
        draw_status_dot(cv, rc.left + s(11, dpi), mid_y, s(6, dpi), col);
        rc.left + s(20, dpi)
    } else {
        rc.left + s(10, dpi)
    };
    let text_w = (rc.right - s(22, dpi) - text_left).max(8);
    cv.text_line(
        RECT {
            left: text_left,
            top: rc.top,
            right: text_left + text_w,
            bottom: rc.bottom,
        },
        label,
        fg,
        font,
        0,
    );
    draw_glyph(
        cv,
        rc.right - s(11, dpi),
        mid_y,
        s(9, dpi),
        GlyphKind::ChevronDown,
        if disabled { pal.text_muted } else { pal.text_sec },
        dpi,
    );
}

/// Authentic anti-aliased WinUI 3 ToggleSwitch (40 x 20 DIPs, stretches thumb slightly on press).
pub unsafe fn draw_toggle_switch(
    cv: &mut DibCanvas,
    rc: RECT,
    on: bool,
    state: UiState,
    pal: FluentPalette,
) {
    let UiState { hovered, pressed, disabled } = state;
    let h = (rc.bottom - rc.top).max(12);
    let r = h as f32 * 0.5;

    let (track_fill, track_stroke, stroke_w, thumb_fill) = if disabled {
        (pal.layer, pal.stroke, 1.0, pal.text_muted)
    } else if on {
        let f = if pressed {
            pal.accent_pressed
        } else if hovered {
            pal.accent_hover
        } else {
            pal.accent
        };
        (f, f, 0.0, pal.accent_fg)
    } else {
        let f = if pressed {
            pal.card_pressed
        } else if hovered {
            pal.card_hover
        } else {
            pal.layer
        };
        let st = if hovered { pal.text_sec } else { pal.text_muted };
        (f, st, 1.15, pal.text_sec)
    };

    cv.round_box(rc, r, track_fill, track_stroke, stroke_w, 0.0);

    let thumb_h = (h as f32 * if hovered && !disabled { 0.66 } else { 0.58 }).max(8.0);
    let thumb_w = if pressed && !disabled {
        thumb_h * 1.22
    } else {
        thumb_h
    };
    let pad = (h as f32 - thumb_h) * 0.5;
    let tx0 = if on {
        rc.right as f32 - pad - thumb_w
    } else {
        rc.left as f32 + pad
    };
    let ty0 = rc.top as f32 + pad;
    let thumb_rc = RECT {
        left: tx0.round() as i32,
        top: ty0.round() as i32,
        right: (tx0 + thumb_w).round() as i32,
        bottom: (ty0 + thumb_h).round() as i32,
    };
    cv.round_box(
        thumb_rc,
        thumb_h * 0.5,
        thumb_fill,
        thumb_fill,
        0.0,
        0.0,
    );
}

pub unsafe fn draw_indeterminate_progress(
    cv: &mut DibCanvas,
    rc: RECT,
    phase: u32,
    pal: FluentPalette,
) {
    let h = (rc.bottom - rc.top).max(2);
    let w = (rc.right - rc.left).max(10);
    let r = h as f32 * 0.5;
    cv.round_box(rc, r, pal.stroke, pal.stroke, 0.0, 0.0);

    let bar_w = (w * 34 / 100).max(18);
    let travel = w + bar_w;
    let pos = ((phase % 100) as i32 * travel) / 100 - bar_w;
    let left = (rc.left + pos).clamp(rc.left, rc.right);
    let right = (rc.left + pos + bar_w).clamp(rc.left, rc.right);
    if right > left + 1 {
        let bar_rc = RECT {
            left,
            top: rc.top,
            right,
            bottom: rc.bottom,
        };
        cv.round_box(bar_rc, r, pal.accent, pal.accent, 0.0, 0.0);
    }
}

pub unsafe fn draw_chameleon_mark(
    cv: &mut DibCanvas,
    x: i32,
    y: i32,
    size: i32,
    state: IconState,
    light_bg: bool,
) {
    let icon_sz = size.clamp(16, 48);
    let pixels = render_icon_rgba(state, icon_sz, light_bg);
    let off = (size - icon_sz) / 2;
    cv.blit_premul_rgba(x + off, y + off, icon_sz, &pixels);
}

pub unsafe fn draw_brand_chameleon(cv: &mut DibCanvas, x: i32, y: i32, size: i32) {
    let icon_sz = size.clamp(16, 48);
    let pixels = render_brand_rgba(icon_sz);
    let off = (size - icon_sz) / 2;
    cv.blit_premul_rgba(x + off, y + off, icon_sz, &pixels);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlyphKind {
    Normal,
    Warp,
    Vpn,
    Adaptive,
    Refresh,
    ChevronDown,
    Copy,
    Check,
    Upload,
    Info,
}

#[inline]
fn sd_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (vx, vy) = (bx - ax, by - ay);
    let (wx, wy) = (px - ax, py - ay);
    let len2 = (vx * vx + vy * vy).max(1e-6);
    let t = ((wx * vx + wy * vy) / len2).clamp(0.0, 1.0);
    ((wx - vx * t).powi(2) + (wy - vy * t).powi(2)).sqrt()
}

fn sd_polyline(px: f32, py: f32, pts: &[(f32, f32)], closed: bool) -> f32 {
    let mut best = 1e9_f32;
    for i in 0..pts.len().saturating_sub(1) {
        best = best.min(sd_seg(
            px,
            py,
            pts[i].0,
            pts[i].1,
            pts[i + 1].0,
            pts[i + 1].1,
        ));
    }
    if closed && pts.len() >= 3 {
        let last = pts[pts.len() - 1];
        best = best.min(sd_seg(px, py, last.0, last.1, pts[0].0, pts[0].1));
    }
    best
}

/// Sub-pixel anti-aliased analytical SDF vector icons (zero jagged diagonals or ellipses).
pub unsafe fn draw_glyph(
    cv: &mut DibCanvas,
    cx_i: i32,
    cy_i: i32,
    size: i32,
    kind: GlyphKind,
    color: u32,
    dpi: u32,
) {
    let _ = GdiFlush();
    let cx = cx_i as f32;
    let cy = cy_i as f32;
    let r = (size as f32 * 0.5).max(4.0);
    let half_stroke = (0.72 * (dpi as f32 / 96.0)).clamp(0.65, 1.35);
    let (cr, cg, cb) = unpack_colorref(color);

    let pad = r.ceil() as i32 + 3;
    let x0 = (cx_i - pad).clamp(0, cv.w);
    let x1 = (cx_i + pad).clamp(0, cv.w);
    let y0 = (cy_i - pad).clamp(0, cv.h);
    let y1 = (cy_i + pad).clamp(0, cv.h);
    let stride = cv.w as usize;
    let buf = cv.pixels_mut();

    for py in y0..y1 {
        let fy = py as f32 + 0.5;
        let row_off = (py as usize) * stride;
        for px in x0..x1 {
            let fx = px as f32 + 0.5;
            let nx = (fx - cx) / r; // normalized -1..1
            let ny = (fy - cy) / r;

            let dist_norm = match kind {
                GlyphKind::Normal => {
                    // Crisp globe: outer ring + elliptical meridian + equator
                    let d_ring = ((nx * nx + ny * ny).sqrt() - 0.92).abs();
                    let d_eq = if nx.abs() <= 0.90 {
                        ny.abs()
                    } else {
                        ((nx.abs() - 0.90).powi(2) + ny * ny).sqrt()
                    };
                    // Meridian ellipse (nx / 0.46)^2 + (ny / 0.92)^2 = 1 approx
                    let rad_m = ((nx / 0.46).powi(2) + (ny / 0.92).powi(2)).sqrt();
                    let d_mer = (rad_m - 1.0).abs() * 0.58;
                    d_ring.min(d_eq).min(d_mer)
                }
                GlyphKind::Warp => {
                    let pts = [
                        (0.16, -0.95),
                        (-0.56, 0.08),
                        (-0.04, 0.08),
                        (-0.18, 0.95),
                        (0.56, -0.10),
                        (0.04, -0.10),
                    ];
                    sd_polyline(nx, ny, &pts, true)
                }
                GlyphKind::Vpn => {
                    let pts = [
                        (0.0, -0.94),
                        (0.76, -0.58),
                        (0.70, 0.12),
                        (0.38, 0.58),
                        (0.0, 0.94),
                        (-0.38, 0.58),
                        (-0.70, 0.12),
                        (-0.76, -0.58),
                    ];
                    sd_polyline(nx, ny, &pts, true)
                }
                GlyphKind::Adaptive => {
                    let stem = sd_seg(nx, ny, -0.78, 0.0, -0.05, 0.0);
                    let top = sd_polyline(nx, ny, &[(-0.05, 0.0), (0.35, -0.56), (0.76, -0.56)], false);
                    let mid = sd_seg(nx, ny, -0.05, 0.0, 0.76, 0.0);
                    let bot = sd_polyline(nx, ny, &[(-0.05, 0.0), (0.35, 0.56), (0.76, 0.56)], false);
                    stem.min(top).min(mid).min(bot)
                }
                GlyphKind::Refresh => {
                    let rr = 0.78;
                    let ang = ny.atan2(nx); // -pi..pi
                    // Leave a clean 65-deg gap in top-right quadrant (-0.85 .. -0.05 rad)
                    let d_arc = if ang > -0.82 && ang < -0.05 {
                        let d1 = ((nx - rr * (-0.82_f32).cos()).powi(2)
                            + (ny - rr * (-0.82_f32).sin()).powi(2))
                        .sqrt();
                        let d2 = ((nx - rr * (-0.05_f32).cos()).powi(2)
                            + (ny - rr * (-0.05_f32).sin()).powi(2))
                        .sqrt();
                        d1.min(d2)
                    } else {
                        ((nx * nx + ny * ny).sqrt() - rr).abs()
                    };
                    // Arrowhead at top-right tip (ang = -0.78)
                    let tx = rr * (-0.78_f32).cos();
                    let ty = rr * (-0.78_f32).sin();
                    let arrow = [
                        (tx - 0.36, ty - 0.04),
                        (tx + 0.04, ty + 0.04),
                        (tx - 0.04, ty - 0.38),
                    ];
                    d_arc.min(sd_polyline(nx, ny, &arrow, false))
                }
                GlyphKind::ChevronDown => {
                    let pts = [(-0.58, -0.26), (0.0, 0.32), (0.58, -0.26)];
                    sd_polyline(nx, ny, &pts, false)
                }
                GlyphKind::Copy => {
                    // Front rounded square (-0.65..0.35, -0.35..0.65) + back corner (-0.25..0.68, -0.68..0.25)
                    let front = [
                        (-0.62, -0.30),
                        (0.30, -0.30),
                        (0.30, 0.65),
                        (-0.62, 0.65),
                    ];
                    let back = [
                        (-0.26, -0.30),
                        (-0.26, -0.65),
                        (0.64, -0.65),
                        (0.64, 0.26),
                        (0.30, 0.26),
                    ];
                    sd_polyline(nx, ny, &front, true).min(sd_polyline(nx, ny, &back, false))
                }
                GlyphKind::Check => {
                    let pts = [(-0.68, 0.04), (-0.18, 0.54), (0.72, -0.46)];
                    sd_polyline(nx, ny, &pts, false)
                }
                GlyphKind::Upload => {
                    let arrow_stem = sd_seg(nx, ny, 0.0, 0.36, 0.0, -0.74);
                    let arrow_head =
                        sd_polyline(nx, ny, &[(-0.42, -0.32), (0.0, -0.74), (0.42, -0.32)], false);
                    let tray = sd_polyline(
                        nx,
                        ny,
                        &[(-0.76, 0.24), (-0.76, 0.74), (0.76, 0.74), (0.76, 0.24)],
                        false,
                    );
                    arrow_stem.min(arrow_head).min(tray)
                }
                GlyphKind::Info => {
                    let ring = ((nx * nx + ny * ny).sqrt() - 0.88).abs();
                    let stem = sd_seg(nx, ny, 0.0, -0.06, 0.0, 0.48);
                    let dot = ((nx * nx + (ny + 0.40).powi(2)).sqrt() - 0.11).max(0.0);
                    ring.min(stem).min(dot)
                }
            };

            let d_px = dist_norm * r - half_stroke;
            let cov = (0.5 - d_px).clamp(0.0, 1.0);
            if cov > 0.002 {
                DibCanvas::blend_at(&mut buf[row_off + px as usize], cr, cg, cb, cov);
            }
        }
    }
}

pub unsafe fn apply_fluent_dwm_chrome(hwnd: HWND, dark: bool, borderless_flyout: bool) {
    let pal = fluent_palette(dark);
    let dark_val: i32 = if dark { 1 } else { 0 };
    let corner: i32 = DWMWCP_ROUND.0;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        &dark_val as *const i32 as *const _,
        std::mem::size_of::<i32>() as u32,
    );
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        &corner as *const i32 as *const _,
        std::mem::size_of::<i32>() as u32,
    );
    let border = if borderless_flyout {
        pal.stroke_strong
    } else {
        pal.stroke
    };
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_BORDER_COLOR,
        &border as *const u32 as *const _,
        std::mem::size_of::<u32>() as u32,
    );
    if !borderless_flyout {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            &pal.canvas as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_fallback_and_near_gray_accents() {
        assert_eq!(accent_for_theme(None, true), (96, 205, 255));
        assert_eq!(accent_for_theme(None, false), (0, 95, 184));
        assert_eq!(
            accent_for_theme(Some((120, 122, 125)), true),
            (96, 205, 255)
        );
        assert_eq!(
            accent_for_theme(Some((120, 122, 125)), false),
            (0, 95, 184)
        );
    }

    #[test]
    fn lifts_dark_mode_accent_and_darkens_light_mode_accent() {
        let lifted = accent_for_theme(Some((0, 60, 140)), true);
        assert!(rel_luminance(lifted.0, lifted.1, lifted.2) > rel_luminance(0, 60, 140));

        let darkened = accent_for_theme(Some((130, 220, 255)), false);
        assert!(rel_luminance(darkened.0, darkened.1, darkened.2) < rel_luminance(130, 220, 255));
    }

    #[test]
    fn matches_contrast_text_to_accent_luminance() {
        assert_eq!(contrast_fg_for_rgb(96, 205, 255), rgb(12, 12, 12));
        assert_eq!(contrast_fg_for_rgb(0, 95, 184), rgb(255, 255, 255));
    }

    #[test]
    fn converts_rgb_and_scales_dip() {
        assert_eq!(rgb(32, 64, 128), (128 << 16) | (64 << 8) | 32);
        assert_eq!(colorref_to_bgra(rgb(16, 32, 64)), 0xff10_2040);
        assert_eq!(s(100, 96), 100);
        assert_eq!(s(100, 120), 125);
        let clamped = 64_i32.clamp(16, 48);
        assert_eq!(
            render_icon_rgba(IconState::Vpn, clamped, false).len(),
            (clamped * clamped) as usize
        );
        assert_eq!(render_brand_rgba(48).len(), 48 * 48);
    }
}
