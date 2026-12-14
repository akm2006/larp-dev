use crate::icons_data::{
    OUTLINE_16, OUTLINE_20, OUTLINE_24, OUTLINE_32, SOLID_16, SOLID_20, SOLID_24, SOLID_32,
    SOLID_48,
};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HBITMAP, HDC,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, GetSystemMetrics, LoadIconW, HICON, ICONINFO, IDI_SHIELD, SM_CXSMICON,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconState {
    Normal,
    Warp,
    Vpn,
    VpnAwg,
    Adaptive,
    Switching,
    Error,
}

pub fn tray_icon_size_for_dpi(dpi: u32) -> i32 {
    if dpi == 0 {
        unsafe { GetSystemMetrics(SM_CXSMICON).clamp(16, 48) }
    } else {
        ((16 * dpi + 48) / 96).clamp(16, 48) as i32
    }
}

fn select_mask(outline: bool, size: i32) -> (i32, &'static [u8]) {
    let bucket = if size <= 17 {
        16
    } else if size <= 21 {
        20
    } else if size <= 27 {
        24
    } else if size <= 36 {
        32
    } else {
        48
    };
    match (outline, bucket) {
        (true, 16) => (16, &OUTLINE_16),
        (true, 20) => (20, &OUTLINE_20),
        (true, 24) => (24, &OUTLINE_24),
        (true, _) => (32, &OUTLINE_32),
        (false, 16) => (16, &SOLID_16),
        (false, 20) => (20, &SOLID_20),
        (false, 24) => (24, &SOLID_24),
        (false, 32) => (32, &SOLID_32),
        (false, _) => (48, &SOLID_48),
    }
}

fn sample_mask_alpha(mask: &[u8], mask_size: i32, size: i32, x: i32, y: i32) -> f32 {
    if size == mask_size {
        return (mask[(y * size + x) as usize] as f32) / 255.0;
    }
    let fx = ((x as f32 + 0.5) * (mask_size as f32) / (size as f32) - 0.5)
        .clamp(0.0, (mask_size - 1) as f32);
    let fy = ((y as f32 + 0.5) * (mask_size as f32) / (size as f32) - 0.5)
        .clamp(0.0, (mask_size - 1) as f32);
    let x0 = fx.floor() as i32;
    let y0 = fy.floor() as i32;
    let x1 = (x0 + 1).min(mask_size - 1);
    let y1 = (y0 + 1).min(mask_size - 1);
    let tx = fx - x0 as f32;
    let ty = fy - y0 as f32;

    let g = |px: i32, py: i32| (mask[(py * mask_size + px) as usize] as f32) / 255.0;
    let a0 = g(x0, y0) * (1.0 - tx) + g(x1, y0) * tx;
    let a1 = g(x0, y1) * (1.0 - tx) + g(x1, y1) * tx;
    (a0 * (1.0 - ty) + a1 * ty).clamp(0.0, 1.0)
}

fn blend_premul(
    bg_r: f32,
    bg_g: f32,
    bg_b: f32,
    bg_a: f32,
    fg_r: f32,
    fg_g: f32,
    fg_b: f32,
    fg_a: f32,
) -> (f32, f32, f32, f32) {
    let inv = 1.0 - fg_a;
    (
        fg_r * fg_a + bg_r * inv,
        fg_g * fg_a + bg_g * inv,
        fg_b * fg_a + bg_b * inv,
        (fg_a + bg_a * inv).clamp(0.0, 1.0),
    )
}

/// Renders a sharp SVG-derived Chameleon tray bitmap as premultiplied BGRA u32 pixels.
pub fn render_icon_rgba(state: IconState, size: i32, light_taskbar: bool) -> Vec<u32> {
    let size = size.clamp(16, 48);
    let outline = state == IconState::Normal;
    let (mask_size, mask) = select_mask(outline, size);
    let mut out = vec![0u32; (size * size) as usize];
    let sub_offsets = [0.125_f32, 0.375, 0.625, 0.875];

    for y in 0..size {
        let vy = (y as f32 + 0.5) / (size as f32);
        let shade = 1.0 - vy.clamp(0.0, 1.0) * 0.10;

        for x in 0..size {
            let mut base_a = sample_mask_alpha(mask, mask_size, size, x, y);

            let (br, bg, bb) = match state {
                IconState::Normal => {
                    if light_taskbar {
                        (30.0, 41.0, 59.0)
                    } else {
                        (226.0, 232.0, 240.0)
                    }
                }
                IconState::Warp => (246.0 * shade, 130.0 * shade, 31.0 * shade),
                IconState::Vpn | IconState::VpnAwg => (16.0 * shade, 185.0 * shade, 129.0 * shade),
                IconState::Adaptive => (6.0 * shade, 182.0 * shade, 212.0 * shade),
                IconState::Switching => (245.0 * shade, 158.0 * shade, 11.0 * shade),
                IconState::Error => (239.0 * shade, 68.0 * shade, 68.0 * shade),
            };

            let mut pr = br * base_a;
            let mut pg = bg * base_a;
            let mut pb = bb * base_a;
            let mut pa = base_a;

            if matches!(
                state,
                IconState::VpnAwg | IconState::Adaptive | IconState::Switching | IconState::Error
            ) {
                let mut cut_sum = 0.0_f32;
                let mut ov_r = 0.0_f32;
                let mut ov_g = 0.0_f32;
                let mut ov_b = 0.0_f32;
                let mut ov_a = 0.0_f32;

                for oy in sub_offsets {
                    for ox in sub_offsets {
                        let sx = ((x as f32 + ox) / (size as f32)) * 64.0;
                        let sy = ((y as f32 + oy) / (size as f32)) * 64.0;

                        if state == IconState::VpnAwg {
                            // Subtle cyan dot indicates AmneziaWG obfuscation active
                            let d = ((sx - 52.0).powi(2) + (sy - 50.0).powi(2)).sqrt();
                            if d <= 9.6 {
                                cut_sum += 1.0;
                            }
                            if d <= 7.0 {
                                ov_r += 34.0;
                                ov_g += 211.0;
                                ov_b += 238.0;
                                ov_a += 1.0;
                            }
                        } else if state == IconState::Adaptive {
                            // Tri-plane dot (orange/violet highlight on cyan chameleon)
                            let d = ((sx - 52.0).powi(2) + (sy - 50.0).powi(2)).sqrt();
                            if d <= 9.6 {
                                cut_sum += 1.0;
                            }
                            if d <= 7.0 {
                                ov_r += 249.0;
                                ov_g += 115.0;
                                ov_b += 22.0;
                                ov_a += 1.0;
                            }
                        } else if state == IconState::Switching {
                            let d = ((sx - 52.0).powi(2) + (sy - 50.0).powi(2)).sqrt();
                            if d <= 10.2 {
                                cut_sum += 1.0;
                            }
                            if d <= 7.8 {
                                ov_r += 251.0;
                                ov_g += 191.0;
                                ov_b += 36.0;
                                ov_a += 1.0;
                            }
                        } else {
                            // Bottom-right (52, 50) alert badge keeps chameleon head & eye clear
                            let d = ((sx - 52.0).powi(2) + (sy - 50.0).powi(2)).sqrt();
                            if d <= 11.4 {
                                cut_sum += 1.0;
                            }
                            if d <= 9.4 {
                                let in_rim = d > 7.8;
                                let in_bar =
                                    (sx - 52.0).abs() <= 1.45 && sy >= 44.4 && sy <= 50.6;
                                let in_dot =
                                    ((sx - 52.0).powi(2) + (sy - 53.6).powi(2)).sqrt() <= 1.65;
                                if in_rim || in_bar || in_dot {
                                    ov_r += 239.0;
                                    ov_g += 68.0;
                                    ov_b += 68.0;
                                } else {
                                    ov_r += 255.0;
                                    ov_g += 255.0;
                                    ov_b += 255.0;
                                }
                                ov_a += 1.0;
                            }
                        }
                    }
                }

                let cut_frac = (cut_sum / 16.0).clamp(0.0, 1.0);
                base_a *= 1.0 - cut_frac;
                pr = br * base_a;
                pg = bg * base_a;
                pb = bb * base_a;
                pa = base_a;

                if ov_a > 0.0 {
                    let fa = (ov_a / 16.0).clamp(0.0, 1.0);
                    let fr = ov_r / ov_a;
                    let fg = ov_g / ov_a;
                    let fb = ov_b / ov_a;
                    (pr, pg, pb, pa) = blend_premul(pr, pg, pb, pa, fr, fg, fb, fa);
                }
            }

            let a = (pa.clamp(0.0, 1.0) * 255.0).round() as u32;
            let r_u = pr.clamp(0.0, 255.0).round() as u32;
            let g_u = pg.clamp(0.0, 255.0).round() as u32;
            let b_u = pb.clamp(0.0, 255.0).round() as u32;

            out[(y * size + x) as usize] = (a << 24) | (r_u << 16) | (g_u << 8) | b_u;
        }
    }
    out
}

/// Renders the full-color diagonal gradient brand Chameleon (Orange -> Gold -> Emerald + white eye)
/// matching `assets/larp-logo.svg`, as premultiplied BGRA u32 pixels.
pub fn render_brand_rgba(size: i32) -> Vec<u32> {
    let size = size.clamp(16, 48);
    let (mask_size, mask) = select_mask(false, size);
    let mut out = vec![0u32; (size * size) as usize];
    let sub_offsets = [0.25_f32, 0.75];

    for y in 0..size {
        for x in 0..size {
            let body_a = sample_mask_alpha(mask, mask_size, size, x, y);
            // Diagonal gradient from (56, 8) -> (8, 56) in 64x64 space
            let gx = ((x as f32 + 0.5) / (size as f32)) * 64.0;
            let gy = ((y as f32 + 0.5) / (size as f32)) * 64.0;
            let t = (((56.0 - gx) + (gy - 8.0)) / 96.0).clamp(0.0, 1.0);
            let (br, bg, bb) = if t < 0.48 {
                let u = t / 0.48;
                (
                    246.0 + (234.0 - 246.0) * u,
                    130.0 + (179.0 - 130.0) * u,
                    31.0 + (8.0 - 31.0) * u,
                )
            } else {
                let u = (t - 0.48) / 0.52;
                (
                    234.0 + (16.0 - 234.0) * u,
                    179.0 + (185.0 - 179.0) * u,
                    8.0 + (129.0 - 8.0) * u,
                )
            };

            let mut pr = br * body_a;
            let mut pg = bg * body_a;
            let mut pb = bb * body_a;
            let mut pa = body_a;

            // Crisp anti-aliased white circular eye at (48.80, 17.00, r=2.85)
            let mut eye_cov = 0.0_f32;
            let eye_r = if size <= 24 { 3.1 } else { 2.80 };
            for oy in sub_offsets {
                for ox in sub_offsets {
                    let sx = ((x as f32 + ox) / (size as f32)) * 64.0;
                    let sy = ((y as f32 + oy) / (size as f32)) * 64.0;
                    if ((sx - 48.80).powi(2) + (sy - 17.00).powi(2)).sqrt() <= eye_r {
                        eye_cov += 0.25;
                    }
                }
            }
            if eye_cov > 0.0 {
                (pr, pg, pb, pa) = blend_premul(pr, pg, pb, pa, 255.0, 255.0, 255.0, eye_cov);
            }

            let a = (pa.clamp(0.0, 1.0) * 255.0).round() as u32;
            let r_u = pr.clamp(0.0, 255.0).round() as u32;
            let g_u = pg.clamp(0.0, 255.0).round() as u32;
            let b_u = pb.clamp(0.0, 255.0).round() as u32;
            out[(y * size + x) as usize] = (a << 24) | (r_u << 16) | (g_u << 8) | b_u;
        }
    }
    out
}

/// Creates a Win32 HICON from the SVG-rendered ARGB buffer (zero external runtime files).
pub fn create_tray_icon(state: IconState, size: i32, light_taskbar: bool) -> HICON {
    let size = size.clamp(16, 48);
    let rendered = render_icon_rgba(state, size, light_taskbar);

    unsafe {
        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        };

        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let color_bmp: HBITMAP =
            CreateDIBSection(HDC::default(), &bmi, DIB_RGB_COLORS, &mut bits, None, 0)
                .unwrap_or_default();
        if color_bmp.is_invalid() || bits.is_null() {
            if !color_bmp.is_invalid() {
                let _ = DeleteObject(color_bmp);
            }
            return LoadIconW(None, IDI_SHIELD).unwrap_or_default();
        }

        let pixels = std::slice::from_raw_parts_mut(bits as *mut u32, (size * size) as usize);
        pixels.copy_from_slice(&rendered);

        let row_bytes = ((size as usize) + 15) / 16 * 2;
        let mask_bits = vec![0u8; row_bytes * (size as usize)];
        let mask_bmp = CreateBitmap(size, size, 1, 1, Some(mask_bits.as_ptr() as *const _));
        let info = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let icon = CreateIconIndirect(&info)
            .ok()
            .filter(|h| !h.is_invalid())
            .unwrap_or_else(|| LoadIconW(None, IDI_SHIELD).unwrap_or_default());
        let _ = DeleteObject(color_bmp);
        let _ = DeleteObject(mask_bmp);
        icon
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_6_states_and_dpi_buckets_non_empty() {
        let states = [
            IconState::Normal,
            IconState::Warp,
            IconState::Vpn,
            IconState::VpnAwg,
            IconState::Adaptive,
            IconState::Switching,
            IconState::Error,
        ];
        for sz in [16, 20, 24, 32] {
            for st in states {
                let buf = render_icon_rgba(st, sz, false);
                assert_eq!(buf.len(), (sz * sz) as usize);
                let visible = buf.iter().filter(|&&px| (px >> 24) > 32).count();
                assert!(
                    visible >= (sz as usize) * 2,
                    "icon {:?} at {sz}px had too few visible pixels ({visible})",
                    st
                );
            }
        }
    }

    #[test]
    fn adapts_normal_icon_to_light_and_dark_taskbar() {
        let dark_tb = render_icon_rgba(IconState::Normal, 20, false);
        let light_tb = render_icon_rgba(IconState::Normal, 20, true);
        let bright_dark = dark_tb
            .iter()
            .filter(|&&px| (px >> 24) > 128 && ((px >> 16) & 0xff) > 150)
            .count();
        let dark_light = light_tb
            .iter()
            .filter(|&&px| (px >> 24) > 128 && ((px >> 16) & 0xff) < 80)
            .count();
        assert!(bright_dark > 20);
        assert!(dark_light > 20);
    }
}
