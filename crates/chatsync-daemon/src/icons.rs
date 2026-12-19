use chatsync_core::TrayHealth;
use tray_icon::Icon;

/// Generate a crisp 32x32 anti-aliased status icon programmatically (no external asset files).
pub fn make_status_icon(health: TrayHealth) -> Icon {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let (r, g, b) = match health {
        TrayHealth::UpToDateLan => (34u8, 197u8, 94u8),     // green: direct Wi-Fi synced
        TrayHealth::Syncing => (6u8, 182u8, 212u8),        // cyan: transferring now
        TrayHealth::UpToDateCloud => (59u8, 130u8, 246u8), // blue: R2 cloud synced
        TrayHealth::ActionNeeded => (245u8, 158u8, 11u8),  // amber: workaround/action needed
        TrayHealth::Paused => (148u8, 163u8, 184u8),       // slate gray: paused
        TrayHealth::Error => (239u8, 68u8, 68u8),          // red: error
    };

    let cx = 15.5f32;
    let cy = 15.5f32;
    let outer_r = 13.0f32;
    let inner_r = 9.5f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;

            if dist <= outer_r + 1.0 {
                let alpha = (outer_r + 1.0 - dist).clamp(0.0, 1.0);
                // Dark slate ring around bright status core for visibility on light & dark taskbars.
                let (pr, pg, pb) = if dist > inner_r {
                    let t = ((dist - inner_r) / (outer_r - inner_r)).clamp(0.0, 1.0);
                    (
                        lerp_u8(r, 20, t),
                        lerp_u8(g, 26, t),
                        lerp_u8(b, 38, t),
                    )
                } else {
                    (r, g, b)
                };
                // Subtle inner sync glyph dot for contrast.
                let (fr, fg, fb) = if dist < 3.6 {
                    (255, 255, 255)
                } else {
                    (pr, pg, pb)
                };
                rgba[idx] = fr;
                rgba[idx + 1] = fg;
                rgba[idx + 2] = fb;
                rgba[idx + 3] = (alpha * 255.0) as u8;
            }
        }
    }

    Icon::from_rgba(rgba, size as u32, size as u32).expect("32x32 RGBA icon valid")
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8
}
