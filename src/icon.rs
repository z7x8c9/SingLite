#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum PadlockVariant {
    Closed,
    Open,
    Connecting,
    Failed,
}

fn blend_pixel(dst: &mut [u8], r: u8, g: u8, b: u8, a: f32) {
    let alpha = a.clamp(0.0, 1.0);
    if alpha <= 0.0 {
        return;
    }
    let inv = 1.0 - alpha;
    let da = dst[3] as f32 / 255.0;
    let out_a = alpha + da * inv;
    if out_a <= 0.0 {
        return;
    }
    dst[0] = ((r as f32 * alpha + dst[0] as f32 * da * inv) / out_a).round() as u8;
    dst[1] = ((g as f32 * alpha + dst[1] as f32 * da * inv) / out_a).round() as u8;
    dst[2] = ((b as f32 * alpha + dst[2] as f32 * da * inv) / out_a).round() as u8;
    dst[3] = (out_a * 255.0).round() as u8;
}

fn dist_rounded_rect(x: f32, y: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> f32 {
    let cx = (x0 + x1) * 0.5;
    let cy = (y0 + y1) * 0.5;
    let hx = (x1 - x0) * 0.5 - r;
    let hy = (y1 - y0) * 0.5 - r;
    let dx = (x - cx).abs() - hx;
    let dy = (y - cy).abs() - hy;
    let ox = dx.max(0.0);
    let oy = dy.max(0.0);
    (ox * ox + oy * oy).sqrt() + dx.min(0.0).max(dy.min(0.0)) - r
}

fn dist_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let len2 = vx * vx + vy * vy;
    if len2 <= 1e-6 {
        return ((px - ax).powi(2) + (py - ay).powi(2)).sqrt();
    }
    let t = (((px - ax) * vx + (py - ay) * vy) / len2).clamp(0.0, 1.0);
    let qx = ax + t * vx;
    let qy = ay + t * vy;
    ((px - qx).powi(2) + (py - qy).powi(2)).sqrt()
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum LockLayer {
    All,
    Body,
    ShackleOpen,
    ShackleClosed,
}

fn render_padlock_layer(size: i32, variant: PadlockVariant, layer: LockLayer) -> Vec<u8> {
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let aa_width = 1.0 / s;

    let open = match layer {
        LockLayer::ShackleOpen => true,
        LockLayer::ShackleClosed | LockLayer::Body => false,
        LockLayer::All => variant == PadlockVariant::Open,
    };
    let (body_y0, body_y1) = if layer == LockLayer::All {
        if open { (0.46, 0.94) } else { (0.42, 0.91) }
    } else {
        (0.45, 0.93)
    };
    let body_x0 = 0.18;
    let body_x1 = 0.82;
    let body_r = 0.085;

    let arch_cx = 0.50;
    let arch_cy = if layer == LockLayer::All {
        if open { 0.25 } else { 0.30 }
    } else {
        0.30
    };
    let r_mid = 0.205;
    let r_half = 0.056;
    let left_leg_y1 = body_y0 + 0.08;
    let right_leg_y1 = if open { arch_cy + 0.055 } else { left_leg_y1 };

    let draw_shackle = layer != LockLayer::Body;
    let draw_body = matches!(layer, LockLayer::All | LockLayer::Body);

    for py in 0..size {
        for px in 0..size {
            let x = (px as f32 + 0.5) / s;
            let y = (py as f32 + 0.5) / s;
            let idx = ((py * size + px) * 4) as usize;

            // 1. Shackle (drawn behind body)
            if draw_shackle {
                let mut shackle_dist = 10.0f32;
                if y <= arch_cy {
                    let d_ring =
                        (((x - arch_cx).powi(2) + (y - arch_cy).powi(2)).sqrt() - r_mid).abs()
                            - r_half;
                    shackle_dist = shackle_dist.min(d_ring);
                }
                let d_left =
                    dist_segment(x, y, arch_cx - r_mid, arch_cy, arch_cx - r_mid, left_leg_y1)
                        - r_half;
                let d_right =
                    dist_segment(x, y, arch_cx + r_mid, arch_cy, arch_cx + r_mid, right_leg_y1)
                        - r_half;
                shackle_dist = shackle_dist.min(d_left).min(d_right);

                if shackle_dist < aa_width {
                    let cov = (0.5 - shackle_dist / aa_width).clamp(0.0, 1.0);
                    let (sr, sg, sb) = if layer == LockLayer::All && open {
                        (230, 198, 72)
                    } else {
                        (255, 218, 22)
                    };
                    blend_pixel(&mut rgba[idx..idx + 4], sr, sg, sb, cov);
                }
            }

            if !draw_body {
                continue;
            }

            // 2. Padlock body
            let body_dist = dist_rounded_rect(x, y, body_x0, body_y0, body_x1, body_y1, body_r);
            if body_dist < aa_width {
                let cov = (0.5 - body_dist / aa_width).clamp(0.0, 1.0);
                let t = ((y - body_y0) / (body_y1 - body_y0)).clamp(0.0, 1.0);
                let in_band = t < 0.13 || t > 0.87;
                let (r, g, b) = if in_band {
                    if open { (222, 160, 26) } else { (245, 162, 0) }
                } else if open {
                    (
                        (248.0 - t * 14.0) as u8,
                        (204.0 - t * 24.0) as u8,
                        (62.0 - t * 14.0) as u8,
                    )
                } else {
                    (
                        255,
                        (212.0 - t * 30.0) as u8,
                        (18.0 - t * 10.0) as u8,
                    )
                };
                blend_pixel(&mut rgba[idx..idx + 4], r, g, b, cov);
            }

            // 3. Variant overlays (unified with LockHero badges)
            if layer == LockLayer::All {
                match variant {
                    PadlockVariant::Failed => {
                        let bd = ((x - 0.50).powi(2) + (y - 0.67).powi(2)).sqrt();
                        if bd - 0.185 < aa_width {
                            let cov = (0.5 - (bd - 0.185) / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 20, 20, 24, cov * 0.22);
                        }
                        if bd - 0.165 < aa_width {
                            let cov = (0.5 - (bd - 0.165) / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 255, 255, 255, cov);
                        }
                        let d1 = dist_segment(x, y, 0.425, 0.595, 0.575, 0.745);
                        let d2 = dist_segment(x, y, 0.575, 0.595, 0.425, 0.745);
                        let cross = d1.min(d2) - 0.028;
                        if cross < aa_width {
                            let cov = (0.5 - cross / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 235, 38, 38, cov);
                        }
                    }
                    PadlockVariant::Closed => {
                        let bd = ((x - 0.78).powi(2) + (y - 0.77).powi(2)).sqrt();
                        if bd - 0.185 < aa_width {
                            let cov = (0.5 - (bd - 0.185) / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 255, 255, 255, cov);
                        }
                        if bd - 0.15 < aa_width {
                            let cov = (0.5 - (bd - 0.15) / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 48, 209, 88, cov);
                        }
                        let c1 = dist_segment(x, y, 0.71, 0.775, 0.76, 0.825);
                        let c2 = dist_segment(x, y, 0.76, 0.825, 0.85, 0.725);
                        let chk = c1.min(c2) - 0.025;
                        if chk < aa_width {
                            let cov = (0.5 - chk / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 255, 255, 255, cov);
                        }
                    }
                    PadlockVariant::Connecting => {
                        let dot_d = ((x - 0.78).powi(2) + (y - 0.77).powi(2)).sqrt();
                        if dot_d - 0.165 < aa_width {
                            let cov = (0.5 - (dot_d - 0.165) / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 255, 255, 255, cov);
                        }
                        if dot_d - 0.125 < aa_width {
                            let cov = (0.5 - (dot_d - 0.125) / aa_width).clamp(0.0, 1.0);
                            blend_pixel(&mut rgba[idx..idx + 4], 255, 190, 0, cov);
                        }
                    }
                    PadlockVariant::Open => {}
                }
            }
        }
    }

    rgba
}

/// Renders an Apple-style gold padlock RGBA buffer (`size * size * 4` bytes, top-down).
pub fn render_padlock_rgba(size: i32, variant: PadlockVariant) -> Vec<u8> {
    render_padlock_layer(size, variant, LockLayer::All)
}

/// Renders only the padlock body layer for animated UI lock composition.
#[allow(dead_code)]
pub fn render_padlock_body_rgba(size: i32) -> Vec<u8> {
    render_padlock_layer(size, PadlockVariant::Closed, LockLayer::Body)
}

/// Renders only the shackle layer (`open = true` lifts & shortens right leg cleanly).
#[allow(dead_code)]
pub fn render_padlock_shackle_rgba(size: i32, open: bool) -> Vec<u8> {
    let layer = if open {
        LockLayer::ShackleOpen
    } else {
        LockLayer::ShackleClosed
    };
    let variant = if open {
        PadlockVariant::Open
    } else {
        PadlockVariant::Closed
    };
    render_padlock_layer(size, variant, layer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_distinct_padlock_variants() {
        let closed = render_padlock_rgba(32, PadlockVariant::Closed);
        let open = render_padlock_rgba(32, PadlockVariant::Open);
        let failed = render_padlock_rgba(32, PadlockVariant::Failed);
        assert_eq!(closed.len(), 32 * 32 * 4);
        assert_ne!(closed, open);
        assert_ne!(closed, failed);
        assert!(closed.iter().skip(3).step_by(4).any(|&a| a > 200));

        let body = render_padlock_body_rgba(32);
        let shackle_open = render_padlock_shackle_rgba(32, true);
        let shackle_closed = render_padlock_shackle_rgba(32, false);
        assert_eq!(body.len(), 32 * 32 * 4);
        assert_ne!(shackle_open, shackle_closed);
        assert_ne!(body, shackle_open);
    }
}
