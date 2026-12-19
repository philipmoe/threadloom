#!/usr/bin/env python3
"""Generate installer/threadloom.ico (16/32/48/256px PNG-in-ICO) with zero external deps."""

import math
import os
import struct
import zlib


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def render_rgba(size: int) -> bytes:
    """Render an anti-aliased rounded-square badge with intertwined cyan/emerald loom threads."""
    ss = 2  # 2x supersampling for crisp edges at every icon size
    hi = size * ss
    cx = (hi - 1) * 0.5
    cy = (hi - 1) * 0.5

    # Rounded square badge parameters (normalized to -1..1).
    pad = 0.08
    half = 1.0 - pad
    corner = 0.42

    # Palette: deep slate background, luminous cyan + emerald interwoven arcs, bright core.
    bg_top = (15, 23, 42)
    bg_bot = (30, 41, 59)
    cyan = (6, 182, 212)
    emerald = (34, 197, 94)
    sky = (96, 165, 250)
    white = (248, 250, 252)

    hi_buf = bytearray(hi * hi * 4)

    for py in range(hi):
        ny = (py - cy) / (hi * 0.5)
        for px in range(hi):
            nx = (px - cx) / (hi * 0.5)

            # Signed distance to rounded square.
            qx = abs(nx) - (half - corner)
            qy = abs(ny) - (half - corner)
            ox = max(qx, 0.0)
            oy = max(qy, 0.0)
            sdf_box = math.hypot(ox, oy) + min(max(qx, qy), 0.0) - corner

            px_aa = 2.0 / hi
            badge_a = clamp(0.5 - sdf_box / px_aa)
            if badge_a <= 0.0:
                continue

            # Subtle vertical gradient background + faint radial glow.
            t_bg = clamp((ny + 1.0) * 0.5)
            r = lerp(bg_top[0], bg_bot[0], t_bg)
            g = lerp(bg_top[1], bg_bot[1], t_bg)
            b = lerp(bg_top[2], bg_bot[2], t_bg)

            glow = math.exp(-(nx * nx + ny * ny) * 2.2) * 0.25
            r = lerp(r, cyan[0], glow)
            g = lerp(g, cyan[1], glow)
            b = lerp(b, cyan[2], glow)

            # Crisp outer rim highlight.
            rim = clamp(1.0 - abs(sdf_box + 0.025) / 0.03) * 0.35
            r = lerp(r, sky[0], rim)
            g = lerp(g, sky[1], rim)
            b = lerp(b, sky[2], rim)

            # Two tilted elliptical "threads" weaving around a central node.
            def ellipse_ring(x: float, y: float, angle: float, rx: float, ry: float, thick: float):
                ca = math.cos(angle)
                sa = math.sin(angle)
                ux = x * ca + y * sa
                uy = -x * sa + y * ca
                # Approximate distance to ellipse boundary.
                k0 = math.hypot(ux / rx, uy / ry)
                if k0 < 1e-6:
                    return 0.0, 0.0
                k1 = math.hypot(ux / (rx * rx), uy / (ry * ry))
                dist = abs(k0 * (k0 - 1.0) / k1)
                alpha = clamp(0.5 - (dist - thick) / px_aa)
                return alpha, uy

            a1, uy1 = ellipse_ring(nx, ny, math.radians(32), 0.60, 0.27, 0.072)
            a2, uy2 = ellipse_ring(nx, ny, math.radians(-32), 0.60, 0.27, 0.072)

            # True over/under weave: switch dominance along diagonals |x|=|y|,
            # away from the ellipse crossings on the x=0 and y=0 axes.
            over_is_2 = abs(nx) >= abs(ny)
            if over_is_2:
                back = (a1, cyan, uy1)
                front = (a2, emerald, uy2)
                front_gap = ellipse_ring(nx, ny, math.radians(-32), 0.60, 0.27, 0.108)[0]
            else:
                back = (a2, emerald, uy2)
                front = (a1, cyan, uy1)
                front_gap = ellipse_ring(nx, ny, math.radians(32), 0.60, 0.27, 0.108)[0]

            for idx_pass, (ta, col, uy) in enumerate((back, front)):
                if idx_pass == 1 and back[0] > 0.0 and front_gap > 0.0:
                    r = lerp(r, bg_top[0], front_gap * 0.85)
                    g = lerp(g, bg_top[1], front_gap * 0.85)
                    b = lerp(b, bg_top[2], front_gap * 0.85)
                if ta > 0.0:
                    shade = clamp(0.94 + 0.16 * (-uy / 0.27), 0.80, 1.12)
                    cr = clamp(col[0] * shade, 0.0, 255.0)
                    cg = clamp(col[1] * shade, 0.0, 255.0)
                    cb = clamp(col[2] * shade, 0.0, 255.0)
                    r = lerp(r, cr, ta)
                    g = lerp(g, cg, ta)
                    b = lerp(b, cb, ta)

            # Central glowing sync node (echoes tray icon dot).
            d_core = math.hypot(nx, ny)
            halo_a = clamp(0.5 - (d_core - 0.19) / px_aa)
            if halo_a > 0.0:
                r = lerp(r, bg_top[0], halo_a * 0.75)
                g = lerp(g, bg_top[1], halo_a * 0.75)
                b = lerp(b, bg_top[2], halo_a * 0.75)
            core_a = clamp(0.5 - (d_core - 0.135) / px_aa)
            if core_a > 0.0:
                r = lerp(r, white[0], core_a)
                g = lerp(g, white[1], core_a)
                b = lerp(b, white[2], core_a)

            idx = (py * hi + px) * 4
            hi_buf[idx] = int(round(clamp(r, 0.0, 255.0)))
            hi_buf[idx + 1] = int(round(clamp(g, 0.0, 255.0)))
            hi_buf[idx + 2] = int(round(clamp(b, 0.0, 255.0)))
            hi_buf[idx + 3] = int(round(clamp(badge_a * 255.0, 0.0, 255.0)))

    # Box-filter downsample 2x2 to target size with premultiplied alpha.
    out = bytearray(size * size * 4)
    for y in range(size):
        for x in range(size):
            sr = sg = sb = sa = 0.0
            for dy in range(ss):
                for dx in range(ss):
                    idx = ((y * ss + dy) * hi + (x * ss + dx)) * 4
                    a = hi_buf[idx + 3] / 255.0
                    sr += hi_buf[idx] * a
                    sg += hi_buf[idx + 1] * a
                    sb += hi_buf[idx + 2] * a
                    sa += a
            sa /= ss * ss
            oidx = (y * size + x) * 4
            if sa > 1e-5:
                out[oidx] = int(round(clamp(sr / (ss * ss * sa), 0.0, 255.0)))
                out[oidx + 1] = int(round(clamp(sg / (ss * ss * sa), 0.0, 255.0)))
                out[oidx + 2] = int(round(clamp(sb / (ss * ss * sa), 0.0, 255.0)))
                out[oidx + 3] = int(round(clamp(sa * 255.0, 0.0, 255.0)))
    return bytes(out)


def encode_png(size: int, rgba: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = size * 4
    for y in range(size):
        raw.append(0)  # filter type 0 (None)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def write_ico(path: str, sizes=(16, 32, 48, 256)) -> None:
    images = [(s, encode_png(s, render_rgba(s))) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    entries = bytearray()
    offset = 6 + 16 * len(images)
    for s, png in images:
        w = 0 if s >= 256 else s
        h = 0 if s >= 256 else s
        entries.extend(struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(png), offset))
        offset += len(png)
    with open(path, "wb") as f:
        f.write(header)
        f.write(entries)
        for _, png in images:
            f.write(png)


if __name__ == "__main__":
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "threadloom.ico")
    write_ico(out_path)
    print(f"Wrote {out_path} ({os.path.getsize(out_path)} bytes)")
