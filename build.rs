#[path = "src/icon.rs"]
mod icon;

use icon::{PadlockVariant, render_padlock_rgba};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn build_ico_bytes(sizes: &[i32]) -> Vec<u8> {
    let mut entries = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        let rgba = render_padlock_rgba(sz, PadlockVariant::Closed);
        let mut dib = Vec::with_capacity(40 + (sz * sz * 4) as usize + ((sz / 8) * sz) as usize);
        // BITMAPINFOHEADER
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&sz.to_le_bytes());
        dib.extend_from_slice(&(sz * 2).to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        dib.extend_from_slice(&((sz * sz * 4) as u32).to_le_bytes());
        dib.extend_from_slice(&[0u8; 16]);
        // Bottom-up BGRA
        for y in (0..sz).rev() {
            for x in 0..sz {
                let i = ((y * sz + x) * 4) as usize;
                dib.push(rgba[i + 2]);
                dib.push(rgba[i + 1]);
                dib.push(rgba[i]);
                dib.push(rgba[i + 3]);
            }
        }
        // AND mask (padded to 4-byte rows)
        let mask_row_bytes = (((sz + 31) / 32) * 4) as usize;
        dib.resize(dib.len() + mask_row_bytes * sz as usize, 0);
        entries.push((sz as u8, dib));
    }

    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());

    let mut offset = 6u32 + (entries.len() as u32) * 16;
    for (sz, dib) in &entries {
        out.push(*sz);
        out.push(*sz);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += dib.len() as u32;
    }
    for (_, dib) in entries {
        out.extend_from_slice(&dib);
    }
    out
}

fn find_rc_exe() -> Option<PathBuf> {
    let kits = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(kits).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path().join("x64").join("rc.exe"))
        .filter(|p| p.is_file())
        .collect();
    candidates.sort();
    candidates.pop()
}

fn main() {
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=ui/app.slint");
    println!("cargo:rerun-if-changed=ui/fonts");
    println!("cargo:rerun-if-changed=build.rs");

    slint_build::compile("ui/app.slint").expect("slint compile");

    #[cfg(windows)]
    if let Some(rc_exe) = find_rc_exe()
        && let Ok(out_dir) = std::env::var("OUT_DIR")
    {
        let out = PathBuf::from(out_dir);
        let ico_path = out.join("singlite.ico");
        let rc_path = out.join("singlite.rc");
        let res_path = out.join("singlite.res");

        let ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.1".to_string());
        let mut parts = ver
            .split('.')
            .map(|p| p.parse::<u16>().unwrap_or(0))
            .collect::<Vec<_>>();
        while parts.len() < 4 {
            parts.push(0);
        }
        let ver_commas = format!("{},{},{},{}", parts[0], parts[1], parts[2], parts[3]);
        let rc_src = format!(
            "1 ICON \"singlite.ico\"\n\
             1 VERSIONINFO\n\
             FILEVERSION {ver_commas}\n\
             PRODUCTVERSION {ver_commas}\n\
             BEGIN\n\
               BLOCK \"StringFileInfo\"\n\
               BEGIN\n\
                 BLOCK \"040904B0\"\n\
                 BEGIN\n\
                   VALUE \"FileDescription\", \"SingLite VPN Client\"\n\
                   VALUE \"FileVersion\", \"{ver}\"\n\
                   VALUE \"ProductName\", \"SingLite\"\n\
                   VALUE \"ProductVersion\", \"{ver}\"\n\
                   VALUE \"OriginalFilename\", \"singlite.exe\"\n\
                 END\n\
               END\n\
               BLOCK \"VarFileInfo\"\n\
               BEGIN\n\
                 VALUE \"Translation\", 0x0409, 1200\n\
               END\n\
             END\n"
        );
        let ico_bytes = build_ico_bytes(&[16, 32, 48]);
        if fs::write(&ico_path, ico_bytes).is_ok()
            && fs::write(&rc_path, rc_src).is_ok()
            && Command::new(rc_exe)
                .current_dir(&out)
                .args(["/nologo", "/fo"])
                .arg(&res_path)
                .arg(&rc_path)
                .status()
                .is_ok_and(|s| s.success())
        {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
    }
}
