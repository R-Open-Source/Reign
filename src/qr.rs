// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use anyhow::{Context, Result, ensure};
use qrcode::{Color, EcLevel, QrCode};
use std::io::{self, IsTerminal, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Text,
    Link,
    Png,
}

impl Format {
    pub fn write_link(self, link: &str) -> Result<()> {
        match self {
            Self::Link => println!("{link}"),
            Self::Png => {
                ensure!(
                    !io::stdout().is_terminal(),
                    "请把二维码标准输出重定向到 PNG 文件"
                );
                io::stdout().lock().write_all(&png(link)?)?;
            }
            Self::Text => anyhow::bail!("需要选择 link 或 png 输出"),
        }
        Ok(())
    }
}

/// Render entirely on this server. Keep exactly four blank modules on each
/// side and integral pixels per module, including on dense encrypted codes.
pub fn png(link: &str) -> Result<Vec<u8>> {
    let qr = QrCode::with_error_correction_level(link, EcLevel::M)
        .context("服务器链接太长，无法生成二维码")?;
    let n = qr.width();
    let scale = if n < 70 { 12 } else { 6 };
    let width = (n + 8) * scale;
    let mut image = vec![255u8; width * width];
    for y in 0..n {
        for x in 0..n {
            if qr[(x, y)] == Color::Dark {
                for row in (y + 4) * scale..(y + 5) * scale {
                    let start = row * width + (x + 4) * scale;
                    image[start..start + scale].fill(0);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width as u32, width as u32);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&image)?;
    Ok(out)
}
