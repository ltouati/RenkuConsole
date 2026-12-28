// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{LogEntry, Severity};

/// Maximum printable pages spooled from a single print job (guards RAM & spool size).
pub const MAX_PRINT_PAGES: usize = 50;

/// Maximum log entries cloned into a print snapshot (more than can fit on 50 pages).
pub const MAX_PRINT_SNAPSHOT_ENTRIES: usize = MAX_PRINT_PAGES * 120;

/// Rendered RGBA8888 printable page ready for `renku_window::print::PrintJob::spool_rgba_page`.
#[derive(Debug, Clone)]
pub struct PrintablePage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PrintLine {
    text: String,
    accent: Option<u32>,
    muted: bool,
}

/// Pre-paginated printable log document built ONCE per print job (O(lines) instead of
/// O(pages × entries)), strictly capped at [`MAX_PRINT_PAGES`].
#[derive(Debug, Clone)]
pub struct PrintDocument {
    title: String,
    width: u32,
    height: u32,
    cols: usize,
    rows_per_page: usize,
    lines: Vec<PrintLine>,
    total_pages: usize,
}

impl PrintDocument {
    pub fn build(title: &str, entries: &[LogEntry], page_w_pt: f32, page_h_pt: f32) -> Self {
        let (width, height) = page_pixel_size(page_w_pt, page_h_pt);
        let (cols, rows_per_page) = page_grid(width, height);
        let max_lines = MAX_PRINT_PAGES.saturating_mul(rows_per_page);
        let lines = build_print_lines(entries, cols, max_lines);
        let total_pages = if lines.is_empty() {
            1
        } else {
            lines.len().div_ceil(rows_per_page).min(MAX_PRINT_PAGES)
        };
        Self {
            title: normalize_print_ascii(title),
            width,
            height,
            cols,
            rows_per_page,
            lines,
            total_pages,
        }
    }

    pub fn total_pages(&self) -> usize {
        self.total_pages
    }

    /// Render a 1-based page (`1..=self.total_pages()`) to a clean white RGBA8888 bitmap.
    pub fn render_page(&self, page_num: usize) -> PrintablePage {
        let mut rgba = vec![255u8; (self.width as usize) * (self.height as usize) * 4];
        let mut canvas = Canvas {
            rgba: &mut rgba,
            w: self.width,
            h: self.height,
        };
        let margin_x = 48u32;
        let header_y = 40u32;
        let body_y = 92u32;
        let line_h = 22u32;

        let header_right = format!("Page {page_num} / {}", self.total_pages);
        let max_left_chars = self.cols.saturating_sub(header_right.len() + 2).max(8);
        let raw_left = format!("Console - {}", self.title);
        let header_left = truncate_ascii(&raw_left, max_left_chars);

        canvas.draw_string(margin_x, header_y, &header_left, 2, 0x1C1E21);
        let right_x = self
            .width
            .saturating_sub(margin_x + (header_right.len() as u32) * 16);
        canvas.draw_string(right_x, header_y, &header_right, 2, 0x5E6570);
        canvas.fill_rect(
            margin_x,
            header_y + 26,
            self.width.saturating_sub(margin_x * 2),
            2,
            0xD0D4DC,
        );

        let start_idx = page_num
            .saturating_sub(1)
            .saturating_mul(self.rows_per_page);
        if start_idx < self.lines.len() {
            for (row, pl) in self.lines[start_idx..]
                .iter()
                .take(self.rows_per_page)
                .enumerate()
            {
                let y = body_y + (row as u32) * line_h;
                if let Some(col) = pl.accent {
                    canvas.fill_rect(margin_x - 10, y + 2, 4, 14, col);
                }
                let fg = if pl.muted { 0x5E6570 } else { 0x1C1E21 };
                canvas.draw_string(margin_x, y, &pl.text, 2, fg);
            }
        } else if page_num == 1 {
            canvas.draw_string(
                margin_x,
                body_y,
                "(No matching log entries)",
                2,
                0x5E6570,
            );
        }

        PrintablePage {
            width: self.width,
            height: self.height,
            rgba,
        }
    }
}

/// Paginate log entries into wrapped printable lines, stopping immediately once
/// `max_lines` is reached. Every output line has length `<= cols`.
fn build_print_lines(entries: &[LogEntry], cols: usize, max_lines: usize) -> Vec<PrintLine> {
    let cols = cols.max(32);
    let cont_cols = cols.saturating_sub(2).max(16);
    let frame_cols = cols.saturating_sub(4).max(16);
    let mut lines = Vec::new();

    for entry in entries {
        if lines.len() >= max_lines {
            break;
        }
        if entry.is_marker {
            let banner = normalize_print_ascii(&format!(
                "--- {} ({}) ---",
                entry.message, entry.timestamp
            ));
            for chunk in wrap_chunks(&banner, cols) {
                if lines.len() >= max_lines {
                    break;
                }
                lines.push(PrintLine {
                    text: chunk,
                    accent: Some(0x2F7CF6),
                    muted: true,
                });
            }
            continue;
        }
        let ts = normalize_print_ascii(&entry.timestamp);
        let team = normalize_print_ascii(&entry.team);
        let msg = normalize_print_ascii(&entry.message);
        let prefix = match entry.pid {
            Some(pid) => format!("[{:<5}] {ts} {team}[{pid}]: ", entry.severity.short_label()),
            None => format!("[{:<5}] {ts} {team}: ", entry.severity.short_label()),
        };
        let full = format!("{prefix}{msg}");
        let accent = match entry.severity {
            Severity::Info => None,
            other => Some(other.color_rgb()),
        };

        // First line takes `cols`, continuation lines are indented by 2 spaces (`cont_cols` payload).
        let chars: Vec<char> = full.chars().collect();
        let mut idx = 0usize;
        let mut first = true;
        while idx < chars.len() || first {
            if lines.len() >= max_lines {
                break;
            }
            let take_n = if first { cols } else { cont_cols };
            let end = (idx + take_n).min(chars.len());
            let slice: String = chars[idx..end].iter().collect();
            lines.push(PrintLine {
                text: if first { slice } else { format!("  {slice}") },
                accent: if first { accent } else { None },
                muted: false,
            });
            idx = end;
            first = false;
        }

        for frame in &entry.crash_frames {
            if lines.len() >= max_lines {
                break;
            }
            let norm = normalize_print_ascii(frame);
            for chunk in wrap_chunks(&norm, frame_cols) {
                if lines.len() >= max_lines {
                    break;
                }
                lines.push(PrintLine {
                    text: format!("    {chunk}"),
                    accent: None,
                    muted: true,
                });
            }
        }
    }
    lines
}

fn wrap_chunks(text: &str, max_cols: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let end = (start + max_cols).min(chars.len());
        out.push(chars[start..end].iter().collect());
        start = end;
    }
    out
}

fn truncate_ascii(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars < 4 {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Normalize common Unicode punctuation & Latin accents into crisp ASCII so the
/// built-in 8x8 bitmap printer font renders clean text instead of `?`.
fn normalize_print_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{2014}' | '\u{2013}' | '\u{2212}' => out.push('-'),
            '\u{2026}' => out.push_str("..."),
            '\u{2022}' => out.push('*'),
            '\u{2018}' | '\u{2019}' => out.push('\''),
            '\u{201C}' | '\u{201D}' | '\u{00AB}' | '\u{00BB}' => out.push('"'),
            '\u{00A0}' => out.push(' '),
            'é' | 'è' | 'ê' | 'ë' => out.push('e'),
            'É' | 'È' | 'Ê' | 'Ë' => out.push('E'),
            'à' | 'â' | 'ä' | 'á' => out.push('a'),
            'À' | 'Â' | 'Ä' | 'Á' => out.push('A'),
            'ô' | 'ö' | 'ó' => out.push('o'),
            'Ô' | 'Ö' | 'Ó' => out.push('O'),
            'ù' | 'û' | 'ü' | 'ú' => out.push('u'),
            'Ù' | 'Û' | 'Ü' | 'Ú' => out.push('U'),
            'î' | 'ï' | 'í' => out.push('i'),
            'Î' | 'Ï' | 'Í' => out.push('I'),
            'ç' => out.push('c'),
            'Ç' => out.push('C'),
            'ñ' => out.push('n'),
            'Ñ' => out.push('N'),
            'ß' => out.push_str("ss"),
            c if c.is_ascii() && (0x20..=0x7E).contains(&(c as u8)) => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn page_pixel_size(page_w_pt: f32, page_h_pt: f32) -> (u32, u32) {
    let w_pt = if page_w_pt.is_finite() && page_w_pt > 72.0 {
        page_w_pt
    } else {
        576.0
    };
    let h_pt = if page_h_pt.is_finite() && page_h_pt > 72.0 {
        page_h_pt
    } else {
        756.0
    };
    let scale = 150.0 / 72.0;
    let w = (w_pt * scale).round().clamp(600.0, 2000.0) as u32;
    let h = (h_pt * scale).round().clamp(600.0, 2400.0) as u32;
    (w, h)
}

fn page_grid(width: u32, height: u32) -> (usize, usize) {
    let usable_w = width.saturating_sub(96);
    let usable_h = height.saturating_sub(136);
    let cols = ((usable_w / 16) as usize).max(32);
    let rows = ((usable_h / 22) as usize).max(10);
    (cols, rows)
}

struct Canvas<'a> {
    rgba: &'a mut [u8],
    w: u32,
    h: u32,
}

impl Canvas<'_> {
    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, rgb: u32) {
        let r = ((rgb >> 16) & 0xFF) as u8;
        let g = ((rgb >> 8) & 0xFF) as u8;
        let b = (rgb & 0xFF) as u8;
        let x1 = x.saturating_add(w).min(self.w);
        let y1 = y.saturating_add(h).min(self.h);
        for py in y..y1 {
            for px in x..x1 {
                let off = ((py as usize) * (self.w as usize) + (px as usize)) * 4;
                if off + 3 < self.rgba.len() {
                    self.rgba[off] = r;
                    self.rgba[off + 1] = g;
                    self.rgba[off + 2] = b;
                    self.rgba[off + 3] = 255;
                }
            }
        }
    }

    fn draw_string(&mut self, x: u32, y: u32, text: &str, scale: u32, rgb: u32) {
        let adv = 8 * scale;
        let mut cx = x;
        for ch in text.chars() {
            if cx + adv > self.w {
                break;
            }
            let glyph = glyph_8x8(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                if bits == 0 {
                    continue;
                }
                for col in 0..8u32 {
                    if (bits & (1 << col)) != 0 {
                        self.fill_rect(
                            cx + col * scale,
                            y + (row as u32) * scale,
                            scale,
                            scale,
                            rgb,
                        );
                    }
                }
            }
            cx = cx.saturating_add(adv);
        }
    }
}

fn glyph_8x8(ch: char) -> [u8; 8] {
    let c = if ch.is_ascii() { ch as u8 } else { b'?' };
    if !(0x20..=0x7E).contains(&c) {
        return [0x00, 0x3C, 0x42, 0x20, 0x18, 0x00, 0x18, 0x00];
    }
    FONT8X8_BASIC[(c - 0x20) as usize]
}

const FONT8X8_BASIC: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
    [0x36, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
    [0x36, 0x36, 0x7F, 0x36, 0x7F, 0x36, 0x36, 0x00], // '#'
    [0x0C, 0x3E, 0x03, 0x1E, 0x30, 0x1F, 0x0C, 0x00], // '$'
    [0x00, 0x63, 0x33, 0x18, 0x0C, 0x66, 0x63, 0x00], // '%'
    [0x1C, 0x36, 0x1C, 0x6E, 0x3B, 0x33, 0x6E, 0x00], // '&'
    [0x06, 0x06, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00], // '\''
    [0x18, 0x0C, 0x06, 0x06, 0x06, 0x0C, 0x18, 0x00], // '('
    [0x06, 0x0C, 0x18, 0x18, 0x18, 0x0C, 0x06, 0x00], // ')'
    [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00], // '*'
    [0x00, 0x0C, 0x0C, 0x3F, 0x0C, 0x0C, 0x00, 0x00], // '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x06], // ','
    [0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x00], // '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x00], // '.'
    [0x60, 0x30, 0x18, 0x0C, 0x06, 0x03, 0x01, 0x00], // '/'
    [0x3E, 0x63, 0x73, 0x7B, 0x6F, 0x67, 0x3E, 0x00], // '0'
    [0x0C, 0x0E, 0x0C, 0x0C, 0x0C, 0x0C, 0x3F, 0x00], // '1'
    [0x1E, 0x33, 0x30, 0x1C, 0x06, 0x33, 0x3F, 0x00], // '2'
    [0x1E, 0x33, 0x30, 0x1C, 0x30, 0x33, 0x1E, 0x00], // '3'
    [0x38, 0x3C, 0x36, 0x33, 0x7F, 0x30, 0x78, 0x00], // '4'
    [0x3F, 0x03, 0x1F, 0x30, 0x30, 0x33, 0x1E, 0x00], // '5'
    [0x1C, 0x06, 0x03, 0x1F, 0x33, 0x33, 0x1E, 0x00], // '6'
    [0x3F, 0x33, 0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x00], // '7'
    [0x1E, 0x33, 0x33, 0x1E, 0x33, 0x33, 0x1E, 0x00], // '8'
    [0x1E, 0x33, 0x33, 0x3E, 0x30, 0x18, 0x0E, 0x00], // '9'
    [0x00, 0x0C, 0x0C, 0x00, 0x00, 0x0C, 0x0C, 0x00], // ':'
    [0x00, 0x0C, 0x0C, 0x00, 0x00, 0x0C, 0x0C, 0x06], // ';'
    [0x18, 0x0C, 0x06, 0x03, 0x06, 0x0C, 0x18, 0x00], // '<'
    [0x00, 0x00, 0x3F, 0x00, 0x00, 0x3F, 0x00, 0x00], // '='
    [0x06, 0x0C, 0x18, 0x30, 0x18, 0x0C, 0x06, 0x00], // '>'
    [0x1E, 0x33, 0x30, 0x18, 0x0C, 0x00, 0x0C, 0x00], // '?'
    [0x3E, 0x63, 0x7B, 0x7B, 0x7B, 0x03, 0x1E, 0x00], // '@'
    [0x0C, 0x1E, 0x33, 0x33, 0x3F, 0x33, 0x33, 0x00], // 'A'
    [0x3F, 0x66, 0x66, 0x3E, 0x66, 0x66, 0x3F, 0x00], // 'B'
    [0x3C, 0x66, 0x03, 0x03, 0x03, 0x66, 0x3C, 0x00], // 'C'
    [0x1F, 0x36, 0x66, 0x66, 0x66, 0x36, 0x1F, 0x00], // 'D'
    [0x7F, 0x46, 0x16, 0x1E, 0x16, 0x46, 0x7F, 0x00], // 'E'
    [0x7F, 0x46, 0x16, 0x1E, 0x16, 0x06, 0x0F, 0x00], // 'F'
    [0x3C, 0x66, 0x03, 0x03, 0x73, 0x66, 0x7C, 0x00], // 'G'
    [0x33, 0x33, 0x33, 0x3F, 0x33, 0x33, 0x33, 0x00], // 'H'
    [0x1E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00], // 'I'
    [0x78, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1E, 0x00], // 'J'
    [0x67, 0x66, 0x36, 0x1E, 0x36, 0x66, 0x67, 0x00], // 'K'
    [0x0F, 0x06, 0x06, 0x06, 0x46, 0x66, 0x7F, 0x00], // 'L'
    [0x63, 0x77, 0x7F, 0x7F, 0x6B, 0x63, 0x63, 0x00], // 'M'
    [0x63, 0x67, 0x6F, 0x7B, 0x73, 0x63, 0x63, 0x00], // 'N'
    [0x1C, 0x36, 0x63, 0x63, 0x63, 0x36, 0x1C, 0x00], // 'O'
    [0x3F, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x0F, 0x00], // 'P'
    [0x1E, 0x33, 0x33, 0x33, 0x3B, 0x1E, 0x38, 0x00], // 'Q'
    [0x3F, 0x66, 0x66, 0x3E, 0x36, 0x66, 0x67, 0x00], // 'R'
    [0x1E, 0x33, 0x07, 0x0E, 0x38, 0x33, 0x1E, 0x00], // 'S'
    [0x3F, 0x2D, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00], // 'T'
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x3F, 0x00], // 'U'
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x1E, 0x0C, 0x00], // 'V'
    [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00], // 'W'
    [0x63, 0x63, 0x36, 0x1C, 0x1C, 0x36, 0x63, 0x00], // 'X'
    [0x33, 0x33, 0x33, 0x1E, 0x0C, 0x0C, 0x1E, 0x00], // 'Y'
    [0x7F, 0x63, 0x31, 0x18, 0x4C, 0x66, 0x7F, 0x00], // 'Z'
    [0x1E, 0x06, 0x06, 0x06, 0x06, 0x06, 0x1E, 0x00], // '['
    [0x03, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00], // '\'
    [0x1E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1E, 0x00], // ']'
    [0x08, 0x1C, 0x36, 0x63, 0x00, 0x00, 0x00, 0x00], // '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], // '_'
    [0x0C, 0x0C, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
    [0x00, 0x00, 0x1E, 0x30, 0x3E, 0x33, 0x6E, 0x00], // 'a'
    [0x07, 0x06, 0x06, 0x3E, 0x66, 0x66, 0x3B, 0x00], // 'b'
    [0x00, 0x00, 0x1E, 0x33, 0x03, 0x33, 0x1E, 0x00], // 'c'
    [0x38, 0x30, 0x30, 0x3E, 0x33, 0x33, 0x6E, 0x00], // 'd'
    [0x00, 0x00, 0x1E, 0x33, 0x3F, 0x03, 0x1E, 0x00], // 'e'
    [0x1C, 0x36, 0x06, 0x0F, 0x06, 0x06, 0x0F, 0x00], // 'f'
    [0x00, 0x00, 0x6E, 0x33, 0x33, 0x3E, 0x30, 0x1F], // 'g'
    [0x07, 0x06, 0x36, 0x6E, 0x66, 0x66, 0x67, 0x00], // 'h'
    [0x0C, 0x00, 0x0E, 0x0C, 0x0C, 0x0C, 0x1E, 0x00], // 'i'
    [0x30, 0x00, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1E], // 'j'
    [0x07, 0x06, 0x66, 0x36, 0x1E, 0x36, 0x67, 0x00], // 'k'
    [0x0E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00], // 'l'
    [0x00, 0x00, 0x33, 0x7F, 0x7F, 0x6B, 0x63, 0x00], // 'm'
    [0x00, 0x00, 0x1F, 0x33, 0x33, 0x33, 0x33, 0x00], // 'n'
    [0x00, 0x00, 0x1E, 0x33, 0x33, 0x33, 0x1E, 0x00], // 'o'
    [0x00, 0x00, 0x3B, 0x66, 0x66, 0x3E, 0x06, 0x0F], // 'p'
    [0x00, 0x00, 0x6E, 0x33, 0x33, 0x3E, 0x30, 0x78], // 'q'
    [0x00, 0x00, 0x3B, 0x6E, 0x66, 0x06, 0x0F, 0x00], // 'r'
    [0x00, 0x00, 0x3E, 0x03, 0x1E, 0x30, 0x1F, 0x00], // 's'
    [0x08, 0x0C, 0x3E, 0x0C, 0x0C, 0x2C, 0x18, 0x00], // 't'
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x6E, 0x00], // 'u'
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x1E, 0x0C, 0x00], // 'v'
    [0x00, 0x00, 0x63, 0x6B, 0x7F, 0x7F, 0x36, 0x00], // 'w'
    [0x00, 0x00, 0x63, 0x36, 0x1C, 0x36, 0x63, 0x00], // 'x'
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x3E, 0x30, 0x1F], // 'y'
    [0x00, 0x00, 0x3F, 0x19, 0x0C, 0x26, 0x3F, 0x00], // 'z'
    [0x38, 0x0C, 0x0C, 0x07, 0x0C, 0x0C, 0x38, 0x00], // '{'
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // '|'
    [0x07, 0x0C, 0x0C, 0x38, 0x0C, 0x0C, 0x07, 0x00], // '}'
    [0x6E, 0x3B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::demo_entries;

    #[test]
    fn paginates_once_respects_line_width_and_renders_valid_rgba() {
        let mut entries = demo_entries();
        // Add a very long line to verify continuation lines never exceed `cols`
        let mut long_entry = entries[0].clone();
        long_entry.message = "X".repeat(400);
        entries.push(long_entry);

        let doc = PrintDocument::build("Journal système — very_long_title_0123456789_abcdef", &entries, 576.0, 756.0);
        assert_eq!(doc.total_pages(), 1);
        for pl in &doc.lines {
            assert!(
                pl.text.chars().count() <= doc.cols,
                "line length {} exceeded cols {}",
                pl.text.chars().count(),
                doc.cols
            );
        }

        let page = doc.render_page(1);
        assert_eq!(
            page.rgba.len(),
            (page.width as usize) * (page.height as usize) * 4
        );
        let dark_pixels = page
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] < 100)
            .count();
        assert!(dark_pixels > 500, "expected rendered glyph pixels");
        assert_eq!(normalize_print_ascii("Journal système — Café"), "Journal systeme - Cafe");
    }

    #[test]
    fn caps_print_pages_at_max_limit_and_handles_landscape() {
        let base = demo_entries().into_iter().next().unwrap();
        let huge: Vec<LogEntry> = (0..5000).map(|_| base.clone()).collect();
        let portrait = PrintDocument::build("Syslog", &huge, 576.0, 756.0);
        let landscape = PrintDocument::build("Syslog", &huge, 756.0, 576.0);
        assert_eq!(portrait.total_pages(), MAX_PRINT_PAGES);
        assert_eq!(landscape.total_pages(), MAX_PRINT_PAGES);
    }
}
