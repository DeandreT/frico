// SPDX-License-Identifier: MIT
//! Minimal fail-closed TOML scanner for `steamos-manager` device profile shadowing checks.

/// Return `Ok(true)` if `text` declares a `steamos-manager` device profile whose
/// `dt.compatible` string equals `"pico,phoenix"`.
///
/// Fails closed (`Err(())`) on forbidden control bytes, unterminated strings, or
/// malformed table/assignment syntax so a crafted file cannot hide a shadow rule.
pub(crate) fn toml_matches_pico_phoenix(text: &str) -> Result<bool, ()> {
    if text
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f)
    {
        return Err(());
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Top,
        Device,
        DeviceDt,
        Other,
    }

    let mut section = Section::Top;
    let bytes = text.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        skip_ws_and_comments(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'[' {
            let is_array = pos + 1 < bytes.len() && bytes[pos + 1] == b'[';
            pos += if is_array { 2 } else { 1 };
            let keys = parse_key_path(bytes, &mut pos)?;
            skip_inline_ws(bytes, &mut pos);
            if is_array {
                if pos + 1 >= bytes.len() || bytes[pos] != b']' || bytes[pos + 1] != b']' {
                    return Err(());
                }
                pos += 2;
            } else {
                if pos >= bytes.len() || bytes[pos] != b']' {
                    return Err(());
                }
                pos += 1;
            }
            skip_to_line_end(bytes, &mut pos)?;
            section = match keys.as_slice() {
                [a] if a == "device" => Section::Device,
                [a, b] if a == "device" && b == "dt" => Section::DeviceDt,
                _ => Section::Other,
            };
            continue;
        }

        let keys = parse_key_path(bytes, &mut pos)?;
        skip_inline_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(());
        }
        pos += 1;
        skip_inline_ws(bytes, &mut pos);

        match (section, keys.as_slice()) {
            (Section::Device, [a, b]) if a == "dt" && b == "compatible" => {
                if parse_string(bytes, &mut pos)? == "pico,phoenix" {
                    return Ok(true);
                }
            }
            (Section::DeviceDt, [a]) if a == "compatible" => {
                if parse_string(bytes, &mut pos)? == "pico,phoenix" {
                    return Ok(true);
                }
            }
            (Section::Top, [a, b, c]) if a == "device" && b == "dt" && c == "compatible" => {
                if parse_string(bytes, &mut pos)? == "pico,phoenix" {
                    return Ok(true);
                }
            }
            (Section::Device, [a]) if a == "dt" && bytes.get(pos) == Some(&b'{') => {
                if inline_dt_matches(bytes, &mut pos)? {
                    return Ok(true);
                }
            }
            (Section::Top, [a, b])
                if a == "device" && b == "dt" && bytes.get(pos) == Some(&b'{') =>
            {
                if inline_dt_matches(bytes, &mut pos)? {
                    return Ok(true);
                }
            }
            (Section::Top, [a]) if a == "device" && bytes.get(pos) == Some(&b'[') => {
                if inline_device_array_matches(bytes, &mut pos)? {
                    return Ok(true);
                }
            }
            _ => skip_value(bytes, &mut pos, 0)?,
        }
        skip_to_line_end(bytes, &mut pos)?;
    }

    Ok(false)
}

fn skip_inline_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn skip_ws_and_comments(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() {
        match bytes[*pos] {
            b' ' | b'\t' | b'\n' | b'\r' => *pos += 1,
            b'#' => {
                while *pos < bytes.len() && bytes[*pos] != b'\n' {
                    *pos += 1;
                }
            }
            _ => break,
        }
    }
}

fn skip_to_line_end(bytes: &[u8], pos: &mut usize) -> Result<(), ()> {
    skip_inline_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b'#') {
        while *pos < bytes.len() && bytes[*pos] != b'\n' {
            *pos += 1;
        }
    }
    if bytes.get(*pos) == Some(&b'\r') {
        *pos += 1;
    }
    if *pos < bytes.len() {
        if bytes[*pos] != b'\n' {
            return Err(());
        }
        *pos += 1;
    }
    Ok(())
}

fn parse_key_path(bytes: &[u8], pos: &mut usize) -> Result<Vec<String>, ()> {
    let mut keys = Vec::new();
    loop {
        skip_inline_ws(bytes, pos);
        let &head = bytes.get(*pos).ok_or(())?;
        let key = match head {
            b'"' | b'\'' => parse_string(bytes, pos)?,
            _ => {
                let start = *pos;
                while *pos < bytes.len()
                    && (bytes[*pos].is_ascii_alphanumeric() || matches!(bytes[*pos], b'_' | b'-'))
                {
                    *pos += 1;
                }
                if *pos == start {
                    return Err(());
                }
                std::str::from_utf8(&bytes[start..*pos])
                    .map_err(|_| ())?
                    .to_owned()
            }
        };
        keys.push(key);
        skip_inline_ws(bytes, pos);
        if bytes.get(*pos) == Some(&b'.') {
            *pos += 1;
            continue;
        }
        break;
    }
    Ok(keys)
}

fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<String, ()> {
    let &quote = bytes.get(*pos).ok_or(())?;
    if quote != b'"' && quote != b'\'' {
        return Err(());
    }
    let multiline = *pos + 2 < bytes.len() && bytes[*pos + 1] == quote && bytes[*pos + 2] == quote;
    *pos += if multiline { 3 } else { 1 };
    if multiline {
        if bytes.get(*pos) == Some(&b'\r') {
            *pos += 1;
        }
        if bytes.get(*pos) == Some(&b'\n') {
            *pos += 1;
        }
    }
    if quote == b'\'' {
        let start = *pos;
        while *pos < bytes.len() {
            if multiline {
                if *pos + 2 < bytes.len() && &bytes[*pos..*pos + 3] == b"'''" {
                    let out = std::str::from_utf8(&bytes[start..*pos])
                        .map_err(|_| ())?
                        .to_owned();
                    *pos += 3;
                    return Ok(out);
                }
            } else if bytes[*pos] == b'\'' {
                let out = std::str::from_utf8(&bytes[start..*pos])
                    .map_err(|_| ())?
                    .to_owned();
                *pos += 1;
                return Ok(out);
            } else if bytes[*pos] == b'\n' {
                return Err(());
            }
            *pos += 1;
        }
        return Err(());
    }
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if multiline {
            if *pos + 2 < bytes.len() && &bytes[*pos..*pos + 3] == b"\"\"\"" {
                *pos += 3;
                return Ok(out);
            }
        } else if b == b'"' {
            *pos += 1;
            return Ok(out);
        } else if b == b'\n' {
            return Err(());
        }
        if b == b'\\' {
            *pos += 1;
            let &esc = bytes.get(*pos).ok_or(())?;
            match esc {
                b'b' => {
                    out.push('\u{0008}');
                    *pos += 1;
                }
                b't' => {
                    out.push('\t');
                    *pos += 1;
                }
                b'n' => {
                    out.push('\n');
                    *pos += 1;
                }
                b'f' => {
                    out.push('\u{000C}');
                    *pos += 1;
                }
                b'r' => {
                    out.push('\r');
                    *pos += 1;
                }
                b'"' => {
                    out.push('"');
                    *pos += 1;
                }
                b'\\' => {
                    out.push('\\');
                    *pos += 1;
                }
                b'u' | b'U' => {
                    let count = if esc == b'u' { 4 } else { 8 };
                    *pos += 1;
                    if *pos + count > bytes.len() {
                        return Err(());
                    }
                    let hex = std::str::from_utf8(&bytes[*pos..*pos + count]).map_err(|_| ())?;
                    let code = u32::from_str_radix(hex, 16).map_err(|_| ())?;
                    out.push(char::from_u32(code).ok_or(())?);
                    *pos += count;
                }
                b' ' | b'\t' | b'\r' | b'\n' if multiline => {
                    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n')
                    {
                        *pos += 1;
                    }
                }
                _ => return Err(()),
            }
            continue;
        }
        let ch = std::str::from_utf8(&bytes[*pos..])
            .map_err(|_| ())?
            .chars()
            .next()
            .ok_or(())?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(())
}

fn inline_dt_matches(bytes: &[u8], pos: &mut usize) -> Result<bool, ()> {
    if bytes.get(*pos) != Some(&b'{') {
        return Err(());
    }
    *pos += 1;
    let mut matched = false;
    loop {
        skip_inline_ws(bytes, pos);
        let &ch = bytes.get(*pos).ok_or(())?;
        if ch == b'}' {
            *pos += 1;
            return Ok(matched);
        }
        let keys = parse_key_path(bytes, pos)?;
        skip_inline_ws(bytes, pos);
        if bytes.get(*pos) != Some(&b'=') {
            return Err(());
        }
        *pos += 1;
        skip_inline_ws(bytes, pos);
        if keys.as_slice() == ["compatible"] {
            if parse_string(bytes, pos)? == "pico,phoenix" {
                matched = true;
            }
        } else {
            skip_value(bytes, pos, 1)?;
        }
        skip_inline_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b'}') => {
                *pos += 1;
                return Ok(matched);
            }
            _ => return Err(()),
        }
    }
}

fn inline_device_entry_matches(bytes: &[u8], pos: &mut usize) -> Result<bool, ()> {
    if bytes.get(*pos) != Some(&b'{') {
        return Err(());
    }
    *pos += 1;
    let mut matched = false;
    loop {
        skip_inline_ws(bytes, pos);
        if bytes.get(*pos) == Some(&b'}') {
            *pos += 1;
            return Ok(matched);
        }
        let keys = parse_key_path(bytes, pos)?;
        skip_inline_ws(bytes, pos);
        if bytes.get(*pos) != Some(&b'=') {
            return Err(());
        }
        *pos += 1;
        skip_inline_ws(bytes, pos);
        match keys.as_slice() {
            [a, b] if a == "dt" && b == "compatible" => {
                if parse_string(bytes, pos)? == "pico,phoenix" {
                    matched = true;
                }
            }
            [a] if a == "dt" && bytes.get(*pos) == Some(&b'{') => {
                if inline_dt_matches(bytes, pos)? {
                    matched = true;
                }
            }
            _ => skip_value(bytes, pos, 1)?,
        }
        skip_inline_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b'}') => {
                *pos += 1;
                return Ok(matched);
            }
            _ => return Err(()),
        }
    }
}

fn inline_device_array_matches(bytes: &[u8], pos: &mut usize) -> Result<bool, ()> {
    if bytes.get(*pos) != Some(&b'[') {
        return Err(());
    }
    *pos += 1;
    let mut matched = false;
    loop {
        skip_ws_and_comments(bytes, pos);
        match bytes.get(*pos) {
            Some(b']') => {
                *pos += 1;
                return Ok(matched);
            }
            Some(b'{') => {
                if inline_device_entry_matches(bytes, pos)? {
                    matched = true;
                }
            }
            Some(_) => skip_value(bytes, pos, 1)?,
            None => return Err(()),
        }
        skip_ws_and_comments(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b']') => {
                *pos += 1;
                return Ok(matched);
            }
            _ => return Err(()),
        }
    }
}

fn skip_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<(), ()> {
    if depth > 32 {
        return Err(());
    }
    let &ch = bytes.get(*pos).ok_or(())?;
    match ch {
        b'"' | b'\'' => {
            let _ = parse_string(bytes, pos)?;
            Ok(())
        }
        b'[' => {
            *pos += 1;
            loop {
                skip_ws_and_comments(bytes, pos);
                match bytes.get(*pos) {
                    Some(b']') => {
                        *pos += 1;
                        return Ok(());
                    }
                    Some(_) => {
                        skip_value(bytes, pos, depth + 1)?;
                        skip_ws_and_comments(bytes, pos);
                        if bytes.get(*pos) == Some(&b',') {
                            *pos += 1;
                        }
                    }
                    None => return Err(()),
                }
            }
        }
        b'{' => {
            *pos += 1;
            loop {
                skip_inline_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(());
                    }
                    Some(_) => {
                        let _ = parse_key_path(bytes, pos)?;
                        skip_inline_ws(bytes, pos);
                        if bytes.get(*pos) != Some(&b'=') {
                            return Err(());
                        }
                        *pos += 1;
                        skip_inline_ws(bytes, pos);
                        skip_value(bytes, pos, depth + 1)?;
                        skip_inline_ws(bytes, pos);
                        if bytes.get(*pos) == Some(&b',') {
                            *pos += 1;
                        }
                    }
                    None => return Err(()),
                }
            }
        }
        _ => {
            let start = *pos;
            while *pos < bytes.len()
                && !matches!(bytes[*pos], b'\n' | b'\r' | b'#' | b',' | b']' | b'}')
            {
                *pos += 1;
            }
            if *pos == start {
                return Err(());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_pico_phoenix_forms_and_ignores_comments() {
        assert_eq!(
            toml_matches_pico_phoenix(
                "# comments mentioning \"pico,phoenix\" do not match\n[[device]]\ndt.compatible = \"valve,deckard\"\n"
            ),
            Ok(false)
        );
        for shadowing in [
            "[[device]]\ndt.compatible = \"pico,phoenix\"\ndevice = \"pico_4\"\n",
            "[[device]]\ndt.compatible = 'pico,phoenix'\n",
            "[[device]]\n[device.dt]\ncompatible = \"pico,phoenix\"\n",
            "[[device]]\ndt = { compatible = \"pico,phoenix\", present = [] }\n",
            "[[device]]\ndt.compatible = \"\\u0070ico,phoenix\"\n",
            "[[device]]\ndt.compatible = \"\"\"\npico,phoenix\"\"\"\n",
            "device.dt.compatible = \"pico,phoenix\"\n",
            "device = [{ dt = { compatible = \"pico,phoenix\" } }]\n",
        ] {
            assert_eq!(
                toml_matches_pico_phoenix(shadowing),
                Ok(true),
                "{shadowing:?}"
            );
        }
        for malformed in [
            "[[device]]\ndt.compatible = \"unterminated",
            "[[device]\ndt.compatible = \"valve,deckard\"\n",
            "[[device]]\ndt.compatible = \"bad\x00byte\"\n",
        ] {
            assert!(
                toml_matches_pico_phoenix(malformed).is_err(),
                "{malformed:?}"
            );
        }
    }
}
