pub fn cost_to_str(cost: i32) -> String {
    if cost == 1 {
        "p2p".to_string()
    } else {
        format!("relay({})", cost)
    }
}

#[cfg(target_os = "windows")]
pub fn utf8_or_gbk_to_string(s: &[u8]) -> String {
    if let Ok(utf8_str) = String::from_utf8(s.to_vec()) {
        utf8_str
    } else {
        // 如果解码失败，则尝试使用GBK解码；非法字节继续回退到 UTF-8 lossy。
        let (gbk_str, _, had_errors) = encoding_rs::GBK.decode(s);
        if had_errors {
            String::from_utf8_lossy(s).to_string()
        } else {
            gbk_str.into_owned()
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::utf8_or_gbk_to_string;

    #[test]
    fn gbk_fallback_decodes_command_output() {
        // “中文”的 GBK 编码，本身不是合法 UTF-8。
        assert_eq!(utf8_or_gbk_to_string(&[0xD6, 0xD0, 0xCE, 0xC4]), "中文");
    }

    #[test]
    fn invalid_bytes_fall_back_to_lossy_utf8() {
        // 0x81 既不是合法 UTF-8，也不是完整 GBK 序列。
        assert!(!utf8_or_gbk_to_string(&[0x81]).is_empty());
    }
}
