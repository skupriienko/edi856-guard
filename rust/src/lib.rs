//! Zero-dependency Rust core for ASC X12 envelope/segment tokenization,
//! GS1 Modulo-10 SSCC-18/GTIN verification, and HL tree cycle/orphan detection.

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X12Segment {
    pub id: String,
    pub elements: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeTokenResult {
    pub element_separator: char,
    pub component_separator: char,
    pub segment_terminator: char,
    pub segments: Vec<X12Segment>,
}

/// Tokenize an ASC X12 interchange starting with a fixed 106-character ISA header.
pub fn tokenize_x12(input: &str) -> Result<EnvelopeTokenResult, String> {
    let trimmed = input.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if !trimmed.starts_with("ISA") {
        return Err("Missing ISA header".to_string());
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 106 {
        return Err(format!("ISA header shorter than 106 characters ({})", chars.len()));
    }
    let elem_sep = chars[3];
    let comp_sep = chars[104];
    let seg_term = chars[105];

    let mut segments = Vec::new();
    for raw_seg in trimmed.split(seg_term) {
        let cleaned = raw_seg.trim_matches(['\r', '\n']);
        if cleaned.is_empty() {
            continue;
        }
        let mut parts = cleaned.split(elem_sep);
        let id = parts.next().unwrap_or_default().trim().to_string();
        let elements = parts.map(|s| s.to_string()).collect();
        segments.push(X12Segment { id, elements });
    }

    Ok(EnvelopeTokenResult {
        element_separator: elem_sep,
        component_separator: comp_sep,
        segment_terminator: seg_term,
        segments,
    })
}

/// Compute GS1 General Specifications Modulo-10 check digit from payload digits.
pub fn compute_gs1_check_digit(payload: &str) -> Result<u8, String> {
    if payload.is_empty() || !payload.bytes().all(|b| b.is_ascii_digit()) {
        return Err("GS1 payload must contain only ASCII digits".to_string());
    }
    let mut sum: u32 = 0;
    for (idx, b) in payload.bytes().rev().enumerate() {
        let digit = (b - b'0') as u32;
        let weight = if idx % 2 == 0 { 3 } else { 1 };
        sum += digit * weight;
    }
    Ok(((10 - (sum % 10)) % 10) as u8)
}

/// Verify an SSCC-18 (18 digits) or AI(00)+SSCC-18 (20 digits starting with "00") or GTIN-8/12/13/14.
pub fn verify_gs1_code(code: &str) -> bool {
    let normalized = if code.len() == 20 && code.starts_with("00") {
        &code[2..]
    } else {
        code
    };
    if !matches!(normalized.len(), 8 | 12 | 13 | 14 | 18) {
        return false;
    }
    if !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let (payload, check) = normalized.split_at(normalized.len() - 1);
    match compute_gs1_check_digit(payload) {
        Ok(expected) => check.as_bytes()[0] - b'0' == expected,
        Err(_) => false,
    }
}

/// Verify HL tree ordering, parent existence (no orphans), and cycle freedom.
/// Each tuple is `(hl01, hl02, hl03)`.
pub fn verify_hl_tree(nodes: &[(&str, &str, &str)], bsn05: &str) -> Result<(), String> {
    if nodes.is_empty() {
        return Err("Empty HL tree".to_string());
    }
    let mut declared: HashMap<&str, (&str, &str)> = HashMap::new();

    for (idx, &(hl01, hl02, hl03)) in nodes.iter().enumerate() {
        let expected_id = (idx + 1).to_string();
        if hl01 != expected_id {
            return Err(format!("Non-sequential HL01: got {hl01}, expected {expected_id}"));
        }
        if idx == 0 {
            if !hl02.is_empty() || hl03 != "S" {
                return Err("Root HL must have empty HL02 and HL03='S'".to_string());
            }
        } else {
            let Some(&(parent_level, _)) = declared.get(hl02) else {
                return Err(format!("Orphan HL01={hl01} references missing parent HL02={hl02}"));
            };
            let valid = match (bsn05, parent_level, hl03) {
                ("0001", "S", "O")
                | ("0001", "O", "T")
                | ("0001", "O", "P")
                | ("0001", "T", "P")
                | ("0001", "P", "I") => true,
                ("0002", "S", "O") | ("0002", "O", "I") | ("0002", "I", "P") => true,
                _ => false,
            };
            if !valid {
                return Err(format!(
                    "Invalid HL transition for BSN05={bsn05}: {parent_level} -> {hl03}"
                ));
            }
        }
        if declared.insert(hl01, (hl03, hl02)).is_some() {
            return Err(format!("Duplicate HL01={hl01}"));
        }
    }

    for (&node_id, &(_, mut curr_parent)) in &declared {
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(node_id);
        while !curr_parent.is_empty() {
            if !visited.insert(curr_parent) {
                return Err(format!("Cycle detected at HL01={node_id}"));
            }
            curr_parent = match declared.get(curr_parent) {
                Some(&(_, next_p)) => next_p,
                None => break,
            };
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokenize_isa_106_and_segments() {
        let isa = "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~";
        assert_eq!(isa.len(), 106);
        let doc = format!("{isa}\nGS*SH*A*B*20261127*1200*1*X*004010~ST*856*0001~SE*2*0001~GE*1*1~IEA*1*000000001~");
        let parsed = tokenize_x12(&doc).expect("valid x12");
        assert_eq!(parsed.element_separator, '*');
        assert_eq!(parsed.component_separator, '>');
        assert_eq!(parsed.segment_terminator, '~');
        assert_eq!(parsed.segments.len(), 6);
    }

    #[test]
    fn test_gs1_mod10_sscc18_and_gtin() {
        let cd = compute_gs1_check_digit("00614141000000001").expect("digits");
        let sscc18 = format!("00614141000000001{cd}");
        assert!(verify_gs1_code(&sscc18));
        assert!(verify_gs1_code(&format!("00{sscc18}")));
        assert!(!verify_gs1_code("006141410000000010"));
    }

    #[test]
    fn test_hl_tree_valid_and_orphan() {
        let ok = verify_hl_tree(
            &[("1", "", "S"), ("2", "1", "O"), ("3", "2", "P"), ("4", "3", "I")],
            "0001",
        );
        assert!(ok.is_ok());

        let orphan = verify_hl_tree(&[("1", "", "S"), ("2", "99", "O")], "0001");
        assert!(orphan.is_err());

        let bad_0002 = verify_hl_tree(&[("1", "", "S"), ("2", "1", "O"), ("3", "2", "P")], "0002");
        assert!(bad_0002.is_err());
    }
}
