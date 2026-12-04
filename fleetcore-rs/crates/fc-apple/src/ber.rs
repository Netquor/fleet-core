//! BER to DER, for CMS messages that devices stream out with indefinite lengths and segmented OCTET STRINGs.
//!
//! Apple's CMS encoder may write BER; the `cms` crate reads DER only. This rewrites the encoding, not the content:
//! indefinite lengths become definite, a constructed OCTET STRING becomes one primitive string, and lengths are made
//! minimal. It does not sort SET OF members, so signed attributes must already have been written in DER order (they
//! must be, or the device's own signature would not cover the bytes verified here).

const MAX_DEPTH: usize = 32;

/// Rewrites `input` (one BER element) as DER, or `None` when it is not well formed BER.
pub(crate) fn to_der(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let (used, _) = element(input, &mut out, 0)?;
    // Trailing bytes after the one element are not part of a CMS message.
    (used == input.len()).then_some(out)
}

struct Header {
    /// Tag bytes as written.
    tag_end: usize,
    constructed: bool,
    /// `None` for indefinite.
    len: Option<usize>,
    header_len: usize,
}

fn header(b: &[u8]) -> Option<Header> {
    let first = *b.first()?;
    let mut i = 1;
    if first & 0x1f == 0x1f {
        loop {
            let t = *b.get(i)?;
            i += 1;
            if t & 0x80 == 0 {
                break;
            }
            if i > 6 {
                return None;
            }
        }
    }
    let tag_end = i;
    let l = *b.get(i)?;
    i += 1;
    let len = if l < 0x80 {
        Some(usize::from(l))
    } else if l == 0x80 {
        None
    } else {
        let n = usize::from(l & 0x7f);
        if n > 4 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | usize::from(*b.get(i)?);
            i += 1;
        }
        Some(v)
    };
    Some(Header { tag_end, constructed: first & 0x20 != 0, len, header_len: i })
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// Converts the element at the start of `b`; returns the bytes consumed and whether it was the end-of-contents marker.
fn element(b: &[u8], out: &mut Vec<u8>, depth: usize) -> Option<(usize, bool)> {
    if depth > MAX_DEPTH {
        return None;
    }
    if b.starts_with(&[0, 0]) {
        return Some((2, true));
    }
    let h = header(b)?;
    let tag = &b[..h.tag_end];
    let body_start = h.header_len;

    if !h.constructed {
        let len = h.len?;
        let end = body_start.checked_add(len)?;
        let content = b.get(body_start..end)?;
        out.extend_from_slice(tag);
        push_len(out, len);
        out.extend_from_slice(content);
        return Some((end, false));
    }

    // Children, until the length is used up or the end-of-contents marker.
    let mut children = Vec::new();
    let mut pos = body_start;
    let consumed = match h.len {
        Some(len) => {
            let end = body_start.checked_add(len)?;
            let body = b.get(..end)?;
            while pos < end {
                let (n, eoc) = element(&body[pos..], &mut children, depth + 1)?;
                if eoc {
                    return None;
                }
                pos += n;
            }
            end
        }
        None => loop {
            let (n, eoc) = element(b.get(pos..)?, &mut children, depth + 1)?;
            pos += n;
            if eoc {
                break pos;
            }
        },
    };

    if tag == [0x24] {
        // A constructed OCTET STRING is a sequence of OCTET STRING segments: join them into one primitive string.
        let mut joined = Vec::new();
        let mut rest = &children[..];
        while !rest.is_empty() {
            let seg = header(rest)?;
            if seg.constructed || rest[0] != 0x04 {
                return None;
            }
            let len = seg.len?;
            joined.extend_from_slice(rest.get(seg.header_len..seg.header_len + len)?);
            rest = &rest[seg.header_len + len..];
        }
        out.push(0x04);
        push_len(out, joined.len());
        out.extend_from_slice(&joined);
    } else {
        out.extend_from_slice(tag);
        push_len(out, children.len());
        out.extend_from_slice(&children);
    }
    Some((consumed, false))
}

#[cfg(test)]
mod tests {
    use super::to_der;

    #[test]
    fn definite_der_passes_through() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0xaa];
        assert_eq!(to_der(&der).unwrap(), der);
    }

    #[test]
    fn indefinite_lengths_become_definite() {
        let ber = [0x30, 0x80, 0x02, 0x01, 0x05, 0xa0, 0x80, 0x04, 0x01, 0xaa, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(to_der(&ber).unwrap(), [0x30, 0x08, 0x02, 0x01, 0x05, 0xa0, 0x03, 0x04, 0x01, 0xaa]);
    }

    #[test]
    fn segmented_octet_strings_are_joined() {
        let ber = [0x24, 0x80, 0x04, 0x02, 0x01, 0x02, 0x04, 0x01, 0x03, 0x00, 0x00];
        assert_eq!(to_der(&ber).unwrap(), [0x04, 0x03, 0x01, 0x02, 0x03]);
        let definite = [0x24, 0x05, 0x04, 0x01, 0x01, 0x04, 0x00];
        assert_eq!(to_der(&definite).unwrap(), [0x04, 0x01, 0x01]);
    }

    #[test]
    fn non_minimal_lengths_are_made_minimal() {
        assert_eq!(to_der(&[0x04, 0x81, 0x01, 0x07]).unwrap(), [0x04, 0x01, 0x07]);
    }

    #[test]
    fn malformed_input_is_refused() {
        assert!(to_der(&[]).is_none());
        assert!(to_der(&[0x30, 0x05, 0x02]).is_none());
        assert!(to_der(&[0x30, 0x80, 0x02, 0x01, 0x05]).is_none(), "no end-of-contents");
        assert!(to_der(&[0x04, 0x01, 0x00, 0xff]).is_none(), "trailing bytes");
        let mut deep = [0x30, 0x80].repeat(100);
        deep.extend([0, 0].repeat(100));
        assert!(to_der(&deep).is_none(), "depth is bounded");
    }

    #[test]
    fn long_form_lengths_round_trip() {
        let mut ber = vec![0x04, 0x82, 0x01, 0x00];
        ber.extend(vec![7u8; 256]);
        assert_eq!(to_der(&ber).unwrap(), ber);
    }
}
