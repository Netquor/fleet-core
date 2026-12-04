//! BER to DER, for the CMS messages devices and OpenSSL send.
//!
//! `der` only reads DER. Real senders use indefinite lengths (OpenSSL with `-stream`) and chunked OCTET STRINGs
//! (constructed `0x24`, and the implicit `[0]` of an EncryptedContentInfo). This rewrites a message into DER before
//! it is parsed: definite minimal lengths, chunked strings joined. Nothing else changes, so a message that was DER
//! already comes out byte for byte the same.

const MAX_DEPTH: usize = 32;

enum Node {
    Prim { id: Vec<u8>, data: Vec<u8> },
    Cons { id: Vec<u8>, kids: Vec<Node> },
}

fn read_id(input: &[u8]) -> Result<(Vec<u8>, &[u8]), String> {
    let first = *input.first().ok_or("truncated tag")?;
    let mut n = 1;
    if first & 0x1f == 0x1f {
        loop {
            let b = *input.get(n).ok_or("truncated tag")?;
            n += 1;
            if b & 0x80 == 0 {
                break;
            }
            if n > 6 {
                return Err("tag too long".into());
            }
        }
    }
    Ok((input[..n].to_vec(), &input[n..]))
}

/// `None` is the indefinite length.
fn read_len(input: &[u8]) -> Result<(Option<usize>, &[u8]), String> {
    let b = *input.first().ok_or("truncated length")?;
    let rest = &input[1..];
    if b < 0x80 {
        return Ok((Some(b as usize), rest));
    }
    if b == 0x80 {
        return Ok((None, rest));
    }
    let n = (b & 0x7f) as usize;
    if n > 4 || rest.len() < n {
        return Err("bad length".into());
    }
    let len = rest[..n].iter().fold(0usize, |a, x| (a << 8) | *x as usize);
    Ok((Some(len), &rest[n..]))
}

fn parse_node(input: &[u8], depth: usize) -> Result<(Node, &[u8]), String> {
    if depth > MAX_DEPTH {
        return Err("nested too deeply".into());
    }
    let (id, rest) = read_id(input)?;
    let constructed = id[0] & 0x20 != 0;
    let (len, rest) = read_len(rest)?;
    match len {
        Some(n) => {
            if rest.len() < n {
                return Err("truncated content".into());
            }
            let (body, tail) = rest.split_at(n);
            if constructed {
                Ok((Node::Cons { id, kids: parse_all(body, depth + 1)? }, tail))
            } else {
                Ok((Node::Prim { id, data: body.to_vec() }, tail))
            }
        }
        None => {
            if !constructed {
                return Err("indefinite length on a primitive".into());
            }
            let mut rest = rest;
            let mut kids = Vec::new();
            loop {
                if rest.starts_with(&[0, 0]) {
                    rest = &rest[2..];
                    break;
                }
                if rest.is_empty() {
                    return Err("missing end of contents".into());
                }
                let (kid, r) = parse_node(rest, depth + 1)?;
                kids.push(kid);
                rest = r;
            }
            Ok((Node::Cons { id, kids }, rest))
        }
    }
}

fn parse_all(mut body: &[u8], depth: usize) -> Result<Vec<Node>, String> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (n, r) = parse_node(body, depth)?;
        out.push(n);
        body = r;
    }
    Ok(out)
}

fn is_octets(n: &Node) -> bool {
    matches!(n, Node::Prim { id, .. } if id == &[0x04])
}

fn collect(n: &Node, out: &mut Vec<u8>) {
    match n {
        Node::Prim { data, .. } => out.extend_from_slice(data),
        Node::Cons { kids, .. } => kids.iter().for_each(|k| collect(k, out)),
    }
}

/// Joins chunked strings, bottom up.
fn fix(node: Node) -> Node {
    match node {
        Node::Prim { .. } => node,
        Node::Cons { id, kids } => {
            let mut kids: Vec<Node> = kids.into_iter().map(fix).collect();
            if id == [0x24] {
                let mut data = Vec::new();
                kids.iter().for_each(|k| collect(k, &mut data));
                return Node::Prim { id: vec![0x04], data };
            }
            // EncryptedContentInfo ::= SEQUENCE { OID, AlgorithmIdentifier, [0] IMPLICIT OCTET STRING }: a sender
            // that streams writes the [0] as chunks.
            if id == [0x30] && kids.len() == 3 {
                let shape = matches!(&kids[0], Node::Prim { id, .. } if id == &[0x06])
                    && matches!(&kids[1], Node::Cons { id, .. } if id == &[0x30])
                    && matches!(&kids[2], Node::Cons { id, kids } if id == &[0xA0] && !kids.is_empty() && kids.iter().all(is_octets));
                if shape {
                    let mut data = Vec::new();
                    collect(&kids[2], &mut data);
                    kids[2] = Node::Prim { id: vec![0x80], data };
                }
            }
            Node::Cons { id, kids }
        }
    }
}

fn write_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn encode(node: &Node, out: &mut Vec<u8>) {
    match node {
        Node::Prim { id, data } => {
            out.extend_from_slice(id);
            write_len(out, data.len());
            out.extend_from_slice(data);
        }
        Node::Cons { id, kids } => {
            let mut body = Vec::new();
            kids.iter().for_each(|k| encode(k, &mut body));
            out.extend_from_slice(id);
            write_len(out, body.len());
            out.extend_from_slice(&body);
        }
    }
}

/// Rewrites one BER element as DER.
pub(crate) fn to_der(input: &[u8]) -> Result<Vec<u8>, String> {
    let (node, rest) = parse_node(input, 0)?;
    if !rest.is_empty() {
        return Err("trailing data after the message".into());
    }
    let mut out = Vec::with_capacity(input.len());
    encode(&fix(node), &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_passes_through_unchanged() {
        let der = [0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x04, 0x03, 1, 2, 3];
        assert_eq!(to_der(&der).unwrap(), der);
    }

    #[test]
    fn indefinite_lengths_and_chunked_octets_are_flattened() {
        // SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { 04 01 aa, 04 01 bb } }
        let ber = [0x30, 0x80, 0x24, 0x80, 0x04, 0x01, 0xaa, 0x04, 0x01, 0xbb, 0, 0, 0, 0];
        assert_eq!(to_der(&ber).unwrap(), [0x30, 0x04, 0x04, 0x02, 0xaa, 0xbb]);
    }

    #[test]
    fn encrypted_content_chunks_become_primitive() {
        let ber = [
            0x30, 0x80, 0x06, 0x01, 0x2a, 0x30, 0x00, 0xA0, 0x80, 0x04, 0x01, 1, 0x04, 0x01, 2, 0, 0, 0, 0,
        ];
        assert_eq!(to_der(&ber).unwrap(), [0x30, 0x09, 0x06, 0x01, 0x2a, 0x30, 0x00, 0x80, 0x02, 1, 2]);
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(to_der(&[0x30, 0x80, 0x04]).is_err());
        assert!(to_der(&[0x30, 0x05, 0x00]).is_err());
        assert!(to_der(&[]).is_err());
        assert!(to_der(&[0x04, 0x80]).is_err());
    }
}
