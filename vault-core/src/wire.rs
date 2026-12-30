use crate::error::{CoreError, Result};

pub const MSG_FAILURE: u8 = 5;
pub const MSG_SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const ADD_IDENTITY: u8 = 17;
pub const REMOVE_IDENTITY: u8 = 18;

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(CoreError::Wire("short read u32".into()));
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn string(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if self.pos + len > self.buf.len() {
            return Err(CoreError::Wire("short read string".into()));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    /// Read an mpint field (same framing as string; value semantics handled by caller).
    pub fn mpint(&mut self) -> Result<&'a [u8]> {
        self.string()
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

pub fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn push_string(out: &mut Vec<u8>, s: &[u8]) {
    push_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}

/// Push an SSH mpint: minimal big-endian, with a leading 0x00 when the
/// high bit of the first byte is set (or the value is empty).
pub fn push_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut v = bytes;
    while v.len() > 1 && v[0] == 0 {
        v = &v[1..];
    }
    let pad = v.is_empty() || v[0] & 0x80 != 0;
    push_u32(out, (v.len() + usize::from(pad)) as u32);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(v);
}

#[derive(Debug)]
pub struct SignRequest {
    pub blob: Vec<u8>,
    pub data: Vec<u8>,
    pub flags: u32,
}

pub fn parse_sign_request(payload: &[u8]) -> Result<SignRequest> {
    let mut r = Reader::new(payload);
    let blob = r.string()?.to_vec();
    let data = r.string()?.to_vec();
    let flags = if r.is_empty() { 0 } else { r.u32()? };
    Ok(SignRequest { blob, data, flags })
}

pub fn encode_identities_answer(keys: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut out = vec![IDENTITIES_ANSWER];
    push_u32(&mut out, keys.len() as u32);
    for (blob, comment) in keys {
        push_string(&mut out, blob);
        push_string(&mut out, comment.as_bytes());
    }
    out
}

/// Encode a signature blob: string <algo> + string <raw signature>.
/// ECDSA signatures (r/s as mpints) are built by the key layer instead.
pub fn encode_sig_blob(algo: &str, sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + algo.len() + 4 + sig.len());
    push_string(&mut out, algo.as_bytes());
    push_string(&mut out, sig);
    out
}

pub fn encode_sign_response(sig_blob: &[u8]) -> Vec<u8> {
    let mut out = vec![SIGN_RESPONSE];
    push_string(&mut out, sig_blob);
    out
}

pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    push_u32(&mut out, payload.len() as u32);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_string_roundtrip() {
        let mut buf = Vec::new();
        push_string(&mut buf, b"ssh-ed25519");
        push_string(&mut buf, b"keybytes");
        let mut r = Reader::new(&buf);
        assert_eq!(r.string().unwrap(), b"ssh-ed25519");
        assert_eq!(r.string().unwrap(), b"keybytes");
        assert!(r.is_empty());
    }

    #[test]
    fn sign_request_roundtrip() {
        let mut payload = Vec::new();
        push_string(&mut payload, b"blob");
        push_string(&mut payload, b"data");
        push_u32(&mut payload, 2);
        let req = parse_sign_request(&payload).unwrap();
        assert_eq!(req.blob, b"blob");
        assert_eq!(req.data, b"data");
        assert_eq!(req.flags, 2);
    }

    #[test]
    fn identities_answer_shape() {
        let ans = encode_identities_answer(&[(vec![1, 2], "c".into()), (vec![3], String::new())]);
        assert_eq!(ans[0], IDENTITIES_ANSWER);
        let mut r = Reader::new(&ans[1..]);
        assert_eq!(r.u32().unwrap(), 2);
        assert_eq!(r.string().unwrap(), &[1, 2]);
        assert_eq!(r.string().unwrap(), b"c");
        assert_eq!(r.string().unwrap(), &[3]);
    }

    #[test]
    fn push_mpint_shapes() {
        let mut buf = Vec::new();
        push_mpint(&mut buf, &[0x01, 0x00, 0x01]);
        push_mpint(&mut buf, &[0x80, 0x01]);
        push_mpint(&mut buf, &[]);
        let mut r = Reader::new(&buf);
        assert_eq!(r.mpint().unwrap(), &[0x01, 0x00, 0x01]);
        assert_eq!(r.mpint().unwrap(), &[0x00, 0x80, 0x01]);
        assert_eq!(r.mpint().unwrap(), &[0x00]);
    }

    #[test]
    fn framing_roundtrip() {
        let f = frame(&[11, 0, 0, 0, 0]);
        assert_eq!(f.len(), 9);
        assert_eq!(u32::from_be_bytes(f[0..4].try_into().unwrap()), 5);
    }
}
