//! Byte encoding for protocol messages. Fixed-size fields are written as
//! is; variable-size ones with a big-endian u32 length. Every message starts
//! with a one-byte type tag, so one kind of message cannot be parsed as
//! another. Decoding returns `None` on any mismatch, including trailing
//! bytes.

pub struct Writer {
    pub out: Vec<u8>,
}

impl Writer {
    pub fn new(tag: u8) -> Writer {
        Writer { out: vec![tag] }
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Writer {
        self.out.extend_from_slice(b);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Writer {
        self.out.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Writer {
        self.out.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn var(&mut self, b: &[u8]) -> &mut Writer {
        self.u32(b.len() as u32);
        self.bytes(b)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// `None` unless `data` starts with `tag`.
    pub fn new(data: &'a [u8], tag: u8) -> Option<Reader<'a>> {
        if data.first() != Some(&tag) {
            return None;
        }
        Some(Reader { data, pos: 1 })
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return None;
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }

    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.array::<4>()?))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.array::<8>()?))
    }

    pub fn var(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    /// A count of items that each take at least `min_item` bytes, refused
    /// if the rest of the input cannot hold them.
    pub fn count(&mut self, min_item: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        if n.checked_mul(min_item)? > self.data.len() - self.pos {
            return None;
        }
        Some(n)
    }

    pub fn end(&self) -> Option<()> {
        if self.pos == self.data.len() { Some(()) } else { None }
    }
}

pub mod tag {
    pub const OT_REQUEST: u8 = 1;
    pub const OT_RESPONSE: u8 = 2;
    pub const OPRF_REQUEST: u8 = 3;
    pub const OPRF_RESPONSE: u8 = 4;
    pub const REGISTRATION_REQUEST: u8 = 5;
    pub const REGISTRATION_RESPONSE: u8 = 6;
    pub const REGISTRATION_RECORD: u8 = 7;
    pub const KE1: u8 = 8;
    pub const KE2: u8 = 9;
    pub const KE3: u8 = 10;
    pub const POOL_REQUEST: u8 = 11;
    pub const POOL_RESPONSE: u8 = 12;
}
