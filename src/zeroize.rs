//! Wiping secrets. A write of zeros followed by `black_box` of the buffer,
//! so the compiler cannot drop the writes as dead stores. This is the
//! approach of the `zeroize` crate without its volatile writes, which would
//! need `unsafe` and break the proved build.

pub fn wipe<T: Copy + Default>(buf: &mut [T]) {
    for x in buf.iter_mut() {
        *x = T::default();
    }
    std::hint::black_box(buf);
}

/// A byte array that wipes itself when dropped.
pub struct Secret<const N: usize>(pub [u8; N]);

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl<const N: usize> std::ops::Deref for Secret<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

/// A byte vector that wipes itself when dropped.
pub struct SecretVec(pub Vec<u8>);

impl Drop for SecretVec {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::ops::Deref for SecretVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
