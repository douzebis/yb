// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! A file's content in a mount's memory (spec 0062 S6): locked against
//! swapping (best effort: `mlock` may be refused over the user's limit),
//! zeroized when dropped, and when it grows into a new allocation (the old
//! one is zeroized before it is freed, which a `Vec` doesn't do).

use zeroize::Zeroize;

pub struct SecretBuf {
    buf: Vec<u8>,
}

fn lock(v: &Vec<u8>) {
    if v.capacity() > 0 {
        // SAFETY: the pointer and capacity describe the vector's own
        // allocation; mlock failing only leaves it unlocked.
        unsafe { libc::mlock(v.as_ptr().cast(), v.capacity()) };
    }
}

fn unlock(v: &Vec<u8>) {
    if v.capacity() > 0 {
        // SAFETY: as in `lock`.
        unsafe { libc::munlock(v.as_ptr().cast(), v.capacity()) };
    }
}

impl SecretBuf {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Take `data` over (zeroizing it as it moves into a locked buffer).
    pub fn from_vec(mut data: Vec<u8>) -> Self {
        let mut s = Self::new();
        s.reserve(data.len());
        s.buf.extend_from_slice(&data);
        data.zeroize();
        s
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Room for `len` bytes in all, in a locked allocation.
    fn reserve(&mut self, len: usize) {
        if len <= self.buf.capacity() {
            return;
        }
        let mut grown: Vec<u8> = Vec::with_capacity(len.next_power_of_two().max(4096));
        lock(&grown);
        grown.extend_from_slice(&self.buf);
        let mut old = std::mem::replace(&mut self.buf, grown);
        old.zeroize();
        unlock(&old);
    }

    /// Write `data` at `offset`, zero-filling any gap; returns the length
    /// written.
    pub fn write_at(&mut self, offset: usize, data: &[u8]) -> usize {
        let end = offset + data.len();
        self.reserve(end);
        if self.buf.len() < offset {
            self.buf.resize(offset, 0);
        }
        let overlap = self.buf.len().min(end) - offset;
        self.buf[offset..offset + overlap].copy_from_slice(&data[..overlap]);
        self.buf.extend_from_slice(&data[overlap..]);
        data.len()
    }

    /// Cut or zero-extend to `len` bytes.
    pub fn set_len(&mut self, len: usize) {
        if len < self.buf.len() {
            self.buf[len..].zeroize();
            self.buf.truncate(len);
        } else {
            self.reserve(len);
            self.buf.resize(len, 0);
        }
    }
}

impl Default for SecretBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.buf.zeroize();
        unlock(&self.buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_extend_overwrite_and_zero_fill() {
        let mut b = SecretBuf::from_vec(b"hello".to_vec());
        assert_eq!(b.write_at(5, b" world"), 6);
        assert_eq!(b.as_slice(), b"hello world");
        b.write_at(0, b"J");
        assert_eq!(b.as_slice(), b"Jello world");
        b.write_at(13, b"!");
        assert_eq!(b.as_slice(), b"Jello world\0\0!");
        b.set_len(5);
        assert_eq!(b.as_slice(), b"Jello");
        b.set_len(7);
        assert_eq!(b.as_slice(), b"Jello\0\0");
    }
}
