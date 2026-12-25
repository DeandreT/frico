// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Deterministic nonmusical stereo markers, independent SHA-256, and contiguous window checks.

pub(crate) const FRAME_RATE: u32 = 48_000;
pub(crate) const CHANNELS: u32 = 2;
pub(crate) const MIN_TARGET_FRAMES: usize = 4096;
pub(crate) const MAX_TARGET_FRAMES: usize = 65_536;
pub(crate) const DEFAULT_TARGET_FRAMES: usize = MIN_TARGET_FRAMES;
pub(crate) const SEQUENCE_PERIOD: u32 = 1 << 20; // 1,048,576 unique frames (~21.8s at 48 kHz)
pub(crate) const DEFAULT_MAX_PRIMING_FRAMES: usize = 32_768;
pub(crate) const DEFAULT_MAX_START_FRAME: u32 = 131_072;

pub(crate) fn validate_target_frames(target_frames: usize) -> Result<usize, &'static str> {
    if (MIN_TARGET_FRAMES..=MAX_TARGET_FRAMES).contains(&target_frames) {
        Ok(target_frames)
    } else {
        Err("target_frames_out_of_range")
    }
}

const MASK20: u32 = SEQUENCE_PERIOD - 1;
const MUL1: u32 = 0x9E37B;
const INV1: u32 = 0xA83B3;
const MUL2: u32 = 0x6D2B7;
const INV2: u32 = 0x0AB07;
const LEFT_SALT: u32 = 0x3A5C1;
const RIGHT_SALT: u32 = 0xC5A3E;

// Exact IEEE-754 dyadic scale 2^-23. Integer payloads in [2^20, 3*2^20) occupy
// <= 22 mantissa bits (< 24), so f32 conversion and PipeWire F32LE <-> F32P graph
// transport at unity gain are strictly bit-exact with disjoint L/R ranges:
//   FL in [+0.125, +0.25)   (positive)
//   FR in (-0.375, -0.25]   (negative, strictly larger magnitude than FL)
const LEFT_BASE: u32 = 0x0010_0000;
const RIGHT_BASE: u32 = 0x0020_0000;
const SCALE_TO_F32: f32 = 1.0 / 8_388_608.0; // 2^-23
const SCALE_FROM_F32: f32 = 8_388_608.0; // 2^23

#[inline]
fn permute20(index: u32, salt: u32) -> u32 {
    let mut x = (index & MASK20) ^ (salt & MASK20);
    x = x.wrapping_mul(MUL1) & MASK20;
    x ^= x >> 10;
    x = x.wrapping_mul(MUL2) & MASK20;
    x ^= x >> 10;
    x
}

#[inline]
fn invert20(code: u32, salt: u32) -> u32 {
    let mut x = code & MASK20;
    x ^= x >> 10;
    x = x.wrapping_mul(INV2) & MASK20;
    x ^= x >> 10;
    x = x.wrapping_mul(INV1) & MASK20;
    (x ^ (salt & MASK20)) & MASK20
}

#[inline]
pub(crate) fn left_sample(frame: u32) -> f32 {
    let payload = LEFT_BASE + permute20(frame, LEFT_SALT);
    (payload as f32) * SCALE_TO_F32
}

#[inline]
pub(crate) fn right_sample(frame: u32) -> f32 {
    let payload = RIGHT_BASE + permute20(frame, RIGHT_SALT);
    -((payload as f32) * SCALE_TO_F32)
}

#[inline]
pub(crate) fn decode_left(sample: f32) -> Option<u32> {
    if !sample.is_finite() || sample <= 0.0 {
        return None;
    }
    let scaled = sample * SCALE_FROM_F32;
    let payload = scaled as u32;
    if !(LEFT_BASE..LEFT_BASE + SEQUENCE_PERIOD).contains(&payload) {
        return None;
    }
    let frame = invert20(payload - LEFT_BASE, LEFT_SALT);
    (left_sample(frame).to_bits() == sample.to_bits()).then_some(frame)
}

#[inline]
pub(crate) fn decode_right(sample: f32) -> Option<u32> {
    if !sample.is_finite() || sample >= 0.0 {
        return None;
    }
    let scaled = (-sample) * SCALE_FROM_F32;
    let payload = scaled as u32;
    if !(RIGHT_BASE..RIGHT_BASE + SEQUENCE_PERIOD).contains(&payload) {
        return None;
    }
    let frame = invert20(payload - RIGHT_BASE, RIGHT_SALT);
    (right_sample(frame).to_bits() == sample.to_bits()).then_some(frame)
}

/// Self-contained FIPS 180-4 SHA-256 for independent sample-stream digests.
#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        let mut out = String::with_capacity(64);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for word in self.state {
            for byte in word.to_be_bytes() {
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
        out
    }
}

pub(crate) fn expected_window_digests(start_frame: u32, count: usize) -> (String, String) {
    let mut lh = Sha256::new();
    let mut rh = Sha256::new();
    for offset in 0..count {
        let idx = start_frame.wrapping_add(offset as u32);
        lh.update(&left_sample(idx).to_le_bytes());
        rh.update(&right_sample(idx).to_le_bytes());
    }
    (lh.finalize_hex(), rh.finalize_hex())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyFailure {
    ChannelSwap,
    DuplicatedChannel,
    MissingRightChannel,
    MissingLeftChannel,
    NoInput,
    PrimingIncomplete,
    PrimingLimit,
    PostLockSilence,
    StaleOrRepeatedFrame,
    ReversedFrame,
    DroppedFrame,
    ChannelSkew,
    StartOutOfRange,
    SampleMismatch,
}

impl VerifyFailure {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::ChannelSwap => "channel_swap",
            Self::DuplicatedChannel => "duplicated_channel",
            Self::MissingRightChannel => "missing_right_channel",
            Self::MissingLeftChannel => "missing_left_channel",
            Self::NoInput => "no_input",
            Self::PrimingIncomplete => "priming_incomplete",
            Self::PrimingLimit => "priming_limit",
            Self::PostLockSilence => "post_lock_silence",
            Self::StaleOrRepeatedFrame => "stale_or_repeated_frame",
            Self::ReversedFrame => "reversed_frame",
            Self::DroppedFrame => "dropped_frame",
            Self::ChannelSkew => "channel_skew",
            Self::StartOutOfRange => "start_out_of_range",
            Self::SampleMismatch => "sample_mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowReceipt {
    pub(crate) start_frame: u32,
    pub(crate) verified_frames: usize,
    pub(crate) priming_frames: usize,
    pub(crate) left_samples: usize,
    pub(crate) right_samples: usize,
    pub(crate) left_sha256: String,
    pub(crate) right_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifierOutcome {
    Pending,
    Verified(WindowReceipt),
    Rejected(VerifyFailure),
}

enum State {
    Seeking {
        priming_frames: usize,
        saw_left_only: bool,
        saw_right_only: bool,
    },
    Locked {
        start_frame: u32,
        priming_frames: usize,
        expected_next: u32,
        verified: usize,
        left_hasher: Sha256,
        right_hasher: Sha256,
    },
    Done(Result<WindowReceipt, VerifyFailure>),
}

pub(crate) struct StereoWindowVerifier {
    target_frames: usize,
    max_priming_frames: usize,
    max_start_frame: u32,
    state: State,
}

impl StereoWindowVerifier {
    pub(crate) fn try_new(
        target_frames: usize,
        max_priming_frames: usize,
        max_start_frame: u32,
    ) -> Result<Self, &'static str> {
        let target_frames = validate_target_frames(target_frames)?;
        Ok(Self {
            target_frames,
            max_priming_frames,
            max_start_frame,
            state: State::Seeking {
                priming_frames: 0,
                saw_left_only: false,
                saw_right_only: false,
            },
        })
    }

    pub(crate) fn outcome(&self) -> VerifierOutcome {
        match &self.state {
            State::Done(Ok(receipt)) => VerifierOutcome::Verified(receipt.clone()),
            State::Done(Err(err)) => VerifierOutcome::Rejected(*err),
            _ => VerifierOutcome::Pending,
        }
    }

    /// Classify a rejected finish (e.g., stream timeout before reaching target_frames).
    pub(crate) fn finalize_timeout(&self) -> VerifyFailure {
        match &self.state {
            State::Done(Err(err)) => *err,
            State::Seeking {
                priming_frames: 0, ..
            } => VerifyFailure::NoInput,
            State::Seeking {
                saw_left_only,
                saw_right_only,
                ..
            } => {
                if *saw_left_only && !*saw_right_only {
                    VerifyFailure::MissingRightChannel
                } else if *saw_right_only && !*saw_left_only {
                    VerifyFailure::MissingLeftChannel
                } else {
                    VerifyFailure::PrimingIncomplete
                }
            }
            State::Locked { .. } => VerifyFailure::DroppedFrame,
            State::Done(Ok(_)) => VerifyFailure::SampleMismatch,
        }
    }

    pub(crate) fn push_interleaved(&mut self, samples: &[f32]) -> VerifierOutcome {
        if samples.len() % 2 != 0 {
            self.state = State::Done(Err(VerifyFailure::SampleMismatch));
            return self.outcome();
        }
        for pair in samples.chunks_exact(2) {
            self.push_frame(pair[0], pair[1]);
            if matches!(self.state, State::Done(_)) {
                break;
            }
        }
        self.outcome()
    }

    fn classify_channel_defect(fl: f32, fr: f32) -> Option<VerifyFailure> {
        let fl_is_left = decode_left(fl);
        let fl_is_right = decode_right(fl);
        let fr_is_left = decode_left(fr);
        let fr_is_right = decode_right(fr);
        if fl_is_right.is_some() && fr_is_left.is_some() {
            return Some(VerifyFailure::ChannelSwap);
        }
        if (fl_is_left.is_some() && fr_is_left.is_some())
            || (fl_is_right.is_some() && fr_is_right.is_some())
        {
            return Some(VerifyFailure::DuplicatedChannel);
        }
        if fl_is_right.is_some() && fr == 0.0 || fr_is_left.is_some() && fl == 0.0 {
            return Some(VerifyFailure::ChannelSwap);
        }
        None
    }

    fn push_frame(&mut self, fl: f32, fr: f32) {
        if matches!(self.state, State::Done(_)) {
            return;
        }
        match &mut self.state {
            State::Seeking {
                priming_frames,
                saw_left_only,
                saw_right_only,
            } => {
                if let Some(defect) = Self::classify_channel_defect(fl, fr) {
                    self.state = State::Done(Err(defect));
                    return;
                }
                let dl = decode_left(fl);
                let dr = decode_right(fr);
                match (dl, dr) {
                    (Some(nl), Some(nr)) => {
                        if nl != nr {
                            self.state = State::Done(Err(VerifyFailure::ChannelSkew));
                            return;
                        }
                        if nl > self.max_start_frame {
                            self.state = State::Done(Err(VerifyFailure::StartOutOfRange));
                            return;
                        }
                        let mut lh = Sha256::new();
                        let mut rh = Sha256::new();
                        lh.update(&fl.to_le_bytes());
                        rh.update(&fr.to_le_bytes());
                        let priming = *priming_frames;
                        self.state = State::Locked {
                            start_frame: nl,
                            priming_frames: priming,
                            expected_next: nl + 1,
                            verified: 1,
                            left_hasher: lh,
                            right_hasher: rh,
                        };
                    }
                    (Some(_), None) if fr == 0.0 => {
                        *saw_left_only = true;
                        *priming_frames += 1;
                        if *priming_frames > self.max_priming_frames {
                            self.state = State::Done(Err(VerifyFailure::MissingRightChannel));
                        }
                    }
                    (None, Some(_)) if fl == 0.0 => {
                        *saw_right_only = true;
                        *priming_frames += 1;
                        if *priming_frames > self.max_priming_frames {
                            self.state = State::Done(Err(VerifyFailure::MissingLeftChannel));
                        }
                    }
                    (None, None) if fl == 0.0 && fr == 0.0 => {
                        *priming_frames += 1;
                        if *priming_frames > self.max_priming_frames {
                            let err = if *saw_left_only && !*saw_right_only {
                                VerifyFailure::MissingRightChannel
                            } else if *saw_right_only && !*saw_left_only {
                                VerifyFailure::MissingLeftChannel
                            } else {
                                VerifyFailure::PrimingLimit
                            };
                            self.state = State::Done(Err(err));
                        }
                    }
                    _ => {
                        self.state = State::Done(Err(VerifyFailure::SampleMismatch));
                    }
                }
            }
            State::Locked {
                start_frame,
                priming_frames,
                expected_next,
                verified,
                left_hasher,
                right_hasher,
            } => {
                let want_l = left_sample(*expected_next);
                let want_r = right_sample(*expected_next);
                if fl.to_bits() == want_l.to_bits() && fr.to_bits() == want_r.to_bits() {
                    left_hasher.update(&fl.to_le_bytes());
                    right_hasher.update(&fr.to_le_bytes());
                    *expected_next += 1;
                    *verified += 1;
                    if *verified >= self.target_frames {
                        let receipt = WindowReceipt {
                            start_frame: *start_frame,
                            verified_frames: *verified,
                            priming_frames: *priming_frames,
                            left_samples: *verified,
                            right_samples: *verified,
                            left_sha256: left_hasher.clone().finalize_hex(),
                            right_sha256: right_hasher.clone().finalize_hex(),
                        };
                        self.state = State::Done(Ok(receipt));
                    }
                    return;
                }
                let err = if let Some(defect) = Self::classify_channel_defect(fl, fr) {
                    defect
                } else if fl == 0.0 && fr == 0.0 {
                    VerifyFailure::PostLockSilence
                } else if decode_left(fl).is_some() && fr == 0.0 {
                    VerifyFailure::MissingRightChannel
                } else if decode_right(fr).is_some() && fl == 0.0 {
                    VerifyFailure::MissingLeftChannel
                } else if let (Some(nl), Some(nr)) = (decode_left(fl), decode_right(fr)) {
                    if nl != nr {
                        VerifyFailure::ChannelSkew
                    } else if nl + 2 == *expected_next {
                        VerifyFailure::ReversedFrame
                    } else if nl < *expected_next {
                        VerifyFailure::StaleOrRepeatedFrame
                    } else {
                        VerifyFailure::DroppedFrame
                    }
                } else {
                    VerifyFailure::SampleMismatch
                };
                self.state = State::Done(Err(err));
            }
            State::Done(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_stereo(start: u32, count: usize) -> Vec<f32> {
        let mut out = Vec::with_capacity(count * 2);
        for offset in 0..count {
            let idx = start + offset as u32;
            out.push(left_sample(idx));
            out.push(right_sample(idx));
        }
        out
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            Sha256::new().finalize_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut multi = Sha256::new();
        multi.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            multi.finalize_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sequence_is_bijective_over_full_20bit_period_and_channels_are_disjoint() {
        for n in 0..SEQUENCE_PERIOD {
            let l = left_sample(n);
            let r = right_sample(n);
            assert_eq!(decode_left(l), Some(n));
            assert_eq!(decode_right(r), Some(n));
            assert_eq!(decode_right(l), None);
            assert_eq!(decode_left(r), None);
        }
    }

    #[test]
    fn accepts_contiguous_4096_frame_window_with_independent_digests() {
        let mut verifier = StereoWindowVerifier::try_new(4096, 8192, 65_536).expect("valid");
        // Simulate 1024 priming silence + 1024 single-channel link stagger before full lock.
        let mut buf = vec![0.0f32; 1024 * 2];
        for n in 0..1024u32 {
            buf.push(left_sample(n));
            buf.push(0.0);
        }
        buf.extend_from_slice(&generate_stereo(1024, 4096));
        let outcome = verifier.push_interleaved(&buf);
        let VerifierOutcome::Verified(receipt) = outcome else {
            panic!("expected Verified, got {outcome:?}");
        };
        assert_eq!(receipt.start_frame, 1024);
        assert_eq!(receipt.verified_frames, 4096);
        assert_eq!(receipt.priming_frames, 2048);
        assert_eq!(receipt.left_samples, 4096);
        assert_eq!(receipt.right_samples, 4096);
        let (exp_l, exp_r) = expected_window_digests(1024, 4096);
        assert_eq!(receipt.left_sha256, exp_l);
        assert_eq!(receipt.right_sha256, exp_r);
        assert_ne!(receipt.left_sha256, receipt.right_sha256);
    }

    #[test]
    fn rejects_silence_swap_missing_aliasing_stale_replay_drop_reversal_and_wrong_sample() {
        // 1. Silence
        let mut v = StereoWindowVerifier::try_new(4096, 128, 65_536).expect("valid");
        assert_eq!(
            v.push_interleaved(&vec![0.0; 130 * 2]),
            VerifierOutcome::Rejected(VerifyFailure::PrimingLimit)
        );

        // 2. Swapped channels
        let mut v = StereoWindowVerifier::try_new(4096, 128, 65_536).expect("valid");
        let swapped = vec![right_sample(0), left_sample(0)];
        assert_eq!(
            v.push_interleaved(&swapped),
            VerifierOutcome::Rejected(VerifyFailure::ChannelSwap)
        );

        // 3. Missing right channel (priming exhausted)
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let mut missing_r = Vec::new();
        for n in 0..70u32 {
            missing_r.push(left_sample(n));
            missing_r.push(0.0);
        }
        assert_eq!(
            v.push_interleaved(&missing_r),
            VerifierOutcome::Rejected(VerifyFailure::MissingRightChannel)
        );

        // 4. Missing left channel
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let mut missing_l = Vec::new();
        for n in 0..70u32 {
            missing_l.push(0.0);
            missing_l.push(right_sample(n));
        }
        assert_eq!(
            v.push_interleaved(&missing_l),
            VerifierOutcome::Rejected(VerifyFailure::MissingLeftChannel)
        );

        // 5. Duplicated / aliased channel (FL copied onto FR)
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        assert_eq!(
            v.push_interleaved(&[left_sample(0), left_sample(0)]),
            VerifierOutcome::Rejected(VerifyFailure::DuplicatedChannel)
        );

        // 6. Mono downmix aliasing ((L+R)/2)
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let mix = 0.5 * (left_sample(0) + right_sample(0));
        assert_eq!(
            v.push_interleaved(&[mix, mix]),
            VerifierOutcome::Rejected(VerifyFailure::SampleMismatch)
        );

        // 7. Stale / repeated single sample
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let stale = vec![left_sample(0), right_sample(0), left_sample(0), right_sample(0)];
        assert_eq!(
            v.push_interleaved(&stale),
            VerifierOutcome::Rejected(VerifyFailure::StaleOrRepeatedFrame)
        );

        // 8. Whole-quantum (1024-frame) replay
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let mut replay = generate_stereo(0, 1024);
        replay.extend_from_slice(&generate_stereo(0, 1024));
        assert_eq!(
            v.push_interleaved(&replay),
            VerifierOutcome::Rejected(VerifyFailure::StaleOrRepeatedFrame)
        );

        // 9. Whole-quantum drop
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let mut dropped = generate_stereo(0, 1024);
        dropped.extend_from_slice(&generate_stereo(2048, 1024));
        assert_eq!(
            v.push_interleaved(&dropped),
            VerifierOutcome::Rejected(VerifyFailure::DroppedFrame)
        );

        // 10. Reversed sequence
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let reversed = vec![
            left_sample(10),
            right_sample(10),
            left_sample(9),
            right_sample(9),
        ];
        assert_eq!(
            v.push_interleaved(&reversed),
            VerifierOutcome::Rejected(VerifyFailure::ReversedFrame)
        );

        // 11. Channel skew (L at n, R at n+1)
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        assert_eq!(
            v.push_interleaved(&[left_sample(5), right_sample(6)]),
            VerifierOutcome::Rejected(VerifyFailure::ChannelSkew)
        );

        // 12. 1-ULP wrong sample corruption after lock
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        let mut bad = generate_stereo(0, 200);
        bad[200] = f32::from_bits(bad[200].to_bits() ^ 1);
        assert_eq!(
            v.push_interleaved(&bad),
            VerifierOutcome::Rejected(VerifyFailure::SampleMismatch)
        );

        // 13. NaN sample rejected
        let mut v = StereoWindowVerifier::try_new(4096, 64, 65_536).expect("valid");
        assert_eq!(
            v.push_interleaved(&[f32::NAN, right_sample(0)]),
            VerifierOutcome::Rejected(VerifyFailure::SampleMismatch)
        );
    }

    #[test]
    fn distinguishes_no_input_incomplete_priming_and_silence_after_lock() {
        let mut verifier = StereoWindowVerifier::try_new(4096, 2, 65_536).unwrap();
        assert_eq!(verifier.finalize_timeout(), VerifyFailure::NoInput);
        assert_eq!(
            verifier.push_interleaved(&[0.0; 4]),
            VerifierOutcome::Pending
        );
        assert_eq!(
            verifier.finalize_timeout(),
            VerifyFailure::PrimingIncomplete
        );
        assert_eq!(
            verifier.push_interleaved(&[left_sample(0), right_sample(0), 0.0, -0.0]),
            VerifierOutcome::Rejected(VerifyFailure::PostLockSilence)
        );
    }

    #[test]
    fn target_frames_validation_rejects_out_of_range_without_panicking() {
        for valid in [MIN_TARGET_FRAMES, 8192, MAX_TARGET_FRAMES] {
            assert_eq!(validate_target_frames(valid), Ok(valid));
            assert!(StereoWindowVerifier::try_new(valid, 64, 65_536).is_ok());
        }
        for invalid in [0, 1, MIN_TARGET_FRAMES - 1, MAX_TARGET_FRAMES + 1, 262_144, usize::MAX] {
            assert_eq!(
                validate_target_frames(invalid),
                Err("target_frames_out_of_range")
            );
            assert!(StereoWindowVerifier::try_new(invalid, 64, 65_536).is_err());
        }
    }
}
