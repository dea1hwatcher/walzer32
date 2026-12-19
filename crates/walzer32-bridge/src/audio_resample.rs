/// Streaming windowed-sinc sample rate converter for 16-bit PCM.
///
/// Keeps enough input history (`tail`) to interpolate across chunk boundaries
/// and defers the last few output frames of each chunk until the next chunk
/// arrives, so the output is a continuous band-limited resampling of the whole
/// stream rather than a series of per-chunk resamplings.
pub struct AudioResampler {
    pub src_rate: u32,
    pub dst_rate: u32,
    /// Next output position in input frames, relative to the next chunk start.
    /// Negative values point into `tail` (outputs deferred from earlier chunks).
    phase: f64,
    /// Last `2 * HALF_TAPS` input frames (interleaved stereo) seen so far.
    tail: Vec<i16>,
    /// Kernel values sampled over |d| in [0, HALF_TAPS] at `SUBDIV` steps per unit.
    kernel: Vec<f32>,
}

/// Half-width of the interpolation kernel in input frames (32 taps total).
const HALF_TAPS: usize = 16;
/// Kernel table resolution: samples per input frame.
const SUBDIV: usize = 512;

fn build_kernel(src_rate: u32, dst_rate: u32) -> Vec<f32> {
    // Cutoff is scaled down when decimating so the kernel also acts as an
    // anti-aliasing low-pass; when upsampling the input Nyquist is kept.
    let ratio = (dst_rate as f64 / src_rate.max(1) as f64).min(1.0);
    let h = HALF_TAPS as f64;
    let mut table = Vec::with_capacity(HALF_TAPS * SUBDIV + 1);
    for i in 0..=HALF_TAPS * SUBDIV {
        let d = i as f64 / SUBDIV as f64;
        let sinc = if d == 0.0 {
            1.0
        } else {
            let x = std::f64::consts::PI * ratio * d;
            x.sin() / x
        };
        // Blackman window over [-HALF_TAPS, HALF_TAPS].
        let w = 0.42
            + 0.5 * (std::f64::consts::PI * d / h).cos()
            + 0.08 * (2.0 * std::f64::consts::PI * d / h).cos();
        table.push((ratio * sinc * w) as f32);
    }
    table
}

impl AudioResampler {
    pub fn new(src_rate: u32, dst_rate: u32) -> Self {
        let src_rate = src_rate.max(1);
        let dst_rate = dst_rate.max(1);
        Self {
            src_rate,
            dst_rate,
            phase: 0.0,
            tail: Vec::new(),
            kernel: build_kernel(src_rate, dst_rate),
        }
    }

    /// Updates sample rates and restarts the stream state.
    pub fn set_rates(&mut self, src_rate: u32, dst_rate: u32) {
        let src_rate = src_rate.max(1);
        let dst_rate = dst_rate.max(1);
        if self.src_rate != src_rate || self.dst_rate != dst_rate {
            self.kernel = build_kernel(src_rate, dst_rate);
        }
        self.src_rate = src_rate;
        self.dst_rate = dst_rate;
        self.phase = 0.0;
        self.tail.clear();
    }

    #[inline]
    fn kernel_at(&self, d: f32) -> f32 {
        if d >= HALF_TAPS as f32 {
            return 0.0;
        }
        let pos = d * SUBDIV as f32;
        let idx = pos as usize;
        let frac = pos - idx as f32;
        let a = self.kernel[idx];
        let b = if idx + 1 < self.kernel.len() {
            self.kernel[idx + 1]
        } else {
            0.0
        };
        a + (b - a) * frac
    }

    /// Resamples interleaved stereo 16-bit PCM from `src_rate` to `dst_rate`.
    /// `input` format: [L0, R0, L1, R1, ...]
    /// Output is appended to `output`.
    pub fn resample_stereo(&mut self, input: &[i16], output: &mut Vec<i16>) {
        if input.is_empty() {
            return;
        }

        // Fast path: identical sample rates -> direct copy
        if self.src_rate == self.dst_rate {
            output.extend_from_slice(input);
            self.phase = 0.0;
            self.tail.clear();
            return;
        }

        let frames = input.len() / 2;
        if frames == 0 {
            return;
        }

        let step = self.src_rate as f64 / self.dst_rate as f64;
        let h = HALF_TAPS as i64;
        let tail_frames = self.tail.len() / 2;
        let limit = frames as f64 - HALF_TAPS as f64;
        if self.phase < limit {
            output.reserve((((limit - self.phase) / step) as usize + 2) * 2);
        }

        while self.phase < limit {
            let idx = self.phase.floor() as i64;
            let frac = (self.phase - idx as f64) as f32;
            let mut l = 0.0f32;
            let mut r = 0.0f32;
            let mut sw = 0.0f32;
            for k in -(h - 1)..=h {
                let w = self.kernel_at((k as f32 - frac).abs());
                if w == 0.0 {
                    continue;
                }
                sw += w;
                let ti = idx + k;
                let (sl, sr) = if ti < 0 {
                    let t = tail_frames as i64 + ti;
                    if t >= 0 {
                        let p = t as usize * 2;
                        (self.tail[p], self.tail[p + 1])
                    } else {
                        (0, 0)
                    }
                } else if (ti as usize) < frames {
                    let p = ti as usize * 2;
                    (input[p], input[p + 1])
                } else {
                    (0, 0)
                };
                l += sl as f32 * w;
                r += sr as f32 * w;
            }
            if sw > 1e-6 {
                l /= sw;
                r /= sw;
            }
            output.push(l.round().clamp(-32768.0, 32767.0) as i16);
            output.push(r.round().clamp(-32768.0, 32767.0) as i16);
            self.phase += step;
        }

        self.phase -= frames as f64;

        // Keep the most recent input frames for taps of deferred outputs.
        let keep = 2 * HALF_TAPS;
        let mut combined = Vec::with_capacity(self.tail.len() + frames * 2);
        combined.extend_from_slice(&self.tail);
        combined.extend_from_slice(&input[..frames * 2]);
        let start = combined.len().saturating_sub(keep * 2);
        self.tail = combined[start..].to_vec();
    }

    /// Converts mono PCM to stereo interleaved PCM, then resamples
    pub fn resample_mono_to_stereo(&mut self, input: &[i16], output: &mut Vec<i16>) {
        if input.is_empty() {
            return;
        }

        let mut stereo_buf = Vec::with_capacity(input.len() * 2);
        for &sample in input {
            stereo_buf.push(sample);
            stereo_buf.push(sample);
        }

        self.resample_stereo(&stereo_buf, output);
    }

    /// Resets resampler phase and stream history
    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.tail.clear();
    }
}

/// Downmixes multi-channel PCM audio to 2-channel stereo.
/// Supported channel configurations:
/// - 1: Mono (duplicated to L and R)
/// - 2: Stereo (direct copy)
/// - 4: Quadraphonic [L, R, Ls, Rs]
/// - 6: 5.1 Surround [L, R, C, LFE, Ls, Rs] (ITU-R BS.775 matrix)
/// - 8: 7.1 Surround [L, R, C, LFE, Ls, Rs, Rls, Rrs]
pub fn downmix_to_stereo(channels: u16, input: &[i16], output: &mut Vec<i16>) {
    if input.is_empty() || channels == 0 {
        return;
    }

    let ch = channels as usize;
    let frames = input.len() / ch;
    output.reserve(frames * 2);

    match channels {
        1 => {
            for &sample in input {
                output.push(sample);
                output.push(sample);
            }
        }
        2 => {
            output.extend_from_slice(input);
        }
        4 => {
            // Quad: L, R, Ls, Rs
            for f in 0..frames {
                let base = f * 4;
                let l = input[base] as f32;
                let r = input[base + 1] as f32;
                let ls = input[base + 2] as f32;
                let rs = input[base + 3] as f32;

                let l_mix = (l + 0.707 * ls).clamp(-32768.0, 32767.0) as i16;
                let r_mix = (r + 0.707 * rs).clamp(-32768.0, 32767.0) as i16;
                output.push(l_mix);
                output.push(r_mix);
            }
        }
        6 => {
            // 5.1 Surround: L, R, C, LFE, Ls, Rs
            for f in 0..frames {
                let base = f * 6;
                let l = input[base] as f32;
                let r = input[base + 1] as f32;
                let c = input[base + 2] as f32;
                let lfe = input[base + 3] as f32;
                let ls = input[base + 4] as f32;
                let rs = input[base + 5] as f32;

                let l_mix = (l + 0.707 * c + 0.707 * ls + 0.5 * lfe).clamp(-32768.0, 32767.0) as i16;
                let r_mix = (r + 0.707 * c + 0.707 * rs + 0.5 * lfe).clamp(-32768.0, 32767.0) as i16;
                output.push(l_mix);
                output.push(r_mix);
            }
        }
        8 => {
            // 7.1 Surround: L, R, C, LFE, Ls, Rs, Rls, Rrs
            for f in 0..frames {
                let base = f * 8;
                let l = input[base] as f32;
                let r = input[base + 1] as f32;
                let c = input[base + 2] as f32;
                let lfe = input[base + 3] as f32;
                let ls = input[base + 4] as f32;
                let rs = input[base + 5] as f32;
                let rls = input[base + 6] as f32;
                let rrs = input[base + 7] as f32;

                let l_mix = (l + 0.707 * c + 0.5 * ls + 0.5 * rls + 0.5 * lfe).clamp(-32768.0, 32767.0) as i16;
                let r_mix = (r + 0.707 * c + 0.5 * rs + 0.5 * rrs + 0.5 * lfe).clamp(-32768.0, 32767.0) as i16;
                output.push(l_mix);
                output.push(r_mix);
            }
        }
        _ => {
            // Generic downmix: average all even channels to L, all odd channels to R
            for f in 0..frames {
                let base = f * ch;
                let mut l_acc = 0.0f32;
                let mut r_acc = 0.0f32;
                let mut l_cnt = 0.0f32;
                let mut r_cnt = 0.0f32;

                for c in 0..ch {
                    let sample = input[base + c] as f32;
                    if c % 2 == 0 {
                        l_acc += sample;
                        l_cnt += 1.0;
                    } else {
                        r_acc += sample;
                        r_cnt += 1.0;
                    }
                }

                let l_mix = (l_acc / l_cnt.max(1.0)).clamp(-32768.0, 32767.0) as i16;
                let r_mix = (r_acc / r_cnt.max(1.0)).clamp(-32768.0, 32767.0) as i16;
                output.push(l_mix);
                output.push(r_mix);
            }
        }
    }
}

/// Deinterleaves multi-channel audio frames into planar per-channel vectors
pub fn deinterleave_planar(interleaved: &[i16], channels: usize, output: &mut [Vec<i16>]) {
    if channels == 0 || output.len() < channels {
        return;
    }
    let frames = interleaved.len() / channels;
    for ch_buf in output.iter_mut().take(channels) {
        ch_buf.clear();
        ch_buf.reserve(frames);
    }
    for f in 0..frames {
        let base = f * channels;
        for c in 0..channels {
            output[c].push(interleaved[base + c]);
        }
    }
}

/// Interleaves planar per-channel audio slices into a single interleaved frame buffer
pub fn interleave_planar(planar: &[&[i16]], output: &mut [i16]) {
    if planar.is_empty() {
        return;
    }
    let channels = planar.len();
    let frames = planar[0].len();
    let expected_len = frames * channels;
    let actual_len = output.len().min(expected_len);
    let valid_frames = actual_len / channels;

    for f in 0..valid_frames {
        let base = f * channels;
        for (c, ch_slice) in planar.iter().enumerate() {
            if f < ch_slice.len() {
                output[base + c] = ch_slice[f];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resampler_passthrough_at_matching_rate() {
        let mut resampler = AudioResampler::new(48000, 48000);
        let input = [100i16, -100, 200, -200, 300, -300];
        let mut output = Vec::new();
        resampler.resample_stereo(&input, &mut output);

        assert_eq!(output, input);
    }

    #[test]
    fn test_resampler_44100_to_48000() {
        let mut resampler = AudioResampler::new(44100, 48000);
        // 441 frames of stereo audio (882 samples)
        let mut input = Vec::with_capacity(882);
        for i in 0..441 {
            input.push((i * 10) as i16);
            input.push((-i * 10) as i16);
        }

        let mut output = Vec::new();
        resampler.resample_stereo(&input, &mut output);
        // The kernel needs HALF_TAPS frames of lookahead, so the last outputs of
        // a chunk are deferred until the next chunk arrives.
        let first_frames = output.len() / 2;
        assert!(
            (first_frames as i32 - 462).abs() <= 2,
            "first chunk emitted {first_frames} frames"
        );

        let continuation = vec![0i16; 32 * 2];
        resampler.resample_stereo(&continuation, &mut output);
        // (441 + 32 - 16 lookahead) frames * (48000 / 44100) = ~497 frames
        let out_frames = output.len() / 2;
        assert!(
            (out_frames as i32 - 497).abs() <= 3,
            "stream emitted {out_frames} frames"
        );
    }

    /// Runs a sine wave through the resampler in 551-frame chunks (the OpenAL
    /// write size) and returns the RMS error against the ideal tone in dB.
    fn tone_snr_db(freq_hz: f64) -> f64 {
        let src = 44100u32;
        let dst = 48000u32;
        let amp = 10000.0f64;
        let total = 22050usize;
        let mut resampler = AudioResampler::new(src, dst);
        let mut output = Vec::new();
        let mut chunk = Vec::new();
        for start in (0..total).step_by(551) {
            let n = (total - start).min(551);
            chunk.clear();
            for i in 0..n {
                let v = (amp * (2.0 * std::f64::consts::PI * freq_hz * (start + i) as f64 / src as f64).sin())
                    .round() as i16;
                chunk.push(v);
                chunk.push(v);
            }
            resampler.resample_stereo(&chunk, &mut output);
        }
        let frames = output.len() / 2;
        let mut err = 0.0f64;
        let mut sig = 0.0f64;
        for k in 200..frames - 200 {
            let reference = amp * (2.0 * std::f64::consts::PI * freq_hz * k as f64 / dst as f64).sin();
            let e = output[k * 2] as f64 - reference;
            err += e * e;
            sig += reference * reference;
        }
        if err == 0.0 {
            return 200.0;
        }
        10.0 * (sig / err).log10()
    }

    #[test]
    fn test_resampler_high_frequency_snr() {
        // Linear interpolation scored ~15 dB at 10 kHz and ~5 dB near Nyquist;
        // the windowed-sinc kernel should stay well above 60 dB.
        assert!(tone_snr_db(1000.0) > 75.0, "1 kHz SNR {}", tone_snr_db(1000.0));
        assert!(tone_snr_db(10000.0) > 70.0, "10 kHz SNR {}", tone_snr_db(10000.0));
        assert!(tone_snr_db(18000.0) > 60.0, "18 kHz SNR {}", tone_snr_db(18000.0));
    }

    #[test]
    fn test_resampler_streaming_matches_whole_signal_across_chunk_boundaries() {
        // A burst placed exactly across the 551-frame chunk boundary must come
        // out identical to resampling the whole signal in one go (no click).
        let src = 44100u32;
        let dst = 48000u32;
        let mut signal = vec![0i16; 22050];
        for i in 545..560 {
            signal[i] = (12000.0 * (2.0 * std::f64::consts::PI * 800.0 * i as f64 / src as f64).sin()) as i16;
        }

        let mut streamed = AudioResampler::new(src, dst);
        let mut out_chunks = Vec::new();
        let mut chunk = Vec::new();
        for start in (0..signal.len()).step_by(551) {
            let end = (start + 551).min(signal.len());
            chunk.clear();
            for &v in &signal[start..end] {
                chunk.push(v);
                chunk.push(v);
            }
            streamed.resample_stereo(&chunk, &mut out_chunks);
        }

        let mut whole = AudioResampler::new(src, dst);
        let mut out_whole = Vec::new();
        let mut padded = Vec::new();
        for &v in signal.iter().chain(std::iter::repeat(&0i16).take(2 * HALF_TAPS)) {
            padded.push(v);
            padded.push(v);
        }
        whole.resample_stereo(&padded, &mut out_whole);

        let compare = out_chunks.len().min(out_whole.len()) - 2 * HALF_TAPS * 2;
        let max_diff = (0..compare)
            .map(|i| (out_chunks[i] as i32 - out_whole[i] as i32).abs())
            .max()
            .unwrap_or(0);
        assert!(max_diff <= 1, "chunked vs whole-signal max diff {max_diff}");
    }

    #[test]
    fn test_resampler_mono_to_stereo() {
        let mut resampler = AudioResampler::new(48000, 48000);
        let input = [500i16, 600, 700];
        let mut output = Vec::new();
        resampler.resample_mono_to_stereo(&input, &mut output);

        assert_eq!(output, vec![500, 500, 600, 600, 700, 700]);
    }

    #[test]
    fn test_downmix_5_1_to_stereo() {
        // 5.1 frame: [L, R, C, LFE, Ls, Rs]
        let input = [1000i16, 2000, 500, 400, 300, 600];
        let mut output = Vec::new();
        downmix_to_stereo(6, &input, &mut output);

        assert_eq!(output.len(), 2);
        // Expected L = 1000 + 0.707*500 + 0.707*300 + 0.5*400 = 1000 + 353.5 + 212.1 + 200 = ~1765
        assert!((output[0] - 1765).abs() <= 2);
        // Expected R = 2000 + 0.707*500 + 0.707*600 + 0.5*400 = 2000 + 353.5 + 424.2 + 200 = ~2977
        assert!((output[1] - 2977).abs() <= 2);
    }

    #[test]
    fn test_planar_interleaving_roundtrip() {
        let ch0 = vec![10i16, 20, 30];
        let ch1 = vec![100i16, 200, 300];
        let ch2 = vec![1000i16, 2000, 3000];

        let mut interleaved = vec![0i16; 9];
        interleave_planar(&[&ch0, &ch1, &ch2], &mut interleaved);
        assert_eq!(interleaved, vec![10, 100, 1000, 20, 200, 2000, 30, 300, 3000]);

        let mut deinterleaved = vec![Vec::new(), Vec::new(), Vec::new()];
        deinterleave_planar(&interleaved, 3, &mut deinterleaved);
        assert_eq!(deinterleaved[0], ch0);
        assert_eq!(deinterleaved[1], ch1);
        assert_eq!(deinterleaved[2], ch2);
    }
}
