//! WebSocket frame decoding and in-flight editing for raw `ws://` relays.
//!
//! The relay already carries `ws://` traffic byte-faithfully; without frame
//! awareness, capture records only "an upgrade happened". This module decodes
//! RFC 6455 frames from both directions so the proxy can
//!
//! * record what actually flowed (opcode, payload length, and a truncated
//!   preview) as the capture note, and
//! * let an operator **edit** a frame's payload in flight through a
//!   [`FrameEditor`] — text frames only, since editing a binary/control frame
//!   would corrupt the connection.
//!
//! Encoding re-frames an edited payload with the same opcode and an unmasked
//! server-side frame, matching what the origin would have received.

/// A decoded WebSocket frame (payload already unmasked for client frames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// `false` for a frame sent by the client (masked), `true` from the server.
    pub from_server: bool,
    /// RFC 6455 opcode (0x0 continuation, 0x1 text, 0x2 binary, 0x8 close,
    /// 0x9 ping, 0xA pong).
    pub opcode: u8,
    /// The (unmasked) payload.
    pub payload: Vec<u8>,
    /// Whether this frame carries the FIN bit.
    pub fin: bool,
    /// Preserved RSV1..RSV3 bits (`first_byte & 0x70`).
    pub rsv: u8,
    /// The frame exactly as it arrived on the wire, mask and all.
    ///
    /// This is what makes an *unedited* frame byte-identical on the way out.
    /// Re-encoding it instead re-masks a client frame with whatever key the
    /// encoder happens to use, which discards the client's per-frame random mask
    /// — RFC 6455 §5.3 masks exist precisely so frames are not stable
    /// ciphertext, so a constant mask is a traffic-analysis tell — and corrupts
    /// a client frame that arrived *unmasked* into masked garbage.
    pub wire: Vec<u8>,
}

impl Frame {
    /// A short, single-line preview of the payload for a capture note.
    pub fn preview(&self, max: usize) -> String {
        let take = self.payload.len().min(max);
        let text = String::from_utf8_lossy(&self.payload[..take]);
        let cleaned: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let trimmed = cleaned.trim();
        if self.payload.len() > take {
            format!("{trimmed}…")
        } else {
            trimmed.to_string()
        }
    }

    /// Whether this frame's payload may be edited as text.
    pub fn is_editable(&self) -> bool {
        matches!(self.opcode, 0x1 | 0x0)
            && self.rsv == 0
            && self.payload.len() <= MAX_EDITABLE_PAYLOAD
    }

    /// Re-frame the payload for the wire (server-side frames are unmasked).
    pub fn encode(&self) -> Vec<u8> {
        encode_frame_with_flags(
            self.fin,
            self.rsv,
            self.opcode,
            &self.payload,
            !self.from_server,
        )
    }
}

/// Payloads larger than this are relayed untouched (an edit buffer beyond it
/// would be both useless and a memory risk).
pub const MAX_EDITABLE_PAYLOAD: usize = 1024 * 1024;

/// Whether `bytes` starts with a frame that is *incomplete* (and may complete
/// with more input), plus how many bytes are still needed.
///
/// Returns `None` when the buffer does not look like a frame at all — the
/// caller must then forward those bytes verbatim rather than buffering them, so
/// non-frame traffic after the upgrade (a probe, garbage) is never stalled.
pub fn incomplete_frame_len(bytes: &[u8]) -> Option<usize> {
    // `get` rather than indexing: every byte read reports "not there" instead of
    // trusting a length check two statements away.
    let (Some(&b0), Some(&b1)) = (bytes.first(), bytes.get(1)) else {
        return Some(2 - bytes.len());
    };
    let opcode = b0 & 0x0f;
    let rsv = b0 & 0x70;
    let masked = b1 & 0x80 != 0;
    let len7 = (b1 & 0x7f) as usize;
    // A valid frame: reserved bits clear and a known opcode.
    let known_opcode = matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA);
    if rsv != 0 || !known_opcode || (len7 >= 126 && !masked && false) {
        return None;
    }
    let mut need = 2usize;
    let payload_len = match len7 {
        126 => {
            need += 2;
            let Some(wide) = bytes.get(2..4) else {
                return Some(need - bytes.len());
            };
            u16::from_be_bytes(<[u8; 2]>::try_from(wide).ok()?) as usize
        }
        127 => {
            need += 8;
            let Some(wide) = bytes.get(2..10) else {
                return Some(need - bytes.len());
            };
            let n = u64::from_be_bytes(<[u8; 8]>::try_from(wide).ok()?);
            if n > MAX_EDITABLE_PAYLOAD as u64 {
                return None; // handled as oversized passthrough
            }
            // A declared length above `u32::MAX` wraps to a small `usize` on a
            // 32-bit target, so the frame would be decoded from a truncated
            // length. `try_from` makes that impossible.
            usize::try_from(n).ok()?
        }
        other => other,
    };
    need += if masked { 4 } else { 0 };
    need += payload_len;
    Some(need.saturating_sub(bytes.len()))
}

/// If `bytes` begins with a valid WebSocket frame header whose declared payload
/// exceeds [`MAX_EDITABLE_PAYLOAD`], return the total wire byte count of that
/// frame (`header_len + payload_len`) so the relay can stream it verbatim
/// without misinterpreting the remaining payload bytes as new frame headers.
pub fn oversized_frame_wire_len(bytes: &[u8]) -> Option<u64> {
    let (&b0, &b1) = (bytes.first()?, bytes.get(1)?);
    let opcode = b0 & 0x0f;
    let known_opcode = matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA);
    if !known_opcode {
        return None;
    }
    let masked = b1 & 0x80 != 0;
    let len7 = b1 & 0x7f;
    if len7 != 127 {
        return None;
    }
    let wide = <[u8; 8]>::try_from(bytes.get(2..10)?).ok()?;
    let payload_len = u64::from_be_bytes(wide);
    // RFC 6455 §5.2: MSB of 64-bit extended payload length MUST be 0.
    if payload_len > MAX_EDITABLE_PAYLOAD as u64 && (payload_len >> 63) == 0 {
        let header_len = 2u64 + 8 + if masked { 4 } else { 0 };
        payload_len.checked_add(header_len)
    } else {
        None
    }
}

/// Decode frames out of `bytes`, returning the frames and how many bytes were
/// consumed. A trailing partial frame is left unconsumed (the caller keeps the
/// remainder for the next read).
pub fn decode_frames(bytes: &[u8], from_server: bool) -> (Vec<Frame>, usize) {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + 2 <= bytes.len() {
        // `get` keeps the frame reader bounded by the buffer it was handed, so a
        // partial or hostile frame cannot read past the end.
        let (Some(&first), Some(&second)) = (bytes.get(offset), bytes.get(offset + 1)) else {
            break;
        };
        let fin = first & 0x80 != 0;
        let rsv = first & 0x70;
        let opcode = first & 0x0f;
        let masked = second & 0x80 != 0;
        let len7 = (second & 0x7f) as usize;
        let mut cursor = offset + 2;
        let payload_len = match len7 {
            126 => {
                let wide = <[u8; 2]>::try_from(bytes.get(cursor..cursor + 2).unwrap_or(&[])).ok();
                let Some(wide) = wide else { break }; // partial extended length
                cursor += 2;
                u16::from_be_bytes(wide) as usize
            }
            127 => {
                let wide = <[u8; 8]>::try_from(bytes.get(cursor..cursor + 8).unwrap_or(&[])).ok();
                let Some(wide) = wide else { break };
                cursor += 8;
                let n = u64::from_be_bytes(wide);
                if n > MAX_EDITABLE_PAYLOAD as u64 {
                    // Not decryptable/editable: stop decoding rather than
                    // allocating for a hostile frame.
                    return (out, offset);
                }
                usize::try_from(n).unwrap_or(usize::MAX)
            }
            other => other,
        };
        let mask = if masked {
            let quad = <[u8; 4]>::try_from(bytes.get(cursor..cursor + 4).unwrap_or(&[])).ok();
            let Some(quad) = quad else { break }; // partial mask
            cursor += 4;
            Some(quad)
        } else {
            None
        };
        if cursor + payload_len > bytes.len() {
            break; // partial payload
        }
        let mut payload = bytes[cursor..cursor + payload_len].to_vec();
        if let Some(mask) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        // Keep the original bytes: an unedited frame must go out exactly as it
        // came in, mask key included.
        let wire = bytes[offset..cursor + payload_len].to_vec();
        offset = cursor + payload_len;
        out.push(Frame {
            from_server,
            opcode,
            payload,
            fin,
            rsv,
            wire,
        });
    }
    (out, offset)
}

/// Encode a frame for the wire. Client→server frames are masked, as the
/// protocol requires.
pub fn encode_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    encode_frame_with_flags(true, 0, opcode, payload, mask)
}

/// Encode a frame for the wire with explicit `FIN` and `RSV` (`& 0x70`) bits.
pub fn encode_frame_with_flags(
    fin: bool,
    rsv: u8,
    opcode: u8,
    payload: &[u8],
    mask: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    let fin_bit = if fin { 0x80 } else { 0 };
    out.push(fin_bit | (rsv & 0x70) | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        out.push((len as u8) | if mask { 0x80 } else { 0 });
    } else if len <= u16::MAX as usize {
        out.push(126 | if mask { 0x80 } else { 0 });
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127 | if mask { 0x80 } else { 0 });
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        // A fixed mask keeps this deterministic; the protocol only requires
        // that client frames be masked, not that the mask be unpredictable.
        let key = [0x12, 0x34, 0x56, 0x78];
        out.extend_from_slice(&key);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ key[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// An in-flight editor for text frames. Returning `None` forwards the frame
/// unchanged; returning `Some(bytes)` replaces the payload. Binary/control
/// frames are never offered (see [`Frame::is_editable`]).
pub trait FrameEditor: Send + Sync + 'static {
    fn edit(&self, frame: &Frame) -> Option<Vec<u8>>;
}

/// An editor that forwards everything unchanged.
pub struct PassthroughEditor;

impl FrameEditor for PassthroughEditor {
    // A pass-through editor: no frame is rewritten, and the parameter is the
    // trait's.
    // audit-allow: B13
    fn edit(&self, _frame: &Frame) -> Option<Vec<u8>> {
        None
    }
}

/// Decode a byte stream, apply `editor` to editable frames, and re-encode.
/// Returns the bytes to write downstream plus how many input bytes were
/// consumed (a trailing partial frame is left for the next call).
pub fn rewrite_frames(
    bytes: &[u8],
    from_server: bool,
    editor: &dyn FrameEditor,
) -> (Vec<u8>, usize) {
    let (frames, consumed) = decode_frames(bytes, from_server);
    let mut out = Vec::with_capacity(bytes.len());
    for frame in &frames {
        if frame.is_editable() {
            if let Some(payload) = editor.edit(frame) {
                out.extend_from_slice(&encode_frame_with_flags(
                    frame.fin,
                    frame.rsv,
                    frame.opcode,
                    &payload,
                    !frame.from_server,
                ));
                continue;
            }
        }
        // Nothing was edited, so forward the original bytes verbatim — the
        // client's own mask key and the exact framing it chose. Only an edited
        // payload is re-framed.
        out.extend_from_slice(&frame.wire);
    }
    // Bytes that are not frame data (a probe, garbage after the upgrade) are
    // forwarded verbatim instead of being buffered forever — EXCEPT an oversized
    // frame header, which the caller streams verbatim via `oversized_frame_wire_len`.
    if consumed == 0
        && frames.is_empty()
        && oversized_frame_wire_len(bytes).is_none()
        && incomplete_frame_len(bytes).is_none()
    {
        out.extend_from_slice(bytes);
        return (out, bytes.len());
    }
    (out, consumed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_frame(payload: &[u8]) -> Vec<u8> {
        encode_frame(0x1, payload, true)
    }

    #[test]
    fn decodes_a_masked_client_text_frame() {
        let wire = client_frame(b"hello");
        let (frames, consumed) = decode_frames(&wire, false);
        assert_eq!(consumed, wire.len());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].opcode, 0x1);
        assert!(!frames[0].from_server);
        assert_eq!(frames[0].payload, b"hello");
        assert!(frames[0].fin);
    }

    #[test]
    fn decodes_an_unmasked_server_frame() {
        let wire = encode_frame(0x1, b"pong-data", false);
        let (frames, consumed) = decode_frames(&wire, true);
        assert_eq!(consumed, wire.len());
        assert!(frames[0].from_server);
        assert_eq!(frames[0].payload, b"pong-data");
    }

    #[test]
    fn a_partial_frame_is_left_for_the_next_read() {
        let wire = client_frame(b"hello");
        let (frames, consumed) = decode_frames(&wire[..wire.len() - 2], false);
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
        // Completing the bytes decodes it.
        let (frames, _) = decode_frames(&wire, false);
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn extended_lengths_decode() {
        // 126: a 300-byte payload.
        let big = vec![b'x'; 300];
        let wire = encode_frame(0x2, &big, true);
        let (frames, _) = decode_frames(&wire, false);
        assert_eq!(frames[0].payload.len(), 300);

        // 127: a 70 000-byte payload (within the cap).
        let huge = vec![b'y'; 70_000];
        let wire = encode_frame(0x2, &huge, false);
        let (frames, _) = decode_frames(&wire, true);
        assert_eq!(frames[0].payload.len(), 70_000);
    }

    #[test]
    fn an_oversized_frame_is_not_decoded() {
        // A declared length past the cap stops decoding instead of allocating.
        let mut wire = vec![0x82, 127];
        wire.extend_from_slice(&(MAX_EDITABLE_PAYLOAD as u64 + 1).to_be_bytes());
        wire.extend_from_slice(&[0u8; 8]);
        let (frames, consumed) = decode_frames(&wire, false);
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
    }

    #[test]
    fn an_editor_rewrites_text_frames_only() {
        struct Replace;
        impl FrameEditor for Replace {
            fn edit(&self, frame: &Frame) -> Option<Vec<u8>> {
                let text = String::from_utf8_lossy(&frame.payload);
                Some(text.replace("secret", "redacted").into_bytes())
            }
        }
        let wire = client_frame(b"token=secret");
        let (out, consumed) = rewrite_frames(&wire, false, &Replace);
        assert_eq!(consumed, wire.len());
        let (frames, _) = decode_frames(&out, false);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"token=redacted");

        // A binary frame is forwarded byte-identical.
        let binary = encode_frame(0x2, b"\x00\x01secret", true);
        let (out, _) = rewrite_frames(&binary, false, &Replace);
        assert_eq!(out, binary, "binary frames must not be edited");
    }

    /// The defect this pins: a client frame's **own mask key** must survive the
    /// relay. Re-encoding an unedited frame re-masked it with the encoder's key,
    /// so every client→server frame left with a fixed mask — RFC 6455 §5.3's
    /// whole purpose is that frames are not stable ciphertext — and a client
    /// frame that arrived *unmasked* was corrupted into masked garbage.
    #[test]
    fn an_unedited_frame_keeps_its_own_mask_key() {
        // Build a masked text frame with a distinctive, non-default key.
        let payload = b"secret";
        let mask_key = [0xde, 0xad, 0xbe, 0xef];
        let mut wire = Vec::new();
        wire.push(0x81); // FIN + opcode 1 (text)
        wire.push(0x80 | payload.len() as u8); // MASK bit + length
        wire.extend_from_slice(&mask_key);
        for (i, b) in payload.iter().enumerate() {
            wire.push(b ^ mask_key[i % 4]);
        }
        let (frames, consumed) = decode_frames(&wire, false);
        assert_eq!(consumed, wire.len());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, payload);

        let (out, _) = rewrite_frames(&wire, false, &PassthroughEditor);
        // Byte-identical, mask key included.
        assert_eq!(out, wire);
        assert_eq!(&out[2..6], &mask_key, "the client's mask key was replaced");
        // And the *old* behaviour differs here: re-encoding with the encoder's
        // own key produces different bytes for the same payload, which is
        // exactly the tell this removes.
        let re_encoded = frames[0].encode();
        assert_ne!(
            re_encoded, wire,
            "re-encoding must not be what the passthrough path does"
        );
    }

    /// An *edited* frame is still re-framed, so interception keeps working —
    /// the fix only changes what happens when nothing was edited.
    #[test]
    fn an_edited_frame_is_still_re_framed() {
        struct SwapEditor;
        impl FrameEditor for SwapEditor {
            // audit-allow: B13
            fn edit(&self, _frame: &Frame) -> Option<Vec<u8>> {
                Some(b"replaced".to_vec())
            }
        }
        let wire = client_frame(b"original");
        let (out, consumed) = rewrite_frames(&wire, false, &SwapEditor);
        assert_eq!(consumed, wire.len());
        assert_eq!(out, client_frame(b"replaced"));
        assert_ne!(out, wire);
    }

    #[test]
    fn passthrough_is_byte_identical() {
        let wire = client_frame(b"untouched");
        let (out, _) = rewrite_frames(&wire, false, &PassthroughEditor);
        assert_eq!(out, wire);
    }

    #[test]
    fn previews_are_single_line() {
        let frame = Frame {
            from_server: false,
            opcode: 0x1,
            payload: b"line one\nline two\tend".to_vec(),
            fin: true,
            rsv: 0,
            wire: b"line one\nline two\tend".to_vec(),
        };
        let preview = frame.preview(40);
        assert!(!preview.contains('\n'), "preview was {preview:?}");
        assert!(preview.contains("line one"));
    }
}
#[cfg(test)]
mod non_frame_tests {
    use super::*;

    #[test]
    fn non_frame_bytes_are_forwarded_verbatim() {
        // A probe after the upgrade is not a frame: it must be relayed as-is
        // (and consumed), not buffered waiting for bytes that never form one.
        let (out, consumed) = rewrite_frames(b"PING", false, &PassthroughEditor);
        assert_eq!(out, b"PING");
        assert_eq!(consumed, 4);
    }

    #[test]
    fn a_partial_frame_is_still_held() {
        // Two bytes of a real frame header: incomplete, so nothing is consumed
        // yet and nothing is forwarded.
        let wire = encode_frame(0x1, b"hello", true);
        let (out, consumed) = rewrite_frames(&wire[..2], false, &PassthroughEditor);
        assert_eq!(consumed, 0);
        assert!(out.is_empty());
    }

    #[test]
    fn incomplete_frame_len_distinguishes_partial_from_garbage() {
        let wire = encode_frame(0x1, b"hello world", true);
        assert!(incomplete_frame_len(&wire[..3]).is_some());
        // "PING" looks nothing like a frame.
        assert!(incomplete_frame_len(b"PING").is_none());
        // Reserved bits set → not a frame we should hold.
        let mut weird = wire.clone();
        weird[0] |= 0x40;
        assert!(incomplete_frame_len(&weird[..4]).is_none());
    }

    #[test]
    fn an_edited_frame_round_trips_through_the_wire() {
        struct Upper;
        impl FrameEditor for Upper {
            fn edit(&self, frame: &Frame) -> Option<Vec<u8>> {
                Some(
                    String::from_utf8_lossy(&frame.payload)
                        .to_uppercase()
                        .into_bytes(),
                )
            }
        }
        let wire = encode_frame(0x1, b"hello", true);
        let (out, consumed) = rewrite_frames(&wire, false, &Upper);
        assert_eq!(consumed, wire.len());
        let (frames, _) = decode_frames(&out, false);
        assert_eq!(frames[0].payload, b"HELLO");
        // The re-encoded frame is a valid masked client frame.
        assert!(!frames[0].from_server);
    }

    #[test]
    fn preserves_fin_and_rsv_bits_on_passthrough_and_oversized_wire_len() {
        let non_final_compressed = encode_frame_with_flags(false, 0x40, 0x1, b"part", true);
        let (out, consumed) = rewrite_frames(&non_final_compressed, false, &PassthroughEditor);
        assert_eq!(consumed, non_final_compressed.len());
        assert_eq!(out[0], non_final_compressed[0]);

        let mut oversized = vec![0x82, 0x80 | 127];
        oversized.extend_from_slice(&(MAX_EDITABLE_PAYLOAD as u64 + 100).to_be_bytes());
        oversized.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            oversized_frame_wire_len(&oversized),
            Some(2 + 8 + 4 + MAX_EDITABLE_PAYLOAD as u64 + 100)
        );
    }
}
