#![forbid(unsafe_code)]

pub use common_proto as proto;
pub mod internal_v2;
use prost::Message;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fmt,
    io::{self, Read, Write},
};

#[cfg(any(windows, test))]
mod async_frame;
#[cfg(windows)]
mod transport;
#[cfg(windows)]
pub use transport::*;

pub const PROTOCOL_VERSION: u8 = 1;
/// Maximum body length including the version and codec bytes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - 2;
pub const INTERNAL_V2_VERSION: u8 = 2;
pub const MAX_INTERNAL_V2_FRAME_BYTES: usize = MAX_ENVELOPE_BYTES + 1024;
pub const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
const PREFIX_BYTES: usize = 4;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Codec {
    Protobuf = 1,
    Json = 2,
}

/// A little-endian u32 length, then version, codec, and payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    body: Vec<u8>,
    codec: Codec,
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    InvalidLength(usize),
    Oversize(usize),
    UnsupportedVersion(u8),
    V2Oversize(usize),
    EnvelopeOversize(usize),
    MissingInternalOperation,
    UnsupportedCodec(u8),
    CodecMismatch { expected: Codec, actual: Codec },
    ProtobufDecode(prost::DecodeError),
    Json(serde_json::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::InvalidLength(size) => write!(f, "frame body length {size} is below two bytes"),
            Self::Oversize(size) => write!(
                f,
                "frame body length {size} exceeds {MAX_FRAME_BYTES} bytes"
            ),
            Self::V2Oversize(size) => write!(
                f,
                "Internal.v2 frame body length {size} exceeds {MAX_INTERNAL_V2_FRAME_BYTES} bytes"
            ),
            Self::EnvelopeOversize(size) => write!(
                f,
                "envelope length {size} exceeds {MAX_ENVELOPE_BYTES} bytes"
            ),
            Self::MissingInternalOperation => {
                write!(f, "missing or unsupported Internal.v2 operation")
            }
            Self::UnsupportedVersion(version) => write!(f, "unsupported IPC version {version}"),
            Self::UnsupportedCodec(codec) => write!(f, "unsupported IPC codec {codec}"),
            Self::CodecMismatch { expected, actual } => {
                write!(f, "expected {expected:?}, got {actual:?}")
            }
            Self::ProtobufDecode(error) => error.fmt(f),
            Self::Json(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::ProtobufDecode(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Frame {
    pub fn protobuf<T: Message>(message: &T) -> Result<Self, FrameError> {
        let length = validate_length(message.encoded_len().saturating_add(2))?;
        let mut body = Vec::with_capacity(length);
        body.extend([PROTOCOL_VERSION, Codec::Protobuf as u8]);
        message.encode_raw(&mut body);
        Self::from_body(body)
    }

    pub fn json<T: Serialize>(message: &T) -> Result<Self, FrameError> {
        let mut writer = BoundedBody {
            body: vec![PROTOCOL_VERSION, Codec::Json as u8],
            too_large: None,
        };
        if let Err(error) = serde_json::to_writer(&mut writer, message) {
            return Err(match writer.too_large {
                Some(size) => FrameError::Oversize(size),
                None => FrameError::Json(error),
            });
        }
        Self::from_body(writer.body)
    }

    pub fn internal_v2(message: &internal_v2::InternalFrame) -> Result<Self, FrameError> {
        message.validate()?;
        let length =
            validate_length_for(message.encoded_len().saturating_add(2), INTERNAL_V2_VERSION)?;
        let mut body = Vec::with_capacity(length);
        body.extend([INTERNAL_V2_VERSION, Codec::Protobuf as u8]);
        message.encode_raw(&mut body);
        Ok(Self {
            body,
            codec: Codec::Protobuf,
        })
    }

    pub fn version(&self) -> u8 {
        self.body[0]
    }

    pub fn decode_internal_v2(&self) -> Result<internal_v2::InternalFrame, FrameError> {
        self.require_version(INTERNAL_V2_VERSION)?;
        internal_v2::InternalFrame::decode_checked(&self.body[2..])
    }

    pub fn codec(&self) -> Codec {
        self.codec
    }

    pub fn decode_protobuf<T: Message + Default>(&self) -> Result<T, FrameError> {
        self.require_codec(Codec::Protobuf)?;
        T::decode(&self.body[2..]).map_err(FrameError::ProtobufDecode)
    }

    pub fn decode_json<T: DeserializeOwned>(&self) -> Result<T, FrameError> {
        self.require_codec(Codec::Json)?;
        serde_json::from_slice(&self.body[2..]).map_err(FrameError::Json)
    }

    pub fn read_from(reader: impl Read) -> Result<Self, FrameError> {
        Self::read_version(reader, PROTOCOL_VERSION)
    }

    /// Reads one Internal.v2 frame. A connection-oriented caller must discard
    /// the stream on error and configure its synchronous I/O deadline.
    pub fn read_internal_v2_from(reader: impl Read) -> Result<Self, FrameError> {
        Self::read_version(reader, INTERNAL_V2_VERSION)
    }

    fn read_version(mut reader: impl Read, version: u8) -> Result<Self, FrameError> {
        let mut prefix = [0u8; PREFIX_BYTES];
        reader.read_exact(&mut prefix)?;
        let mut body = vec![0; validate_length_for(u32::from_le_bytes(prefix) as usize, version)?];
        reader.read_exact(&mut body)?;
        Self::from_body_for(body, version)
    }

    pub fn write_to(&self, mut writer: impl Write) -> Result<(), FrameError> {
        writer.write_all(&(self.body.len() as u32).to_le_bytes())?;
        writer.write_all(&self.body)?;
        Ok(())
    }

    fn from_body(body: Vec<u8>) -> Result<Self, FrameError> {
        Self::from_body_for(body, PROTOCOL_VERSION)
    }

    fn from_body_for(body: Vec<u8>, version: u8) -> Result<Self, FrameError> {
        validate_length_for(body.len(), version)?;
        if body[0] != version {
            return Err(FrameError::UnsupportedVersion(body[0]));
        }
        let codec = match body[1] {
            1 => Codec::Protobuf,
            2 if version == PROTOCOL_VERSION => Codec::Json,
            other => return Err(FrameError::UnsupportedCodec(other)),
        };
        let frame = Self { body, codec };
        if version == INTERNAL_V2_VERSION {
            frame.decode_internal_v2()?;
        }
        Ok(frame)
    }

    fn require_version(&self, expected: u8) -> Result<(), FrameError> {
        if self.version() != expected {
            return Err(FrameError::UnsupportedVersion(self.version()));
        }
        Ok(())
    }

    fn require_codec(&self, expected: Codec) -> Result<(), FrameError> {
        if self.codec != expected {
            return Err(FrameError::CodecMismatch {
                expected,
                actual: self.codec,
            });
        }
        Ok(())
    }
}

fn validate_length(length: usize) -> Result<usize, FrameError> {
    validate_length_for(length, PROTOCOL_VERSION)
}

fn validate_length_for(length: usize, version: u8) -> Result<usize, FrameError> {
    if length < 2 {
        return Err(FrameError::InvalidLength(length));
    }
    match version {
        PROTOCOL_VERSION if length > MAX_FRAME_BYTES => Err(FrameError::Oversize(length)),
        INTERNAL_V2_VERSION if length > MAX_INTERNAL_V2_FRAME_BYTES => {
            Err(FrameError::V2Oversize(length))
        }
        _ => Ok(length),
    }
}

struct BoundedBody {
    body: Vec<u8>,
    too_large: Option<usize>,
}

impl Write for BoundedBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = self.body.len().saturating_add(bytes.len());
        if size > MAX_FRAME_BYTES {
            self.too_large = Some(size);
            return Err(io::Error::other("JSON exceeds IPC frame limit"));
        }
        self.body.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn round_trips_protobuf_and_json_with_stable_wire_bytes() {
        let message = String::from("NAL");
        let protobuf = Frame::protobuf(&message).unwrap();
        let json = Frame::json(&message).unwrap();
        let mut bytes = Vec::new();
        protobuf.write_to(&mut bytes).unwrap();
        json.write_to(&mut bytes).unwrap();
        assert_eq!(
            bytes,
            b"\x07\0\0\0\x01\x01\x0a\x03NAL\x07\0\0\0\x01\x02\"NAL\""
        );
        let mut bytes = Cursor::new(bytes);
        let first = Frame::read_from(&mut bytes).unwrap();
        assert_eq!(first.decode_protobuf::<String>().unwrap(), message);
        assert!(matches!(
            first.decode_json::<String>(),
            Err(FrameError::CodecMismatch { .. })
        ));
        assert_eq!(
            Frame::read_from(bytes)
                .unwrap()
                .decode_json::<String>()
                .unwrap(),
            message
        );
    }

    #[test]
    fn bounds_prefix_before_reading_any_body() {
        for size in [MAX_FRAME_BYTES as u32 + 1, u32::MAX] {
            assert!(matches!(
                Frame::read_from(&size.to_le_bytes()[..]),
                Err(FrameError::Oversize(_))
            ));
        }
        for size in [0u32, 1u32] {
            assert!(matches!(
                Frame::read_from(&size.to_le_bytes()[..]),
                Err(FrameError::InvalidLength(_))
            ));
        }
    }

    #[test]
    fn rejects_truncation_unsupported_headers_and_invalid_payloads() {
        for truncated in [&b"\x02\0\0"[..], &b"\x03\0\0\0\x01\x01"[..]] {
            assert!(
                matches!(Frame::read_from(truncated), Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
            );
        }
        assert!(matches!(
            Frame::read_from(&b"\x02\0\0\0\x02\x01"[..]),
            Err(FrameError::UnsupportedVersion(2))
        ));
        assert!(matches!(
            Frame::read_from(&b"\x02\0\0\0\x01\x07"[..]),
            Err(FrameError::UnsupportedCodec(7))
        ));
        assert!(matches!(
            Frame::read_from(&b"\x03\0\0\0\x01\x01\xff"[..])
                .unwrap()
                .decode_protobuf::<String>(),
            Err(FrameError::ProtobufDecode(_))
        ));
        assert!(matches!(
            Frame::read_from(&b"\x03\0\0\0\x01\x02{"[..])
                .unwrap()
                .decode_json::<String>(),
            Err(FrameError::Json(_))
        ));
    }

    #[test]
    fn accepts_maximum_size_and_rejects_oversized_output() {
        let max_json = "x".repeat(MAX_PAYLOAD_BYTES - 2);
        let max_proto = "x".repeat(MAX_PAYLOAD_BYTES - 4);
        assert_eq!(Frame::json(&max_json).unwrap().body.len(), MAX_FRAME_BYTES);
        assert_eq!(
            Frame::protobuf(&max_proto).unwrap().body.len(),
            MAX_FRAME_BYTES
        );
        assert!(matches!(
            Frame::json(&(max_json + "x")),
            Err(FrameError::Oversize(_))
        ));
        assert!(matches!(
            Frame::protobuf(&(max_proto + "x")),
            Err(FrameError::Oversize(_))
        ));
    }
}
