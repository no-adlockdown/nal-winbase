//! Internal.v2 wire messages. Signed envelopes travel as opaque original bytes.
use crate::{FrameError, MAX_ENVELOPE_BYTES};
use prost::{
    encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType},
    DecodeError, Message,
};

pub use common_proto::internal::v2::{
    internal_frame::Op as Operation, Batch, DecisionSync, DrainGrantReceiptsRequest,
    DrainGrantReceiptsResponse, Hello, Install, Poll, Receipt, SubmitApproval,
};
pub use common_proto::m2::{GrantReceiptEvent, SignedRevocationSet};

#[derive(Clone, PartialEq, Message)]
pub struct InternalFrame {
    #[prost(bytes, tag = "1")]
    pub correlation_id: Vec<u8>,
    #[prost(oneof = "Operation", tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12")]
    pub op: Option<Operation>,
}

impl InternalFrame {
    pub(crate) fn decode_checked(mut payload: &[u8]) -> Result<Self, FrameError> {
        let original = payload;
        let mut seen_operation = false;
        while !payload.is_empty() {
            let (tag, wire) = decode_key(&mut payload).map_err(FrameError::ProtobufDecode)?;
            if (2..=12).contains(&tag) {
                if seen_operation {
                    return Err(FrameError::ProtobufDecode(DecodeError::new(
                        "multiple Internal.v2 operations",
                    )));
                }
                seen_operation = true;
                if tag == 3 || tag == 10 {
                    let nested = length_delimited(wire, &mut payload)?;
                    validate_raw_envelope(nested, if tag == 3 { 1 } else { 5 })?;
                    continue;
                }
            }
            skip_field(wire, tag, &mut payload, DecodeContext::default())
                .map_err(FrameError::ProtobufDecode)?;
        }
        let message = Self::decode(original).map_err(FrameError::ProtobufDecode)?;
        message.validate()?;
        Ok(message)
    }

    pub(crate) fn validate(&self) -> Result<(), FrameError> {
        let envelope = match &self.op {
            None => return Err(FrameError::MissingInternalOperation),
            Some(Operation::Install(install)) => Some(install.raw_envelope.as_slice()),
            Some(Operation::DecisionSync(decision)) => decision.raw_grant_envelope.as_deref(),
            _ => None,
        };
        if let Some(bytes) = envelope {
            if bytes.len() > MAX_ENVELOPE_BYTES {
                return Err(FrameError::EnvelopeOversize(bytes.len()));
            }
        }
        Ok(())
    }
}

fn length_delimited<'a>(wire: WireType, payload: &mut &'a [u8]) -> Result<&'a [u8], FrameError> {
    if wire != WireType::LengthDelimited {
        return Err(FrameError::ProtobufDecode(DecodeError::new(
            "expected length-delimited field",
        )));
    }
    let len = decode_varint(payload).map_err(FrameError::ProtobufDecode)?;
    if len > payload.len() as u64 {
        return Err(FrameError::ProtobufDecode(DecodeError::new(
            "truncated length-delimited field",
        )));
    }
    let (field, rest) = payload.split_at(len as usize);
    *payload = rest;
    Ok(field)
}

fn validate_raw_envelope(mut payload: &[u8], envelope_tag: u32) -> Result<(), FrameError> {
    let mut seen = false;
    while !payload.is_empty() {
        let (tag, wire) = decode_key(&mut payload).map_err(FrameError::ProtobufDecode)?;
        if tag != envelope_tag {
            skip_field(wire, tag, &mut payload, DecodeContext::default())
                .map_err(FrameError::ProtobufDecode)?;
            continue;
        }
        let len = length_delimited(wire, &mut payload)?.len();
        if len > MAX_ENVELOPE_BYTES {
            return Err(FrameError::EnvelopeOversize(len));
        }
        if seen {
            return Err(FrameError::ProtobufDecode(DecodeError::new(
                "multiple serialized envelopes",
            )));
        }
        seen = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Frame, MAX_FRAME_BYTES, MAX_INTERNAL_V2_FRAME_BYTES};

    #[test]
    fn common_proto_round_trips_through_framed_transport() {
        use common_proto::internal::v2::InternalFrame as ProtoFrame;

        let hello = Hello {
            host_id: "host".into(),
            generation: 1234,
            features: vec![1, 11],
            revocations: None,
        };
        for op in [
            Operation::Hello(hello.clone()),
            Operation::Hello(Hello {
                revocations: Some(SignedRevocationSet {
                    raw_payload: vec![0xf8, 0x07, 0x01],
                    signature: vec![7; 64],
                }),
                ..hello
            }),
            Operation::DrainGrantReceipts(DrainGrantReceiptsRequest {
                limit: 32,
                ack_through_seq: u64::MAX,
            }),
            Operation::GrantReceipts(DrainGrantReceiptsResponse {
                events: vec![
                    GrantReceiptEvent {
                        seq: 1234,
                        grant_id: "grant".into(),
                        request_id: "request".into(),
                        grant_envelope_sha256: vec![9; 32],
                        phase: "started".into(),
                        occurred_at_unix: 1000,
                        pid: Some(0),
                        error: String::new(),
                    },
                    GrantReceiptEvent {
                        seq: 1235,
                        error: "error".into(),
                        ..Default::default()
                    },
                ],
            }),
        ] {
            let proto = ProtoFrame {
                correlation_id: vec![1, 2, 3],
                op: Some(op),
            };
            let payload = proto.encode_to_vec();
            let mut wire = ((payload.len() + 2) as u32).to_le_bytes().to_vec();
            wire.extend([2, 1]);
            wire.extend(&payload);
            let decoded = Frame::read_internal_v2_from(&wire[..])
                .unwrap()
                .decode_internal_v2()
                .unwrap();
            assert_eq!(decoded.op, proto.op);
            assert_eq!(decoded.correlation_id, proto.correlation_id);
            let mut encoded = Vec::new();
            Frame::internal_v2(&decoded)
                .unwrap()
                .write_to(&mut encoded)
                .unwrap();
            assert_eq!(encoded, wire);
            assert_eq!(ProtoFrame::decode(&encoded[6..]).unwrap(), proto);
        }
    }

    #[test]
    fn rejects_invalid_receipt_operations() {
        // Unknown operation 13, two distinct operations, and incorrect wire types.
        assert!(matches!(
            InternalFrame::decode_checked(&[0x6a, 0]),
            Err(FrameError::MissingInternalOperation)
        ));
        for payload in [&[0x5a, 0, 0x62, 0][..], &[0x58, 0], &[0x60, 0]] {
            assert!(matches!(
                InternalFrame::decode_checked(payload),
                Err(FrameError::ProtobufDecode(_))
            ));
        }
        let oversized = InternalFrame {
            op: Some(Operation::GrantReceipts(DrainGrantReceiptsResponse {
                events: vec![GrantReceiptEvent {
                    error: "x".repeat(MAX_INTERNAL_V2_FRAME_BYTES),
                    ..Default::default()
                }],
            })),
            ..Default::default()
        };
        assert!(matches!(
            Frame::internal_v2(&oversized),
            Err(FrameError::V2Oversize(_))
        ));
        let prefix = ((oversized.encoded_len() + 2) as u32).to_le_bytes();
        assert!(matches!(
            Frame::read_internal_v2_from(&prefix[..]),
            Err(FrameError::V2Oversize(_))
        ));
    }

    #[test]
    fn rejects_duplicate_operations_and_envelopes() {
        // Two ack_batch_id fields must not be reduced to the last one by prost.
        assert!(InternalFrame::decode_checked(&[0x32, 1, 1, 0x32, 1, 2]).is_err());
        // A single Install wrapper still cannot carry two envelope fields.
        assert!(InternalFrame::decode_checked(&[0x1a, 6, 0x0a, 1, 1, 0x0a, 1, 2]).is_err());
    }

    #[test]
    fn t03_body_limits_are_endpoint_specific() {
        for len in [MAX_FRAME_BYTES - 1, MAX_FRAME_BYTES, MAX_FRAME_BYTES + 1] {
            let mut wire = (len as u32).to_le_bytes().to_vec();
            wire.extend([1, 1]);
            wire.resize(len + 4, 0);
            assert_eq!(
                Frame::read_from(wire.as_slice()).is_ok(),
                len <= MAX_FRAME_BYTES
            );
        }
        for len in [
            MAX_INTERNAL_V2_FRAME_BYTES - 1,
            MAX_INTERNAL_V2_FRAME_BYTES,
            MAX_INTERNAL_V2_FRAME_BYTES + 1,
        ] {
            // Version, codec, tag and a four-byte varint precede this bytes field.
            let msg = InternalFrame {
                op: Some(Operation::AckBatchId(vec![0; len - 7])),
                ..Default::default()
            };
            assert_eq!(msg.encoded_len() + 2, len);
            let mut wire = (len as u32).to_le_bytes().to_vec();
            wire.extend([2, 1]);
            msg.encode_raw(&mut wire);
            let allowed = len <= MAX_INTERNAL_V2_FRAME_BYTES;
            assert_eq!(Frame::internal_v2(&msg).is_ok(), allowed);
            assert_eq!(
                Frame::read_internal_v2_from(wire.as_slice()).is_ok(),
                allowed
            );
            assert!(Frame::read_from(wire.as_slice()).is_err());
        }
    }

    #[test]
    fn t03_envelope_limit_is_independent_of_wrapper() {
        for len in [
            MAX_ENVELOPE_BYTES - 1,
            MAX_ENVELOPE_BYTES,
            MAX_ENVELOPE_BYTES + 1,
        ] {
            for op in [
                Operation::Install(Install {
                    raw_envelope: vec![7; len],
                }),
                Operation::DecisionSync(DecisionSync {
                    raw_grant_envelope: Some(vec![7; len]),
                    ..Default::default()
                }),
            ] {
                let msg = InternalFrame {
                    op: Some(op),
                    ..Default::default()
                };
                let mut wire = ((msg.encoded_len() + 2) as u32).to_le_bytes().to_vec();
                wire.extend([2, 1]);
                msg.encode_raw(&mut wire);
                if len <= MAX_ENVELOPE_BYTES {
                    assert_eq!(
                        Frame::internal_v2(&msg)
                            .unwrap()
                            .decode_internal_v2()
                            .unwrap(),
                        msg
                    );
                    assert_eq!(
                        Frame::read_internal_v2_from(wire.as_slice())
                            .unwrap()
                            .decode_internal_v2()
                            .unwrap(),
                        msg
                    );
                } else {
                    assert!(matches!(
                        Frame::internal_v2(&msg),
                        Err(FrameError::EnvelopeOversize(_))
                    ));
                    assert!(matches!(
                        Frame::read_internal_v2_from(wire.as_slice()),
                        Err(FrameError::EnvelopeOversize(_))
                    ));
                }
            }
        }
    }
}
