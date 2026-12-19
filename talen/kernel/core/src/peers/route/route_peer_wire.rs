//! Minimal protobuf wire editing used by OSPF route reflection.
//!
//! Route calculation uses generated prost types. This module keeps the original
//! `RoutePeerInfo` bytes so unknown fields survive multi-hop propagation.

use bytes::Bytes;
use prost::{
    Message,
    encoding::{
        DecodeContext, WireType, decode_key, decode_varint, encode_key, encode_varint, skip_field,
    },
};
use thiserror::Error;

use crate::proto::peer_rpc::{RoutePeerInfo, SyncRouteInfoRequest};

const SYNC_ROUTE_PEER_INFOS_TAG: u32 = 4;
const ROUTE_PEER_INFOS_ITEM_TAG: u32 = 1;

pub(crate) type RawRoutePeerInfo = Bytes;

#[derive(Debug, Error)]
pub(crate) enum WireError {
    #[error(transparent)]
    Decode(#[from] prost::DecodeError),
    #[error("protobuf field {tag} has wire type {actual:?}, expected {expected:?}")]
    WrongWireType {
        tag: u32,
        actual: WireType,
        expected: WireType,
    },
    #[error("protobuf length-delimited field is larger than the remaining input")]
    TruncatedLengthDelimited,
    #[error("raw RoutePeerInfo count does not match the decoded request")]
    PeerInfoCountMismatch,
}

type Result<T> = std::result::Result<T, WireError>;

#[derive(Clone, Copy)]
struct WireField<'a> {
    tag: u32,
    wire_type: WireType,
    encoded: &'a [u8],
    length_delimited: Option<&'a [u8]>,
}

fn parse_fields(message: &[u8]) -> Result<Vec<WireField<'_>>> {
    let mut input = message;
    let mut fields = Vec::new();

    while !input.is_empty() {
        let start = message.len() - input.len();
        let (tag, wire_type) = decode_key(&mut input)?;
        let length_delimited = if wire_type == WireType::LengthDelimited {
            let len = usize::try_from(decode_varint(&mut input)?)
                .map_err(|_| WireError::TruncatedLengthDelimited)?;
            if len > input.len() {
                return Err(WireError::TruncatedLengthDelimited);
            }
            let (payload, remaining) = input.split_at(len);
            input = remaining;
            Some(payload)
        } else {
            skip_field(wire_type, tag, &mut input, DecodeContext::default())?;
            None
        };
        let end = message.len() - input.len();
        fields.push(WireField {
            tag,
            wire_type,
            encoded: &message[start..end],
            length_delimited,
        });
    }

    Ok(fields)
}

fn length_delimited_fields(message: &[u8], tag: u32) -> Result<Vec<&[u8]>> {
    parse_fields(message)?
        .into_iter()
        .filter(|field| field.tag == tag)
        .map(|field| {
            field.length_delimited.ok_or(WireError::WrongWireType {
                tag,
                actual: field.wire_type,
                expected: WireType::LengthDelimited,
            })
        })
        .collect()
}

fn append_length_delimited_field(output: &mut Vec<u8>, tag: u32, payload: &[u8]) {
    encode_key(tag, WireType::LengthDelimited, output);
    encode_varint(payload.len() as u64, output);
    output.extend_from_slice(payload);
}

pub(crate) fn raw_route_peer_info(info: &RoutePeerInfo) -> RawRoutePeerInfo {
    Bytes::from(info.encode_to_vec())
}

pub(crate) fn extract_route_peer_infos(request: &[u8]) -> Result<Vec<RawRoutePeerInfo>> {
    let mut result = Vec::new();
    for peer_infos in length_delimited_fields(request, SYNC_ROUTE_PEER_INFOS_TAG)? {
        result.extend(
            length_delimited_fields(peer_infos, ROUTE_PEER_INFOS_ITEM_TAG)?
                .into_iter()
                .map(Bytes::copy_from_slice),
        );
    }
    Ok(result)
}

pub(crate) fn encode_sync_route_request(
    request: &SyncRouteInfoRequest,
    raw_peer_infos: &[RawRoutePeerInfo],
) -> Result<Vec<u8>> {
    let decoded_count = request
        .peer_infos
        .as_ref()
        .map(|peer_infos| peer_infos.items.len())
        .unwrap_or_default();
    if decoded_count != raw_peer_infos.len() {
        return Err(WireError::PeerInfoCountMismatch);
    }

    let mut request_without_peer_infos = request.clone();
    request_without_peer_infos.peer_infos = None;
    let mut output = request_without_peer_infos.encode_to_vec();
    if request.peer_infos.is_some() {
        let mut peer_infos = Vec::new();
        for info in raw_peer_infos {
            append_length_delimited_field(&mut peer_infos, ROUTE_PEER_INFOS_ITEM_TAG, info);
        }
        append_length_delimited_field(&mut output, SYNC_ROUTE_PEER_INFOS_TAG, &peer_infos);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::peer_rpc::{RoutePeerInfos, SyncRouteInfoRequest};

    fn encoded_length_delimited_field(tag: u32, payload: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        append_length_delimited_field(&mut output, tag, payload);
        output
    }

    #[test]
    fn multi_hop_sync_keeps_raw_peer_info_exactly() {
        let info = RoutePeerInfo {
            peer_id: 9,
            ..Default::default()
        };
        let mut raw = info.encode_to_vec();
        raw.extend(encoded_length_delimited_field(120, b"future"));
        let raw = Bytes::from(raw);
        let request = SyncRouteInfoRequest {
            my_peer_id: 1,
            peer_infos: Some(RoutePeerInfos { items: vec![info] }),
            ..Default::default()
        };

        let first_hop = encode_sync_route_request(&request, std::slice::from_ref(&raw)).unwrap();
        let first_hop_raw = extract_route_peer_infos(&first_hop).unwrap();
        assert_eq!(first_hop_raw.as_slice(), std::slice::from_ref(&raw));
        assert_eq!(
            SyncRouteInfoRequest::decode(first_hop.as_slice())
                .unwrap()
                .peer_infos,
            request.peer_infos
        );

        let second_hop = encode_sync_route_request(&request, &first_hop_raw).unwrap();
        assert_eq!(extract_route_peer_infos(&second_hop).unwrap(), [raw]);
    }
}
