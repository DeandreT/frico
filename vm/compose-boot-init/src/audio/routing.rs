// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Strict `pw-dump` JSON routing verifier for opt-in ARM64 user-audio proofs.

use std::collections::BTreeMap;

use serde_json::Value;

pub const MAX_DUMP_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 16;
const MAX_JSON_VALUES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedRouting<'a> {
    pub fallback_sink_name: &'a str,
    pub producer_node_name: &'a str,
    pub consumer_node_name: &'a str,
    pub expect_routed: bool,
    pub min_quantum_floor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEvidence {
    pub fallback_sink_id: u32,
    pub producer_id: u32,
    pub consumer_id: u32,
    pub core_min_quantum: u32,
    pub default_sink_matches: bool,
    pub playback_links: usize,
    pub monitor_links: usize,
    pub total_links: usize,
    link_ids: Option<[u32; 4]>,
    pub hardware_devices: usize,
    pub hardware_nodes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortDir {
    In,
    Out,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel {
    Fl,
    Fr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortInfo {
    node_id: u32,
    dir: PortDir,
    channel: Option<Channel>,
    is_monitor: bool,
}

fn check_bounds(value: &Value, depth: usize, count: &mut usize) -> Result<(), &'static str> {
    if depth > MAX_JSON_DEPTH {
        return Err("invalid_pw_dump_json");
    }
    *count += 1;
    if *count > MAX_JSON_VALUES {
        return Err("invalid_pw_dump_json");
    }
    match value {
        Value::Array(items) => {
            for item in items {
                check_bounds(item, depth + 1, count)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_bounds(v, depth + 1, count)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

fn as_u32(value: &Value) -> Option<u32> {
    match value {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(text) => text.parse::<u32>().ok(),
        _ => None,
    }
}

fn as_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn is_hardware_node(props: &Value) -> bool {
    if props.get("device.api").is_some() {
        return true;
    }
    if let Some(factory) = props.get("factory.name").and_then(Value::as_str)
        && (factory.starts_with("api.alsa.")
            || factory.starts_with("api.v4l2.")
            || factory.starts_with("api.libcamera.")
            || factory.starts_with("api.bluez5."))
    {
        return true;
    }
    if let Some(name) = props.get("node.name").and_then(Value::as_str)
        && (name.starts_with("alsa_")
            || name.starts_with("bluez_")
            || name.starts_with("v4l2_")
            || name.starts_with("libcamera_"))
    {
        return true;
    }
    false
}

fn parse_direction(info: &Value, props: &Value) -> Option<PortDir> {
    if let Some(raw) = info.get("direction").and_then(Value::as_str) {
        return match raw {
            "input" | "in" | "Input" => Some(PortDir::In),
            "output" | "out" | "Output" => Some(PortDir::Out),
            _ => None,
        };
    }
    match props.get("port.direction")?.as_str()? {
        "in" | "input" => Some(PortDir::In),
        "out" | "output" => Some(PortDir::Out),
        _ => None,
    }
}

fn parse_channel(props: &Value) -> Option<Channel> {
    match props.get("audio.channel")?.as_str()? {
        "FL" => Some(Channel::Fl),
        "FR" => Some(Channel::Fr),
        _ => None,
    }
}

fn extract_default_sink_name(value: &Value) -> Option<String> {
    if let Some(name) = value.get("name").and_then(Value::as_str) {
        return Some(name.to_owned());
    }
    if let Some(raw) = value.as_str() {
        let parsed: Value = serde_json::from_str(raw).ok()?;
        let mut count = 0;
        check_bounds(&parsed, 0, &mut count).ok()?;
        return parsed
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    None
}

/// Verify a bounded `pw-dump` JSON snapshot against the expected user-audio routing contract.
pub fn verify_pw_dump_graph(
    json: &[u8],
    expected: &ExpectedRouting<'_>,
) -> Result<GraphEvidence, &'static str> {
    if json.is_empty() || json.len() > MAX_DUMP_BYTES {
        return Err("invalid_pw_dump_json");
    }
    let root: Value = serde_json::from_slice(json).map_err(|_| "invalid_pw_dump_json")?;
    let mut value_count = 0;
    check_bounds(&root, 0, &mut value_count)?;
    let objects = root.as_array().ok_or("invalid_pw_dump_json")?;

    let mut core_min_quantum: Option<u32> = None;
    let mut fallback_sink_id: Option<u32> = None;
    let mut producer_id: Option<u32> = None;
    let mut consumer_id: Option<u32> = None;
    let mut saw_default_metadata = false;
    let mut default_sink: Option<String> = None;
    let mut ports: BTreeMap<u32, PortInfo> = BTreeMap::new();
    let mut links = BTreeMap::new();

    for obj in objects {
        let Some(kind) = obj.get("type").and_then(Value::as_str) else {
            continue;
        };
        let id = obj.get("id").and_then(as_u32);
        match kind {
            "PipeWire:Interface:Device" => return Err("unexpected_hardware_device"),
            "PipeWire:Interface:Core" => {
                if let Some(q) = obj
                    .get("info")
                    .and_then(|i| i.get("props"))
                    .and_then(|p| p.get("default.clock.min-quantum"))
                    .and_then(as_u32)
                {
                    if core_min_quantum.is_some_and(|prev| prev != q) {
                        return Err("ambiguous_core_min_quantum");
                    }
                    core_min_quantum = Some(q);
                }
            }
            "PipeWire:Interface:Metadata" => {
                let props = obj
                    .get("props")
                    .or_else(|| obj.get("info").and_then(|i| i.get("props")));
                if props
                    .and_then(|p| p.get("metadata.name"))
                    .and_then(Value::as_str)
                    == Some("default")
                {
                    if saw_default_metadata {
                        return Err("duplicate_default_metadata");
                    }
                    saw_default_metadata = true;
                    if let Some(entries) = obj.get("metadata").and_then(Value::as_array) {
                        for entry in entries {
                            if entry.get("key").and_then(Value::as_str)
                                == Some("default.audio.sink")
                            {
                                if default_sink.is_some() {
                                    return Err("duplicate_default_sink");
                                }
                                let val = entry.get("value").ok_or("invalid_pw_dump_json")?;
                                default_sink = Some(
                                    extract_default_sink_name(val).ok_or("invalid_default_sink")?,
                                );
                            }
                        }
                    }
                }
            }
            "PipeWire:Interface:Node" => {
                let node_id = id.ok_or("invalid_pw_dump_json")?;
                let Some(props) = obj.get("info").and_then(|i| i.get("props")) else {
                    continue;
                };
                if is_hardware_node(props) {
                    return Err("unexpected_hardware_node");
                }
                let node_name = props.get("node.name").and_then(Value::as_str);
                let media_class = props.get("media.class").and_then(Value::as_str);
                let factory_name = props.get("factory.name").and_then(Value::as_str);

                if node_name == Some(expected.fallback_sink_name) {
                    if fallback_sink_id.is_some() {
                        return Err("duplicate_fallback_sink");
                    }
                    if media_class != Some("Audio/Sink")
                        || factory_name != Some("support.null-audio-sink")
                    {
                        return Err("invalid_fallback_sink");
                    }
                    fallback_sink_id = Some(node_id);
                } else if node_name == Some(expected.producer_node_name) {
                    if producer_id.is_some() {
                        return Err("duplicate_producer_node");
                    }
                    if media_class != Some("Stream/Output/Audio") {
                        return Err("invalid_producer_node");
                    }
                    producer_id = Some(node_id);
                } else if node_name == Some(expected.consumer_node_name) {
                    if consumer_id.is_some() {
                        return Err("duplicate_consumer_node");
                    }
                    if media_class != Some("Stream/Input/Audio") {
                        return Err("invalid_consumer_node");
                    }
                    consumer_id = Some(node_id);
                }
            }
            "PipeWire:Interface:Port" => {
                let port_id = id.ok_or("invalid_pw_dump_json")?;
                if let Some(info) = obj.get("info")
                    && let Some(props) = info.get("props")
                    && let Some(node_id) = props.get("node.id").and_then(as_u32)
                    && let Some(dir) = parse_direction(info, props)
                {
                    let channel = parse_channel(props);
                    let is_monitor = props.get("port.monitor").and_then(as_bool).unwrap_or(false);
                    if ports
                        .insert(
                            port_id,
                            PortInfo {
                                node_id,
                                dir,
                                channel,
                                is_monitor,
                            },
                        )
                        .is_some()
                    {
                        return Err("duplicate_port_id");
                    }
                }
            }
            "PipeWire:Interface:Link" => {
                let link_id = id.ok_or("invalid_pw_dump_json")?;
                let info = obj.get("info").ok_or("invalid_pw_dump_json")?;
                let out_node = info
                    .get("output-node-id")
                    .and_then(as_u32)
                    .ok_or("invalid_pw_dump_json")?;
                let out_port = info
                    .get("output-port-id")
                    .and_then(as_u32)
                    .ok_or("invalid_pw_dump_json")?;
                let in_node = info
                    .get("input-node-id")
                    .and_then(as_u32)
                    .ok_or("invalid_pw_dump_json")?;
                let in_port = info
                    .get("input-port-id")
                    .and_then(as_u32)
                    .ok_or("invalid_pw_dump_json")?;
                let state = info
                    .get("state")
                    .and_then(Value::as_str)
                    .ok_or("invalid_pw_dump_json")?;
                if links
                    .insert(link_id, (out_node, out_port, in_node, in_port, state))
                    .is_some()
                {
                    return Err("duplicate_link_id");
                }
            }
            _ => {}
        }
    }

    let core_min_quantum = core_min_quantum.ok_or("missing_core_min_quantum")?;
    if core_min_quantum < expected.min_quantum_floor {
        return Err("core_min_quantum_too_low");
    }
    let fallback_sink_id = fallback_sink_id.ok_or("missing_fallback_sink")?;
    let producer_id = producer_id.ok_or("missing_producer_node")?;
    let consumer_id = consumer_id.ok_or("missing_consumer_node")?;

    if !expected.expect_routed {
        if default_sink.is_some() {
            return Err("unexpected_default_sink");
        }
        if !links.is_empty() {
            return Err("unexpected_link");
        }
        return Ok(GraphEvidence {
            fallback_sink_id,
            producer_id,
            consumer_id,
            core_min_quantum,
            default_sink_matches: false,
            playback_links: 0,
            monitor_links: 0,
            total_links: 0,
            link_ids: None,
            hardware_devices: 0,
            hardware_nodes: 0,
        });
    }

    let default_name = default_sink.as_deref().ok_or("missing_default_sink")?;
    if default_name != expected.fallback_sink_name {
        return Err("wrong_default_sink");
    }

    let mut playback_fl = None;
    let mut playback_fr = None;
    let mut monitor_fl = None;
    let mut monitor_fr = None;

    for (&id, &(out_node, out_port, in_node, in_port, state)) in &links {
        if out_node == producer_id && in_node == consumer_id {
            return Err("direct_bypass_link");
        }
        if state != "active" {
            return Err("inactive_link");
        }
        let op = ports.get(&out_port).ok_or("unknown_link_port")?;
        let ip = ports.get(&in_port).ok_or("unknown_link_port")?;
        if op.node_id != out_node
            || ip.node_id != in_node
            || op.dir != PortDir::Out
            || ip.dir != PortDir::In
        {
            return Err("invalid_link_port");
        }

        let route = if out_node == producer_id && in_node == fallback_sink_id {
            if ip.is_monitor {
                return Err("invalid_playback_port");
            }
            match (op.channel, ip.channel) {
                (Some(Channel::Fl), Some(Channel::Fl)) => &mut playback_fl,
                (Some(Channel::Fr), Some(Channel::Fr)) => &mut playback_fr,
                _ => return Err("channel_mismatch_link"),
            }
        } else if out_node == fallback_sink_id && in_node == consumer_id {
            if !op.is_monitor {
                return Err("non_monitor_capture_link");
            }
            match (op.channel, ip.channel) {
                (Some(Channel::Fl), Some(Channel::Fl)) => &mut monitor_fl,
                (Some(Channel::Fr), Some(Channel::Fr)) => &mut monitor_fr,
                _ => return Err("channel_mismatch_link"),
            }
        } else {
            return Err("unexpected_link");
        };
        if route.replace(id).is_some() {
            return Err("channel_mismatch_link");
        }
    }

    let (Some(playback_fl), Some(playback_fr)) = (playback_fl, playback_fr) else {
        return Err("missing_playback_link");
    };
    let (Some(monitor_fl), Some(monitor_fr)) = (monitor_fl, monitor_fr) else {
        return Err("missing_monitor_link");
    };

    Ok(GraphEvidence {
        fallback_sink_id,
        producer_id,
        consumer_id,
        core_min_quantum,
        default_sink_matches: true,
        playback_links: 2,
        monitor_links: 2,
        total_links: links.len(),
        link_ids: Some([playback_fl, playback_fr, monitor_fl, monitor_fr]),
        hardware_devices: 0,
        hardware_nodes: 0,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const POSITIVE_EXPECTED: ExpectedRouting<'static> = ExpectedRouting {
        fallback_sink_name: "auto_null",
        producer_node_name: "frico-user-audio-producer",
        consumer_node_name: "frico-user-audio-consumer",
        expect_routed: true,
        min_quantum_floor: 1024,
    };

    const NEGATIVE_EXPECTED: ExpectedRouting<'static> = ExpectedRouting {
        fallback_sink_name: "auto_null",
        producer_node_name: "frico-user-audio-producer",
        consumer_node_name: "frico-user-audio-consumer",
        expect_routed: false,
        min_quantum_floor: 1024,
    };

    pub(in crate::audio) fn positive_dump() -> String {
        r#"[
          {"id": 0, "type": "PipeWire:Interface:Core", "info": {"props": {"default.clock.min-quantum": 1024}}},
          {"id": 10, "type": "PipeWire:Interface:Metadata", "props": {"metadata.name": "default"},
           "metadata": [{"subject": 0, "key": "default.audio.sink", "type": "Spa:String:JSON", "value": {"name": "auto_null"}}]},
          {"id": 30, "type": "PipeWire:Interface:Node", "info": {"state": "running", "props": {
            "node.name": "auto_null", "media.class": "Audio/Sink", "factory.name": "support.null-audio-sink", "node.virtual": true
          }}},
          {"id": 31, "type": "PipeWire:Interface:Port", "info": {"direction": "input", "props": {"node.id": 30, "audio.channel": "FL"}}},
          {"id": 32, "type": "PipeWire:Interface:Port", "info": {"direction": "input", "props": {"node.id": 30, "audio.channel": "FR"}}},
          {"id": 33, "type": "PipeWire:Interface:Port", "info": {"direction": "output", "props": {"node.id": 30, "audio.channel": "FL", "port.monitor": true}}},
          {"id": 34, "type": "PipeWire:Interface:Port", "info": {"direction": "output", "props": {"node.id": 30, "audio.channel": "FR", "port.monitor": true}}},
          {"id": 40, "type": "PipeWire:Interface:Node", "info": {"state": "running", "props": {
            "node.name": "frico-user-audio-producer", "media.class": "Stream/Output/Audio"
          }}},
          {"id": 41, "type": "PipeWire:Interface:Port", "info": {"direction": "output", "props": {"node.id": 40, "audio.channel": "FL"}}},
          {"id": 42, "type": "PipeWire:Interface:Port", "info": {"direction": "output", "props": {"node.id": 40, "audio.channel": "FR"}}},
          {"id": 50, "type": "PipeWire:Interface:Node", "info": {"state": "running", "props": {
            "node.name": "frico-user-audio-consumer", "media.class": "Stream/Input/Audio"
          }}},
          {"id": 51, "type": "PipeWire:Interface:Port", "info": {"direction": "input", "props": {"node.id": 50, "audio.channel": "FL"}}},
          {"id": 52, "type": "PipeWire:Interface:Port", "info": {"direction": "input", "props": {"node.id": 50, "audio.channel": "FR"}}},
          {"id": 60, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "output-port-id": 41, "input-node-id": 30, "input-port-id": 31, "state": "active"}},
          {"id": 61, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "output-port-id": 42, "input-node-id": 30, "input-port-id": 32, "state": "active"}},
          {"id": 62, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 30, "output-port-id": 33, "input-node-id": 50, "input-port-id": 51, "state": "active"}},
          {"id": 63, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 30, "output-port-id": 34, "input-node-id": 50, "input-port-id": 52, "state": "active"}}
        ]"#.to_owned()
    }

    fn negative_dump_without_wireplumber() -> String {
        r#"[
          {"id": 0, "type": "PipeWire:Interface:Core", "info": {"props": {"default.clock.min-quantum": "1024"}}},
          {"id": 30, "type": "PipeWire:Interface:Node", "info": {"state": "suspended", "props": {
            "node.name": "auto_null", "media.class": "Audio/Sink", "factory.name": "support.null-audio-sink"
          }}},
          {"id": 40, "type": "PipeWire:Interface:Node", "info": {"state": "suspended", "props": {
            "node.name": "frico-user-audio-producer", "media.class": "Stream/Output/Audio"
          }}},
          {"id": 50, "type": "PipeWire:Interface:Node", "info": {"state": "suspended", "props": {
            "node.name": "frico-user-audio-consumer", "media.class": "Stream/Input/Audio"
          }}}
        ]"#.to_owned()
    }

    #[test]
    fn verifies_valid_wireplumber_routed_graph_and_stringified_metadata() {
        let ev = verify_pw_dump_graph(positive_dump().as_bytes(), &POSITIVE_EXPECTED)
            .expect("valid positive dump");
        assert_eq!(
            ev,
            GraphEvidence {
                fallback_sink_id: 30,
                producer_id: 40,
                consumer_id: 50,
                core_min_quantum: 1024,
                default_sink_matches: true,
                playback_links: 2,
                monitor_links: 2,
                total_links: 4,
                link_ids: Some([60, 61, 62, 63]),
                hardware_devices: 0,
                hardware_nodes: 0,
            }
        );

        let stringified =
            positive_dump().replace(r#"{"name": "auto_null"}"#, r#""{\"name\":\"auto_null\"}""#);
        assert!(verify_pw_dump_graph(stringified.as_bytes(), &POSITIVE_EXPECTED).is_ok());
    }

    #[test]
    fn verifies_negative_wireplumber_withheld_graph_and_rejects_under_positive_policy() {
        let neg = negative_dump_without_wireplumber();
        let ev =
            verify_pw_dump_graph(neg.as_bytes(), &NEGATIVE_EXPECTED).expect("valid negative dump");
        assert!(!ev.default_sink_matches);
        assert_eq!(ev.total_links, 0);
        assert_eq!(
            verify_pw_dump_graph(neg.as_bytes(), &POSITIVE_EXPECTED),
            Err("missing_default_sink")
        );
    }

    #[test]
    fn refuses_bypass_swapped_channels_non_monitor_inactive_ambiguity_and_hardware() {
        let bypass = positive_dump().replace(
            r#"{"id": 60, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "output-port-id": 41, "input-node-id": 30, "input-port-id": 31, "state": "active"}}"#,
            r#"{"id": 60, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "output-port-id": 41, "input-node-id": 50, "input-port-id": 51, "state": "active"}}"#,
        );
        assert_eq!(
            verify_pw_dump_graph(bypass.as_bytes(), &POSITIVE_EXPECTED),
            Err("direct_bypass_link")
        );

        let swapped = positive_dump().replace(
            r#""output-port-id": 41, "input-node-id": 30, "input-port-id": 31"#,
            r#""output-port-id": 41, "input-node-id": 30, "input-port-id": 32"#,
        );
        assert_eq!(
            verify_pw_dump_graph(swapped.as_bytes(), &POSITIVE_EXPECTED),
            Err("channel_mismatch_link")
        );

        let paused = positive_dump().replacen(r#""state": "active""#, r#""state": "paused""#, 1);
        assert_eq!(
            verify_pw_dump_graph(paused.as_bytes(), &POSITIVE_EXPECTED),
            Err("inactive_link")
        );

        let non_mon =
            positive_dump().replacen(r#""port.monitor": true"#, r#""port.monitor": false"#, 1);
        assert_eq!(
            verify_pw_dump_graph(non_mon.as_bytes(), &POSITIVE_EXPECTED),
            Err("non_monitor_capture_link")
        );

        let hw_dev = positive_dump().replacen(
            "[",
            r#"[{"id": 9, "type": "PipeWire:Interface:Device", "info": {"props": {"device.api": "alsa"}}},"#,
            1,
        );
        assert_eq!(
            verify_pw_dump_graph(hw_dev.as_bytes(), &POSITIVE_EXPECTED),
            Err("unexpected_hardware_device")
        );

        let hw_node = positive_dump().replacen(
            "[",
            r#"[{"id": 9, "type": "PipeWire:Interface:Node", "info": {"props": {"node.name": "alsa_output.platform-sound", "factory.name": "api.alsa.pcm.sink"}}},"#,
            1,
        );
        assert_eq!(
            verify_pw_dump_graph(hw_node.as_bytes(), &POSITIVE_EXPECTED),
            Err("unexpected_hardware_node")
        );

        let dup_meta = positive_dump().replacen(
            "[",
            r#"[{"id": 11, "type": "PipeWire:Interface:Metadata", "props": {"metadata.name": "default"}, "metadata": []},"#,
            1,
        );
        assert_eq!(
            verify_pw_dump_graph(dup_meta.as_bytes(), &POSITIVE_EXPECTED),
            Err("duplicate_default_metadata")
        );

        let low_q = positive_dump().replace("1024", "256");
        assert_eq!(
            verify_pw_dump_graph(low_q.as_bytes(), &POSITIVE_EXPECTED),
            Err("core_min_quantum_too_low")
        );

        let leaked_link = negative_dump_without_wireplumber().replace(
            "]",
            r#",{"id": 60, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "output-port-id": 41, "input-node-id": 30, "input-port-id": 31, "state": "active"}}]"#,
        );
        assert_eq!(
            verify_pw_dump_graph(leaked_link.as_bytes(), &NEGATIVE_EXPECTED),
            Err("unexpected_link")
        );
    }

    #[test]
    fn refuses_malformed_truncated_oversized_and_overly_deep_json() {
        assert_eq!(
            verify_pw_dump_graph(b"", &POSITIVE_EXPECTED),
            Err("invalid_pw_dump_json")
        );
        assert_eq!(
            verify_pw_dump_graph(b"[] trailing", &POSITIVE_EXPECTED),
            Err("invalid_pw_dump_json")
        );
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 2),
            "]".repeat(MAX_JSON_DEPTH + 2)
        );
        assert_eq!(
            verify_pw_dump_graph(deep.as_bytes(), &POSITIVE_EXPECTED),
            Err("invalid_pw_dump_json")
        );
    }
}
