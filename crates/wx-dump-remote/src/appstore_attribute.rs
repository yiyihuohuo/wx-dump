// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! App Store subscribe-channel device attribute frame (`type: 5`).

use std::collections::BTreeMap;

use serde_json::Value;

fn s(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn n(value: i64) -> Value {
    Value::from(value)
}

/// Builds the `type: 5` attribute frame sent right after the heartbeat ping.
///
/// Mirrors `appstoreAttributePayload` in the reference implementation: the keys
/// and values are the official desktop client's pre-login environment report.
pub(crate) fn appstore_attribute_payload(guid: &str, qimei: &str, timestamp: i64) -> String {
    let ts = if timestamp <= 0 {
        crate::store::now()
    } else {
        timestamp
    };
    let mut env: BTreeMap<&str, Value> = BTreeMap::new();
    env.insert("abox_version", s("5.10.1399.1196"));
    env.insert("androws_version", s("5.10.7600.6722"));
    env.insert("architecture", s("x64"));
    env.insert("architecture_machine", s("x64"));
    env.insert("client_type", n(0));
    env.insert("cpu_core_number", n(8));
    env.insert("cpu_model", s("Intel(R) Core(TM) i7 CPU"));
    env.insert("cpu_vendor", s("GenuineIntel"));
    env.insert("directx_version", s(""));
    env.insert("graphics_model", s(""));
    env.insert("graphics_vendor", s(""));
    env.insert("guid", s(guid));
    env.insert("hyperv_env_state", n(0));
    env.insert("hyperv_fix_reboot_state", n(-2));
    env.insert("hyperv_state", n(0));
    env.insert("image_version", s("5.10.7600.2878"));
    env.insert("is_auto_pre_download", n(1));
    env.insert("is_open_market", n(1));
    env.insert("is_support_hyperv", n(1));
    env.insert("locale", s("zh-CN"));
    env.insert("login_openid", s(""));
    env.insert("login_type", s(""));
    env.insert("main_version", s("5.10.76.60"));
    env.insert("max_disk_size", n(0));
    env.insert("media_channel", s("2100100012"));
    env.insert("oem_type", n(0));
    env.insert("physical_cpu_core_number", n(8));
    env.insert("physical_memory", n(16));
    env.insert("qimei", s(qimei));
    env.insert("region", s("CN"));
    env.insert("system_version", s("10.0.26300"));
    env.insert("vt_state", n(1));
    env.insert("yyb_install_time", n(ts));
    env.insert("yyb_open_time", n(ts));

    let mut ext: BTreeMap<&str, Value> = BTreeMap::new();
    ext.insert("cmd_attr", s("{\"window_status\":\"1\"}"));

    let mut attr: BTreeMap<&str, Value> = BTreeMap::new();
    attr.insert(
        "env_info",
        Value::Object(env.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()),
    );
    attr.insert(
        "ext_info",
        Value::Object(ext.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()),
    );
    attr.insert("installed_game_list", Value::Array(Vec::new()));
    attr.insert("running_game_list", Value::Array(Vec::new()));

    let mut top: BTreeMap<&str, Value> = BTreeMap::new();
    top.insert(
        "attr",
        Value::Object(attr.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()),
    );
    top.insert("guid", s(guid));
    top.insert("type", n(5));
    serde_json::to_string(&top).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as Json;

    #[test]
    fn appstore_attribute_payload_matches_the_reference_shape() {
        let guid = "aaaaaaaa000040008000000000000001";
        let qimei = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let raw = appstore_attribute_payload(guid, qimei, 1797316438);
        let top: Json = serde_json::from_str(&raw).unwrap();
        assert_eq!(top["guid"], guid);
        assert_eq!(top["type"], 5);
        let env = &top["attr"]["env_info"];
        assert_eq!(env["guid"], guid);
        assert_eq!(env["qimei"], qimei);
        assert_eq!(env["androws_version"], "5.10.7600.6722");
        assert_eq!(env["media_channel"], "2100100012");
        assert_eq!(env["is_support_hyperv"], 1);
        assert_eq!(env["vt_state"], 1);
        assert_eq!(env["yyb_open_time"], 1797316438);
        assert_eq!(
            top["attr"]["ext_info"]["cmd_attr"],
            "{\"window_status\":\"1\"}"
        );
        assert_eq!(top["attr"]["installed_game_list"], serde_json::json!([]));
        assert_eq!(top["attr"]["running_game_list"], serde_json::json!([]));
        assert!(top.get("openid").is_none());
    }
}
