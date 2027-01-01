//! 对照 `conversions.json`（另一个核心对同一批假样本的输出） 与 23 份样本文件的逐条核对测试。

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::{Map, Value};

use crate::share::{Raw, decode_link, encode_link, lines_of, outline};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn load_recorded_json() -> Value {
    let path = repo_root().join("crates/import/src/share/tests/conversions.json");
    let text = std::fs::read_to_string(&path).expect("读取样例 JSON 失败");
    serde_json::from_str(&text).expect("解析样例 JSON 失败")
}

/// 样例 `decodeLinks` 中我们故意做得比Concord更好的 10 条及原因表。
const BETTER_DECODE_CASES: &[(usize, &str)] = &[
    (3, "HY2 保留 mport -> ports 与 hop-interval，Concord 把这两项丢了"),
    (10, "Naive 保留 insecure=1 -> skip-cert-verify: true，Concord 悄悄丢了"),
    (11, "Naive 识别 servername 别名写入 sni，Concord 只认 sni 导致 IPv6 缺域名"),
    (16, "SS v2ray-plugin 保留 skip-cert-verify=true，Concord 丢了"),
    (20, "Trojan 识别 peer 别名写入 sni，Concord 丢了"),
    (21, "Trojan 保留 security=reality 的 reality-opts（pbk/sid），Concord 丢了"),
    (23, "VLESS WS 不凭空捏造过时的 User-Agent 头（原链接里没有）"),
    (25, "VLESS XHTTP 保留 allowInsecure=1 -> skip-cert-verify: true，Concord 丢了"),
    (26, "VLESS HTTPUpgrade 不凭空捏造过时的 User-Agent 头（原链接里没有）"),
    (30, "有效 wireguard:// 链接正确解出配置，Concord 回空"),
];

#[test]
fn decode_links_matches_sample_with_documented_improvements() {
    let data = load_recorded_json();
    let cases = data["decodeLinks"].as_array().expect("缺少 decodeLinks");
    assert_eq!(cases.len(), 33);

    let expected_diffs: BTreeSet<usize> = BETTER_DECODE_CASES.iter().map(|(i, _)| *i).collect();
    let mut actual_diffs = BTreeSet::new();

    for (idx, item) in cases.iter().enumerate() {
        let link = item["链接"].as_str().unwrap();
        let sample_list = item["结果"].as_array().unwrap();
        let got = decode_link(link);
        let got_vals: Vec<Value> = got.iter().cloned().map(Value::Object).collect();

        if got_vals == *sample_list {
            assert!(!expected_diffs.contains(&idx), "第 {idx} 条本应优于样例却未体现: {link}");
            continue;
        }
        actual_diffs.insert(idx);
        assert!(
            expected_diffs.contains(&idx),
            "第 {idx} 条与样例不一致但未登记在改进表:\n链接: {link}\n样例: {sample_list:?}\n实际: {got_vals:?}"
        );
        verify_improved_decode(idx, sample_list, &got);
    }
    assert_eq!(actual_diffs, expected_diffs, "实际差异索引与登记表不一致");
}

fn verify_improved_decode(idx: usize, sample_list: &[Value], got: &[Raw]) {
    assert_eq!(got.len(), 1, "第 {idx} 条改进用例应解出 1 条线路");
    let raw = &got[0];
    if idx == 30 {
        assert_eq!(raw["name"], "e");
        assert_eq!(raw["type"], "wireguard");
        assert_eq!(raw["server"], "a.example");
        assert_eq!(raw["port"], "51820");
        assert_eq!(raw["private-key"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(raw["public-key"], "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=");
        assert_eq!(raw["ip"], "10.0.0.2/32");
        assert_eq!(raw["udp"], true);
        return;
    }

    let mut normalized = raw.clone();
    let mut expected = sample_list[0].as_object().unwrap().clone();
    match idx {
        3 => {
            assert_eq!(normalized.remove("ports"), Some(Value::String("10000-10010".into())));
            assert_eq!(normalized.remove("hop-interval"), Some(Value::Number(20u64.into())));
        }
        10 => {
            assert_eq!(normalized.remove("skip-cert-verify"), Some(Value::Bool(true)));
        }
        11 => {
            assert_eq!(normalized.remove("sni"), Some(Value::String("nv5.example".into())));
        }
        16 => {
            let opts = normalized.get_mut("plugin-opts").and_then(Value::as_object_mut).unwrap();
            assert_eq!(opts.remove("skip-cert-verify"), Some(Value::Bool(true)));
        }
        20 => {
            assert_eq!(normalized.remove("sni"), Some(Value::String("peer.tr2.example".into())));
        }
        21 => {
            let ro = normalized.remove("reality-opts").unwrap();
            assert_eq!(ro["public-key"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            assert_eq!(ro["short-id"], "0102");
        }
        23 | 26 => {
            // 除掉样例里捏造的 User-Agent 后，其余每个字段都完全一样。
            let hdrs = expected["ws-opts"]["headers"].as_object_mut().unwrap();
            assert!(hdrs.remove("User-Agent").is_some());
        }
        25 => {
            assert_eq!(normalized.remove("skip-cert-verify"), Some(Value::Bool(true)));
        }
        _ => panic!("未处理的改进索引 {idx}"),
    }
    assert_eq!(normalized, expected, "第 {idx} 条除登记改进项外其余字段应与样例完全一致");
}

#[test]
fn encode_links_sample_all_roundtrip() {
    let data = load_recorded_json();
    let cases = data["encodeLinks"].as_array().expect("缺少 encodeLinks");
    assert_eq!(cases.len(), 26);

    for (idx, item) in cases.iter().enumerate() {
        let mut expected = item["线路"].as_object().unwrap().clone();
        let encoded = encode_link(&expected).unwrap_or_else(|| panic!("第 {idx} 条编码失败"));
        let decoded = decode_link(&encoded);
        assert_eq!(decoded.len(), 1, "第 {idx} 条编码后再解码应得 1 条: {encoded}");

        // 样例里的两条 VLESS WS/HTTPUpgrade 带了Concord捏造的 User-Agent，链接格式不承载该头。
        if let Some(ws) = expected.get_mut("ws-opts").and_then(Value::as_object_mut)
            && let Some(hdrs) = ws.get_mut("headers").and_then(Value::as_object_mut)
        {
            hdrs.remove("User-Agent");
        }
        assert_eq!(decoded[0], expected, "第 {idx} 条来回换算不一致: {encoded}");
    }
}

#[test]
fn outline_and_lines_of_match_all_23_sample_files() {
    let data = load_recorded_json();
    let whole = data["整份"].as_object().expect("缺少 整份");
    let sample_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/samples");
    assert_eq!(whole.len(), 23);

    for (filename, entry) in whole {
        let bytes = std::fs::read(sample_dir.join(filename))
            .unwrap_or_else(|e| panic!("读样本 {filename} 失败: {e}"));
        let got = outline(&bytes).unwrap_or_else(|e| panic!("outline({filename}) 失败: {e}"));

        let ins = &entry["profile.inspect"];
        let pre = &entry["profile.preview"];
        if ins.get("出错").is_some() {
            // 20 与 21 号样本Concord读报错，我们的宽松解析能正常产出概要。
            assert!(!got.lines.is_empty(), "{filename} 应读出线路");
            assert_eq!(got.digest.len(), 64);
            if filename == "21_mixed_bad_and_unsupported.yaml" {
                let pre_lines = extract_pair_list(pre["proxies"].as_array().unwrap());
                assert_eq!(got.lines, pre_lines);
            }
            continue;
        }

        assert_eq!(got.digest, ins["digest"].as_str().unwrap(), "{filename} digest 不一致");
        assert_eq!(got.lines.len(), ins["proxies"].as_u64().unwrap() as usize, "{filename} lines");
        assert_eq!(
            got.groups.len(),
            ins["proxyGroups"].as_u64().unwrap() as usize,
            "{filename} groups"
        );
        assert_eq!(got.rules, ins["rules"].as_u64().unwrap() as usize, "{filename} rules");

        let want_match: Vec<String> = ins["matchRules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(got.match_rules, want_match, "{filename} match_rules");

        let want_lines = extract_pair_list(pre["proxies"].as_array().unwrap());
        let want_groups = extract_pair_list(pre["proxyGroups"].as_array().unwrap());
        assert_eq!(got.lines, want_lines, "{filename} lines 名称类型列表");
        assert_eq!(got.groups, want_groups, "{filename} groups 名称类型列表");
        assert_eq!(got.settings, ins["config"], "{filename} settings 与样例不一致");

        // 同时验证 lines_of 对所有 23 份文件（Clash YAML / Clash JSON / SIP008）都能认。
        let extracted =
            lines_of(&bytes).unwrap_or_else(|e| panic!("lines_of({filename}) 失败: {e}"));
        if filename == "23_sip008.json" {
            assert_eq!(extracted.len(), 3);
            assert_eq!(extracted[0]["name"], "SIP008-香港");
            assert_eq!(extracted[1]["plugin"], "v2ray-plugin");
        } else {
            assert_eq!(extracted.len(), got.lines.len(), "{filename} lines_of 条数");
        }
    }

    // 确认 Clash 原样给出线路、不增不减。
    let s01 = std::fs::read(sample_dir.join("01_basic_ss_select.yaml")).unwrap();
    let list = lines_of(&s01).unwrap();
    let first: &Map<String, Value> = &list[0];
    assert_eq!(first["name"], "香港-SS2022");
    assert_eq!(first["port"], 8388);
    assert_eq!(first.len(), 7);
}

fn extract_pair_list(arr: &[Value]) -> Vec<(String, String)> {
    arr.iter()
        .map(|v| (v["name"].as_str().unwrap().to_string(), v["type"].as_str().unwrap().to_string()))
        .collect()
}
