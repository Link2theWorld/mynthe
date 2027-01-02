//! 请求、回答、出错的样子（JSON-RPC 2.0）。

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};

use crate::codes::Coded;
use crate::host::Fault;

#[derive(Deserialize)]
pub struct Request<'a> {
    /// 没有编号的是通知，不用回。
    #[serde(default)]
    pub id: Option<u64>,
    /// 里面有转义时借不了原文，要另存一份。
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    #[serde(borrow, default)]
    pub params: Option<&'a RawValue>,
}

/// 内容哪里不合格。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    /// 是哪种事，界面照它写自己的话。
    pub code: &'static str,
    /// 话里会变的数：第几行、第几个、网站回了几。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<BTreeMap<&'static str, usize>>,
    pub message: String,
    /// 哪个口子开不了，写法和 `engine.state` 的 `faults` 一样。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault: Option<Fault>,
}

impl Issue {
    pub fn new(why: &impl Coded) -> Self {
        let args = why.number().map(|number| BTreeMap::from([number]));
        Self { code: why.code(), args, message: why.text(), fault: None }
    }
}

impl From<Fault> for Issue {
    fn from(fault: Fault) -> Self {
        Self { code: fault.code, args: None, message: fault.message.clone(), fault: Some(fault) }
    }
}

fn joined(issues: &[Issue]) -> String {
    issues.iter().map(|i| &*i.message).collect::<Vec<_>>().join("；")
}

/// 办不成的原因。Myntra 主要看 `kind`，文字是给人看的。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Bad {
    #[error("没有“{name}”")]
    Missing { entity: &'static str, name: String },
    #[error("{}", joined(.0))]
    Rejected(Vec<Issue>),
    /// 内容不合格，而且以前也没有装上过：现在谁来都拒绝。
    #[error("{}", joined(.0))]
    Nothing(Vec<Issue>),
    /// 时机不对，写明现在是什么状态。
    #[error("现在还不能做这件事")]
    Conflict(&'static str),
    #[error("参数不对：{text}")]
    Params { path: String, text: String },
    #[error("没有这种请求：{0}")]
    Unsupported(String),
    #[error("{}", .0.message)]
    Failed(Box<Issue>),
}

impl Bad {
    pub fn missing(entity: &'static str, name: impl Into<String>) -> Self {
        Self::Missing { entity, name: name.into() }
    }

    pub fn rejected(why: impl Coded) -> Self {
        Self::Rejected(vec![Issue::new(&why)])
    }

    pub fn failed(why: impl Coded) -> Self {
        Self::Failed(Issue::new(&why).into())
    }

    /// 核心自己的毛病，和用户写了什么没有关系。
    pub fn internal(why: impl std::fmt::Display) -> Self {
        Self::failed(("internal", why))
    }

    /// 是哪种事。
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing { .. } => "not_found",
            Self::Rejected(issues) | Self::Nothing(issues) => {
                issues.first().map_or("rejected", |i| i.code)
            }
            Self::Conflict(_) => "conflict",
            Self::Params { .. } => "invalid_params",
            Self::Unsupported(_) => "unsupported",
            Self::Failed(issue) => issue.code,
        }
    }

    fn show(&self) -> Value {
        let (code, data) = match self {
            Self::Missing { entity, name } => {
                (-32010, json!({ "kind": "not_found", "entity": entity, "name": name }))
            }
            Self::Rejected(issues) | Self::Nothing(issues) => {
                let mut data = json!({ "kind": "rejected", "issues": issues });
                if let (Self::Nothing(_), Some(data)) = (self, data.as_object_mut()) {
                    data.insert("fellBack".into(), true.into());
                }
                (-32011, data)
            }
            Self::Conflict(state) => (-32012, json!({ "kind": "conflict", "state": state })),
            Self::Params { path, .. } => {
                (-32602, json!({ "kind": "invalid_params", "path": path }))
            }
            Self::Unsupported(method) => {
                (-32601, json!({ "kind": "unsupported", "method": method }))
            }
            Self::Failed(issue) => {
                let mut data = json!({ "kind": "failed", "code": issue.code });
                if let (Some(args), Some(data)) = (&issue.args, data.as_object_mut()) {
                    data.insert("args".into(), json!(args));
                }
                (-32000, data)
            }
        };
        json!({ "code": code, "message": self.to_string(), "data": data })
    }
}

pub type Answer = Result<Value, Bad>;

/// 读参数。出错只说第几个字，不带内容：里面可能有密码。
pub fn read<T: DeserializeOwned>(params: Option<&RawValue>) -> Result<T, Bad> {
    serde_json::from_str(params.map_or("{}", RawValue::get)).map_err(|e| {
        let text = format!("第 {} 个字附近", e.column());
        Bad::Params { path: e.column().to_string(), text }
    })
}

pub fn show(what: impl Serialize) -> Answer {
    serde_json::to_value(what).map_err(|_| Bad::internal("写不成 JSON"))
}

/// 写成一条回答。太长的换成出错：再长 Myntra 会断开，整个核心就停了。
pub fn reply(id: u64, answer: &Answer) -> Vec<u8> {
    match answer {
        Ok(result) if result.is_null() => done(id, &json!({})),
        Ok(result) => done(id, result),
        Err(bad) => {
            let said = json!({ "jsonrpc": "2.0", "id": id, "error": bad.show() });
            serde_json::to_vec(&said).unwrap_or_default()
        }
    }
}

/// 连编号都读不出来时的回答。
pub fn garbled() -> Vec<u8> {
    let error = json!({ "code": -32700, "message": "听不懂", "data": { "kind": "failed" } });
    json!({ "jsonrpc": "2.0", "id": null, "error": error }).to_string().into_bytes()
}

/// 办成了的回答，直接写成文字。几十万条的名单先搭成一棵树要几百兆内存。
pub fn done(id: u64, result: &impl Serialize) -> Vec<u8> {
    #[derive(Serialize)]
    struct Done<'a, T> {
        jsonrpc: &'static str,
        id: u64,
        result: &'a T,
    }
    match serde_json::to_vec(&Done { jsonrpc: "2.0", id, result }) {
        Ok(said) if said.len() <= crate::wire::MOST_OUT => said,
        Ok(_) => reply(id, &Err(Bad::failed(("answer_too_long", "回答太长")))),
        Err(_) => reply(id, &Err(Bad::internal("写不成 JSON"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(answer: Answer) -> Value {
        serde_json::from_slice(&reply(7, &answer)).unwrap()
    }

    #[test]
    fn answers_look_like_the_ones_myntra_knows() {
        assert_eq!(said(Ok(Value::Null)), json!({ "jsonrpc": "2.0", "id": 7, "result": {} }));
        let missing = said(Err(Bad::missing("proxy", "没有")));
        assert_eq!(missing["error"]["code"], -32010);
        assert_eq!(
            missing["error"]["data"],
            json!({ "kind": "not_found", "entity": "proxy", "name": "没有" })
        );
        let rejected = said(Err(Bad::rejected(("no", "不行"))));
        assert_eq!(
            rejected["error"]["data"]["issues"],
            json!([{ "code": "no", "message": "不行" }])
        );
        let known = said(Err(Bad::failed(import::ImportError::Syntax { line: 3 })));
        assert_eq!(
            known["error"]["data"],
            json!({ "kind": "failed", "code": "syntax", "args": { "line": 3 } })
        );
        let long = said(Ok(json!({ "x": "a".repeat(crate::wire::MOST_OUT) })));
        assert_eq!(long["error"]["data"]["kind"], "failed");
    }

    /// 参数里可能有密码，出错时不许带出来。
    #[test]
    fn bad_params_do_not_leak() {
        #[derive(Debug, Deserialize)]
        struct One {
            #[allow(dead_code)]
            group: String,
        }
        let raw: Box<RawValue> = serde_json::from_str(r#"{"group":12345,"x":"secret"}"#).unwrap();
        let bad = read::<One>(Some(&raw)).unwrap_err();
        assert!(!bad.to_string().contains("12345") && !bad.to_string().contains("secret"));
    }
}
