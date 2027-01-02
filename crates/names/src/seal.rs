//! 网站公布的隐藏网站名（ECH）用的公钥，写在它的 HTTPS 记录里（RFC 9848、RFC 9460）。
//!
//! 管：查这条记录，顺着别名找下去，取出公钥。
//! 不管：拿它做什么（在 `line`）。
//!
//! 查的是线路自己的服务器，用的解析服务器和查线路地址时一样。

use std::sync::Arc;

use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::{Name, RData, RecordType};

use crate::engine::Inner;
use crate::wire::normalize_name;
use crate::{NameError, Whose};

/// 别名最多跟几层。
const HOPS: usize = 4;

/// 一条记录说的。
enum Said {
    Key(Vec<u8>),
    Alias(Name),
}

impl Inner {
    /// 没公布是空的。
    pub(crate) async fn sealing(
        self: &Arc<Self>,
        name: &str,
        secret: bool,
    ) -> Result<Option<Vec<u8>>, NameError> {
        let mut name = Name::from_ascii(normalize_name(name)).map_err(|_| NameError::NoSuchName)?;
        name.set_fqdn(true);
        for _ in 0..HOPS {
            let text = name.to_ascii();
            let lower = normalize_name(&text);
            let mut ids = self.ids(self.pick_policy(&lower, Whose::Line)).to_vec();
            if secret {
                ids.retain(|id| self.servers.get(*id).is_some_and(|s| s.is_private()));
                if ids.is_empty() {
                    return Err(NameError::NotPrivate);
                }
            }
            let query = Query::query(name.clone(), RecordType::HTTPS);
            let (answer, _) = self.ask_all(&ids, query).await.ok_or(NameError::NoAnswer)?;
            if answer.metadata.response_code == ResponseCode::NXDomain {
                return Err(NameError::NoSuchName);
            }
            let mut records: Vec<&SVCB> =
                answer.answers.iter().filter_map(|r| https(&r.data)).collect();
            records.sort_by_key(|r| r.svc_priority);
            match records.into_iter().find_map(read) {
                Some(Said::Key(key)) => return Ok(Some(key)),
                Some(Said::Alias(next)) if next != name => name = next,
                _ => return Ok(None),
            }
        }
        Ok(None)
    }
}

fn https(data: &RData) -> Option<&SVCB> {
    if let RData::HTTPS(record) = data { Some(&record.0) } else { None }
}

fn read(record: &SVCB) -> Option<Said> {
    // 优先级是 0 的只是别名（RFC 9460 第 2.4.2 节）。
    if record.svc_priority == 0 {
        return (!record.target_name.is_root()).then(|| Said::Alias(record.target_name.clone()));
    }
    record.svc_params.iter().find_map(|(key, value)| match (key, value) {
        (SvcParamKey::EchConfigList, SvcParamValue::EchConfigList(list)) => {
            Some(Said::Key(list.0.clone()))
        }
        _ => None,
    })
}
