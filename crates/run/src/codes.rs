//! 每种出错给程序认的代码。界面照代码写自己的话、别的语言。
//!
//! 代码定了就不改；新加一种出错，不写代码就编译不过。

use std::io;

use hello::{CertError, HelloError};
use intake::BadAsk;
use line::LineError;
use model::Why;
use names::NameError;
use route::RouteError;
use system::tun::TunError;
use web::WebError;

use crate::{FetchError, SetupError, StartError, Trouble, UpdateError};

/// 话里会变的那个数：是什么数，和多少。
pub type Number = Option<(&'static str, usize)>;

impl Trouble {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Ask(why) => match why {
                BadAsk::Garbled => "request_invalid",
                BadAsk::Unsupported => "request_unsupported",
                BadAsk::Login => "login_needed",
                BadAsk::Slow => "timeout",
                BadAsk::Gone(_) => "connection_closed",
            },
            Self::Refused(why) => refused(*why),
            Self::Line(why) => line(why),
            Self::Direct(why) | Self::Relay(why) => system(why),
        }
    }
}

fn refused(why: Why) -> &'static str {
    match why {
        Why::NoPick => "no_proxy_selected",
        Why::PickGone => "proxy_missing",
        Why::NoRule => "no_rule",
        Why::Rule => "blocked_by_rule",
        Why::SetMissing => "rule_unsure",
        Why::NoAddress => "name_not_found",
        Why::AllDown => "group_all_down",
        Why::NoDatagram => "udp_unsupported",
        Why::Loop => "loop",
        Why::Private => "private_address_blocked",
        Why::Full => "out_of_capacity",
    }
}

fn line(why: &LineError) -> &'static str {
    match why {
        LineError::Dial(why) => system(why),
        LineError::Hello(why) => handshake(why),
        LineError::Auth => "login_rejected",
        LineError::Target => "target_unreachable",
        LineError::Protocol(_) => "server_protocol_error",
        LineError::Closed => "connection_closed",
        LineError::Timeout => "timeout",
        LineError::NoDatagram => "udp_unsupported",
    }
}

fn handshake(why: &HelloError) -> &'static str {
    match why {
        HelloError::Io(why) => system(why),
        HelloError::Shape(_) | HelloError::Crypto => "internal",
        HelloError::Peer(_) => "handshake_invalid",
        HelloError::Alert(_) => "handshake_refused",
        HelloError::NotReality => "reality_mismatch",
        HelloError::Cert(CertError::Broken) => "certificate_broken",
        HelloError::Cert(CertError::Expired) => "certificate_expired",
        HelloError::Cert(CertError::WrongName) => "certificate_wrong_name",
        HelloError::Cert(CertError::Untrusted) => "certificate_untrusted",
        HelloError::Cert(CertError::WrongPin) => "certificate_wrong_pin",
        HelloError::Hidden(_) => "ech_key_rejected",
        HelloError::Timeout => "timeout",
    }
}

/// 系统说的。
pub fn system(why: &io::Error) -> &'static str {
    use io::ErrorKind as Kind;
    if let Some(why) = why.get_ref().and_then(|e| e.downcast_ref::<NameError>()) {
        return name(*why);
    }
    match why.kind() {
        Kind::TimedOut => "timeout",
        Kind::ConnectionRefused => "connection_refused",
        Kind::ConnectionReset
        | Kind::ConnectionAborted
        | Kind::NotConnected
        | Kind::BrokenPipe
        | Kind::UnexpectedEof => "connection_closed",
        Kind::HostUnreachable | Kind::NetworkUnreachable | Kind::NetworkDown => {
            "network_unreachable"
        }
        Kind::AddrInUse => "address_in_use",
        Kind::AddrNotAvailable => "address_not_available",
        Kind::PermissionDenied | Kind::ReadOnlyFilesystem => "permission_denied",
        Kind::NotFound => "not_found",
        Kind::StorageFull | Kind::QuotaExceeded => "disk_full",
        _ => "system_error",
    }
}

/// 查域名没查成。
pub fn name(why: NameError) -> &'static str {
    match why {
        NameError::NoSuchName => "name_not_found",
        NameError::NoAddress => "name_without_address",
        NameError::NoAnswer => "resolver_no_answer",
        NameError::UnknownFake => "fake_ip_unknown",
        NameError::NotPrivate => "resolver_not_private",
    }
}

fn web(why: &WebError) -> &'static str {
    match why {
        WebError::Url => "url_invalid",
        WebError::Hello(why) => handshake(why),
        WebError::Closed => "connection_closed",
        WebError::Protocol(_) => "server_protocol_error",
        WebError::TooBig => "too_big",
    }
}

fn route(why: &RouteError) -> &'static str {
    match why {
        RouteError::Rule { .. } | RouteError::When(_) => "rule_invalid",
        RouteError::Set { .. } => "rule_set_invalid",
    }
}

fn route_number(why: &RouteError) -> Number {
    match why {
        RouteError::Rule { at, .. } | RouteError::Set { at, .. } => Some(("at", *at)),
        RouteError::When(_) => None,
    }
}

impl FetchError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Way(why) => why.code(),
            Self::Web(why) => web(why),
            Self::Status(_) => "http_status",
            Self::Redirects => "too_many_redirects",
            Self::Timeout => "timeout",
            Self::Content(_) => "content_invalid",
            Self::Save(_) => "save_failed",
            Self::Read(_) => "read_failed",
        }
    }

    pub fn number(&self) -> Number {
        match self {
            Self::Status(status) => Some(("status", usize::from(*status))),
            _ => None,
        }
    }
}

impl UpdateError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoSet => "rule_set_missing",
            Self::Fetch(why) => why.code(),
        }
    }

    pub fn number(&self) -> Number {
        match self {
            Self::NoSet => None,
            Self::Fetch(why) => why.number(),
        }
    }
}

/// 虚拟网卡开不了。
pub fn card(why: &TunError) -> &'static str {
    match why {
        TunError::Denied => "permission_denied",
        TunError::Taken(_) => "card_name_taken",
        TunError::Renamed(_) => "card_renamed",
        TunError::Missing(_) => "system_component_missing",
        TunError::NoFilter => "filter_service_off",
        TunError::System(..) if why.denied() => "permission_denied",
        TunError::System(..) => "card_failed",
    }
}

impl StartError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Listen(_, why) | Self::Take(_, why) => system(why),
            #[cfg(feature = "server")]
            Self::Serve(..) => "server_setting_invalid",
            #[cfg(feature = "server")]
            Self::ServePort(_, why) => system(why),
            #[cfg(feature = "server")]
            Self::Mesh(_) => "mesh_failed",
            #[cfg(not(feature = "server"))]
            Self::NotServer => "standalone_only",
            Self::Tun(why) => card(why),
            Self::Setup(why) => match why {
                SetupError::Line(..) => "proxy_invalid",
                SetupError::Route(why) => route(why),
                SetupError::Names(_) => "resolver_invalid",
                SetupError::File(_) => "read_failed",
                SetupError::Broken => "internal",
            },
        }
    }

    pub fn number(&self) -> Number {
        match self {
            Self::Listen(at, _) | Self::Take(at, _) => Some(("at", *at)),
            #[cfg(feature = "server")]
            Self::Serve(at, _) | Self::ServePort(at, _) => Some(("at", *at)),
            Self::Setup(SetupError::Line(at, _)) => Some(("at", *at)),
            Self::Setup(SetupError::Route(why)) => route_number(why),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_system_says_is_told_apart() {
        let no_name = io::Error::other(NameError::NoSuchName);
        assert_eq!(Trouble::Direct(no_name).code(), "name_not_found");
        let gone = Trouble::Line(LineError::Dial(std::sync::Arc::new(
            io::ErrorKind::ConnectionRefused.into(),
        )));
        assert_eq!(gone.code(), "connection_refused");
        let late = FetchError::Status(404);
        assert_eq!((late.code(), late.number()), ("http_status", Some(("status", 404))));
    }
}
