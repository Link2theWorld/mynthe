//! 出错的话，和给程序认的代码放在一起走。
//!
//! 管：把各层的出错换成界面收到的那种样子。
//! 不管：代码本身，各层自己定。

use std::fmt::Display;

use control::DeskError;
use import::{ImportError, Note};
use run::codes::Number;
use run::{FetchError, StartError, TunError, UpdateError};

use crate::age::AgeError;
use crate::prepare::said;

/// 说得出自己是哪种事的。
pub trait Coded {
    fn code(&self) -> &'static str;
    fn text(&self) -> String;
    /// 话里会变的那个数。
    fn number(&self) -> Number {
        None
    }
}

/// 现写的一句。
impl<T: Display> Coded for (&'static str, T) {
    fn code(&self) -> &'static str {
        self.0
    }

    fn text(&self) -> String {
        self.1.to_string()
    }
}

macro_rules! coded {
    ($($kind:ty),*) => {$(
        impl Coded for $kind {
            fn code(&self) -> &'static str {
                <$kind>::code(self)
            }

            fn text(&self) -> String {
                self.to_string()
            }

            fn number(&self) -> Number {
                <$kind>::number(self)
            }
        }
    )*};
}

coded!(FetchError, UpdateError, StartError, DeskError, ImportError);

impl Coded for TunError {
    fn code(&self) -> &'static str {
        run::codes::card(self)
    }

    fn text(&self) -> String {
        self.to_string()
    }
}

/// 读配置时的一条说明。
impl Coded for Note {
    fn code(&self) -> &'static str {
        self.reason()
    }

    fn text(&self) -> String {
        said(self)
    }

    fn number(&self) -> Number {
        self.at().map(|at| ("at", at))
    }
}

impl Coded for AgeError {
    fn code(&self) -> &'static str {
        AgeError::code(*self)
    }

    fn text(&self) -> String {
        self.to_string()
    }
}
