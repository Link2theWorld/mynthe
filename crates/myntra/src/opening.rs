//! 开和关的时候换什么：整份计划，还是只有口子。

use model::{Doors, Draft, Listen, TunSpec, WebSpec};

/// 要换上的：整份都换，或者只开口子。
#[derive(Clone)]
pub enum What {
    Draft(Box<Draft>),
    Doors(Doors),
}

pub type DoorsIn<'a> =
    (&'a mut Vec<Listen>, &'a mut Option<TunSpec>, Option<&'a mut Option<WebSpec>>);

impl What {
    pub fn doors(&mut self) -> DoorsIn<'_> {
        match self {
            Self::Draft(all) => (&mut all.listen, &mut all.tun, Some(&mut all.web)),
            Self::Doors(doors) => (&mut doors.listen, &mut doors.tun, None),
        }
    }
}

/// 只开口子就够了的，才有：别的要开的都没写，口子也没有单独指定去处。
pub fn doors(draft: &Draft) -> Option<Doors> {
    let plain = draft.take.is_empty()
        && draft.serve.is_empty()
        && draft.mesh.is_none()
        && draft.web.is_none()
        && draft.listen.iter().all(|l| l.to.is_none());
    plain.then(|| Doors { listen: draft.listen.clone(), tun: draft.tun.clone() })
}

/// 关着的时候：不开任何口子。
pub fn rest(draft: &mut Draft) {
    draft.listen.clear();
    draft.take.clear();
    draft.serve.clear();
    (draft.mesh, draft.tun, draft.web) = (None, None, None);
}
