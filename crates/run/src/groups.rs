//! 线路组：现在用哪一条。
//!
//! 规矩：手选的组没选、选的没了，就是拒绝。自动挑的组只在写明的成员里挑，
//! 要测过、通了才用；都不通也是拒绝。任何情况都不会用到没写明的路。

use std::collections::{HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use model::{GroupId, GroupSpec, How, LineId, Picked, Probe, Spread, To, Way, Why};
use tokio::time::Instant;

use crate::health::{Health, State};
use crate::view::PickError;

/// 组套组最多走几层。读计划时已经限过更小的数，这里只是防止转圈。
const DEPTH: usize = 20;

pub(crate) struct Groups {
    list: Vec<Group>,
    health: Arc<Health>,
    born: Instant,
    /// 手选换过几次。
    picks: AtomicU64,
}

struct Group {
    spec: GroupSpec,
    probe: Probe,
    url: Arc<str>,
    picked: Mutex<Picked>,
    /// 最快的那种：现在用着谁。
    now: Mutex<Option<Way>>,
    /// 自动挑的组上次对外呈现的成员，用来发现自动组换了人。
    last_auto: Mutex<Option<To>>,
    turn: AtomicUsize,
    /// 成员们的状态，和它是第几版的。没有新结果就不重算：一组几百条，组里还套组。
    members: Mutex<(Version, Arc<[Member]>)>,
    /// 最后一次有人用是启动后第几秒，从没用过是 0。
    used: AtomicU64,
}

/// 测速结果的版本和手选的版本，有一个变了就要重算。
type Version = Option<(u64, u64)>;
/// 一个成员、它现在落到哪条路上、那条路通不通。
type Member = (To, Option<Way>, State);

/// 给“分摊”用的：同一个键固定走同一条。
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Keys {
    pub site: u64,
    pub source: u64,
}

/// 看一眼的结果。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Look {
    /// 定下来了。`auto` 表示路上经过自动挑的组，这条不通时可以换一条再试。
    Settled { way: Way, auto: bool },
    /// 这一组还没有结果，要先测。
    Test(GroupId),
    /// 这一组上次测下来都不通。
    Down(GroupId),
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Groups {
    pub fn new(specs: Vec<GroupSpec>, health: Arc<Health>) -> Self {
        let one = |spec: GroupSpec| {
            let probe = spec.probe.clone().unwrap_or_default();
            let url = Arc::from(&*probe.url);
            let picked = Mutex::new(spec.picked);
            Group {
                spec,
                probe,
                url,
                picked,
                now: Mutex::default(),
                last_auto: Mutex::default(),
                members: Mutex::new((None, Arc::default())),
                turn: AtomicUsize::new(0),
                used: AtomicU64::new(0),
            }
        };
        let list = specs.into_iter().map(one).collect();
        Self { list, health, born: Instant::now(), picks: AtomicU64::new(0) }
    }

    fn get(&self, id: GroupId) -> Option<&Group> {
        self.list.get(id.0 as usize)
    }

    pub fn name(&self, id: GroupId) -> Option<&str> {
        self.get(id).map(|g| &*g.spec.name)
    }

    /// 自动挑的组现在会用哪个成员。只看，不算有人在用。
    pub fn current(&self, id: GroupId) -> Option<To> {
        let group = self.get(id)?;
        if let How::Spread(_) = group.spec.how {
            return None; // 每个目标都不一样，没有“现在这条”
        }
        match self.choose(group, Keys::default()) {
            Choice::Use(to) => Some(to),
            Choice::Wait | Choice::None => None,
        }
    }

    pub fn find(&self, name: &str) -> Option<GroupId> {
        let at = self.list.iter().position(|g| *g.spec.name == *name)?;
        u32::try_from(at).ok().map(GroupId)
    }

    pub fn specs(&self) -> impl Iterator<Item = (GroupId, &GroupSpec, Picked)> {
        self.list.iter().zip(0..).map(|(g, at)| (GroupId(at), &g.spec, *lock(&g.picked)))
    }

    /// 人来选。只能选成员里有的。返回真表示真的换了选中项。
    pub fn pick(&self, id: GroupId, to: To) -> Result<bool, PickError> {
        let group = self.get(id).filter(|g| g.spec.how == How::Pick).ok_or(PickError::NoGroup)?;
        group.spec.members.contains(&to).then_some(()).ok_or(PickError::NoMember)?;
        let mut slot = lock(&group.picked);
        let changed = *slot != Picked::One(to);
        *slot = Picked::One(to);
        drop(slot);
        if changed {
            self.picks.fetch_add(1, Relaxed);
        }
        Ok(changed)
    }

    /// 检查所有自动挑的组有没有换人，并更新记录。有任意一组换了人就返回真。
    pub fn sync_auto(&self) -> bool {
        let mut switched = false;
        for (at, group) in self.list.iter().enumerate() {
            if !matches!(group.spec.how, How::First | How::Fastest { .. }) {
                continue;
            }
            let Ok(id) = u32::try_from(at).map(GroupId) else { continue };
            let next = self.current(id);
            let mut prev = lock(&group.last_auto);
            if *prev != next {
                *prev = next;
                switched = true;
            }
        }
        switched
    }

    /// 有人要用：这个去处现在走哪条路。
    pub fn look(&self, to: To, keys: Keys) -> Look {
        self.walk(to, keys, true)
    }

    fn walk(&self, mut to: To, keys: Keys, in_use: bool) -> Look {
        let mut auto = false;
        for _ in 0..DEPTH {
            let settled = |way| Look::Settled { way, auto };
            let id = match to {
                To::Direct => return settled(Way::Direct),
                To::Refuse => return settled(Way::Refuse(Why::Rule)),
                To::Line(id) => return settled(Way::Line(id)),
                To::Group(id) => id,
            };
            let Some(group) = self.get(id) else { return settled(Way::Refuse(Why::PickGone)) };
            if in_use {
                group.used.store(self.born.elapsed().as_secs() + 1, Relaxed);
            }
            if group.spec.how == How::Pick {
                match *lock(&group.picked) {
                    Picked::Nothing => return settled(Way::Refuse(Why::NoPick)),
                    Picked::Gone => return settled(Way::Refuse(Why::PickGone)),
                    Picked::One(next) => to = next,
                }
                continue;
            }
            auto = true;
            match self.choose(group, keys) {
                Choice::Use(next) => to = next,
                Choice::Wait => return Look::Test(id),
                Choice::None => return Look::Down(id),
            }
        }
        Look::Settled { way: Way::Refuse(Why::PickGone), auto }
    }

    /// 自动挑的组挑哪个成员。
    fn choose(&self, group: &Group, keys: Keys) -> Choice {
        let states = self.states(group);
        if let How::First = group.spec.how {
            for (member, _, state) in &*states {
                match state {
                    State::Up(_) => return Choice::Use(*member),
                    State::Unknown => return Choice::Wait,
                    State::Down => {}
                }
            }
            return Choice::None;
        }
        let up = states.iter().filter_map(|(m, way, s)| match s {
            State::Up(delay) => way.map(|way| (*m, way, *delay)),
            _ => None,
        });
        let up: Vec<_> = up.collect();
        if up.is_empty() {
            let waiting = states.iter().any(|(_, _, s)| *s == State::Unknown);
            return if waiting { Choice::Wait } else { Choice::None };
        }
        let found = match group.spec.how {
            How::Fastest { margin_ms } => fastest(&group.now, &up, margin_ms),
            How::Spread(by) => spread(&group.turn, &up, by, keys),
            How::Pick | How::First => None,
        };
        found.map_or(Choice::None, Choice::Use)
    }

    fn states(&self, group: &Group) -> Arc<[Member]> {
        // 先记版本再看结果：中途来了新的，下次会发现版本对不上，再算一遍。
        let version = Some((self.health.version(), self.picks.load(Relaxed)));
        let kept = lock(&group.members).clone();
        if kept.0 == version {
            return kept.1;
        }
        let member = |m: &To| {
            let way = self.peek(*m);
            (*m, way, self.state(way, &group.url))
        };
        let states: Arc<[Member]> = group.spec.members.iter().map(member).collect();
        *lock(&group.members) = (version, states.clone());
        states
    }

    /// 一个成员现在会落到哪条路上，只看不等。里面的组自己还没测出来时是空的。
    pub fn peek(&self, member: To) -> Option<Way> {
        match self.walk(member, Keys::default(), false) {
            Look::Settled { way, .. } => Some(way),
            Look::Down(_) => Some(Way::Refuse(Why::AllDown)),
            Look::Test(_) => None,
        }
    }

    fn state(&self, way: Option<Way>, url: &Arc<str>) -> State {
        match way {
            None => State::Unknown,
            Some(Way::Refuse(_)) => State::Down,
            Some(way) => self.health.state(way, url),
        }
    }

    /// 要知道这一组该用谁，得测哪些路、各照哪一组写的办法测。
    /// 里面套着自动挑的组时，那一组自己也要先有结果。
    pub fn targets(&self, id: GroupId) -> Vec<(Way, GroupId)> {
        let (mut out, mut done) = (Vec::new(), HashSet::new());
        let mut tested = HashSet::new();
        // 走到哪里、是替哪一组走的。
        let mut todo = VecDeque::from([(To::Group(id), id)]);
        while let Some((to, asker)) = todo.pop_front() {
            if !done.insert((to, asker)) {
                continue;
            }
            let way = match to {
                To::Refuse => continue,
                To::Direct => Way::Direct,
                To::Line(id) => Way::Line(id),
                To::Group(inner) => {
                    let Some(group) = self.get(inner) else { continue };
                    let picked = *lock(&group.picked);
                    match (group.spec.how, picked) {
                        // 手选的组只会走选中的那条，别的不用测。
                        (How::Pick, Picked::One(next)) if inner != id => {
                            todo.push_back((next, asker));
                        }
                        (How::Pick, _) if inner != id => {}
                        _ => {
                            todo.extend(group.spec.members.iter().map(|m| (*m, asker)));
                            todo.push_back((to, inner));
                        }
                    }
                    continue;
                }
            };
            // 网址相同的结果可以共用，不用测两遍。
            if let Some(group) = self.get(asker)
                && tested.insert((way, group.url.clone()))
            {
                out.push((way, asker));
            }
        }
        out
    }

    pub fn probe(&self, id: GroupId) -> Option<(&Probe, &Arc<str>)> {
        self.get(id).map(|g| (&g.probe, &g.url))
    }

    /// 要定时测的组：自动挑的，或者手选但写明了怎么测的。
    pub fn timed(&self) -> impl Iterator<Item = (GroupId, Duration)> {
        let numbered = self.list.iter().zip(0..);
        numbered.filter(|(g, _)| g.probe.every_s > 0).filter_map(|(g, at)| {
            let auto = g.spec.how != How::Pick || g.spec.probe.is_some();
            auto.then(|| (GroupId(at), Duration::from_secs(g.probe.every_s)))
        })
    }

    /// 最近有没有人用。没写“没人用就不测”的一律算有。
    pub fn in_use(&self, id: GroupId, within: Duration) -> bool {
        let Some(g) = self.get(id) else { return false };
        let used = g.used.load(Relaxed);
        !g.probe.only_when_used
            || used > 0 && self.born.elapsed().as_secs() < used + within.as_secs()
    }

    /// 从 `to` 走到 `way` 经过了哪几个组，外面的在前。走不到就是空的。
    pub fn path(&self, to: To, way: Way) -> Vec<GroupId> {
        let (mut todo, mut done) = (vec![(to, Vec::new())], HashSet::new());
        while let Some((to, mut path)) = todo.pop() {
            match to {
                To::Direct if way == Way::Direct => return path,
                To::Line(id) if way == Way::Line(id) => return path,
                To::Group(id) if done.insert(id) => {
                    let Some(group) = self.get(id) else { continue };
                    path.push(id);
                    match (group.spec.how, *lock(&group.picked)) {
                        (How::Pick, Picked::One(next)) => todo.push((next, path)),
                        (How::Pick, _) => {}
                        _ => {
                            let members = group.spec.members.iter().rev();
                            todo.extend(members.map(|m| (*m, path.clone())));
                        }
                    }
                }
                _ => {}
            }
        }
        Vec::new()
    }

    /// 从 `to` 可能落到哪些线路上。手选的组只算选中的，自动挑的每个成员都算。
    pub fn lines(&self, to: To) -> Vec<LineId> {
        let (mut todo, mut done, mut out) = (vec![to], HashSet::new(), Vec::new());
        while let Some(to) = todo.pop() {
            match to {
                To::Direct | To::Refuse => {}
                To::Line(id) => out.push(id),
                To::Group(id) => {
                    let Some(g) = self.get(id).filter(|_| done.insert(id)) else { continue };
                    match (g.spec.how, *lock(&g.picked)) {
                        (How::Pick, Picked::One(next)) => todo.push(next),
                        (How::Pick, _) => {}
                        _ => todo.extend(&g.spec.members),
                    }
                }
            }
        }
        out
    }

    /// 一条连接走着 `way`，新的规则说去 `to`：还算不算数。
    /// 自动挑的组里只要还有这条路就算数，不因为测速结果变了就断开正在用的连接。
    pub fn allows(&self, to: To, way: Way) -> bool {
        let (mut todo, mut done) = (vec![to], HashSet::new());
        while let Some(to) = todo.pop() {
            let found = match to {
                To::Direct => way == Way::Direct,
                To::Refuse => false,
                To::Line(id) => way == Way::Line(id),
                To::Group(id) => {
                    let Some(g) = self.get(id).filter(|_| done.insert(id)) else { continue };
                    let picked = *lock(&g.picked);
                    match (g.spec.how, picked) {
                        (How::Pick, Picked::One(next)) => todo.push(next),
                        (How::Pick, _) => {}
                        _ => todo.extend(&g.spec.members),
                    }
                    false
                }
            };
            if found {
                return true;
            }
        }
        false
    }
}

enum Choice {
    Use(To),
    Wait,
    None,
}

type Up = (To, Way, Duration);

/// 正在用的那条还通，而且没有比最快的慢过 `margin`，就接着用，免得来回跳。
fn fastest(now: &Mutex<Option<Way>>, up: &[Up], margin_ms: u32) -> Option<To> {
    let best = up.iter().min_by_key(|(_, _, delay)| *delay)?;
    let mut now = lock(now);
    let margin = Duration::from_millis(margin_ms.into());
    let current = up.iter().find(|(_, way, _)| Some(*way) == *now);
    let keep = current.filter(|(_, _, delay)| *delay <= best.2 + margin);
    let (member, way, _) = keep.unwrap_or(best);
    *now = Some(*way);
    Some(*member)
}

/// 同一个键对每条线路各算一个分，分最高的那条中选：少了一条线路，
/// 只有原来走它的那些会换，别的不动。
fn spread(turn: &AtomicUsize, up: &[Up], by: Spread, keys: Keys) -> Option<To> {
    let score = |way: &Way| {
        let mut h = DefaultHasher::new();
        keys.site.hash(&mut h);
        if by == Spread::SourceAndSite {
            keys.source.hash(&mut h);
        }
        way.hash(&mut h);
        h.finish()
    };
    let found = match by {
        Spread::Turn => up.get(turn.fetch_add(1, Relaxed) % up.len()),
        _ => up.iter().max_by_key(|(_, way, _)| score(way)),
    };
    found.map(|(member, _, _)| *member)
}

#[cfg(test)]
mod tests {
    use model::LineId;

    use super::*;

    fn line(n: u8) -> To {
        To::Line(LineId::parse(&format!("{n:032x}")).unwrap())
    }

    fn way(n: u8) -> Way {
        let To::Line(id) = line(n) else { panic!() };
        Way::Line(id)
    }

    fn group(how: How, members: Vec<To>) -> GroupSpec {
        GroupSpec { name: "".into(), how, picked: Picked::Nothing, members, probe: None }
    }

    fn groups(specs: Vec<GroupSpec>) -> Groups {
        Groups::new(specs, Arc::new(Health::new()))
    }

    fn note(groups: &Groups, n: u8, ms: Option<u64>) {
        let url = groups.list[0].url.clone();
        groups.health.note(way(n), &url, ms.map(Duration::from_millis));
    }

    fn look(groups: &Groups, id: u32) -> Look {
        groups.look(To::Group(GroupId(id)), Keys::default())
    }

    fn auto(n: u8) -> Look {
        Look::Settled { way: way(n), auto: true }
    }

    #[test]
    fn fastest_stays_put_until_clearly_beaten() {
        let g = groups(vec![group(How::Fastest { margin_ms: 50 }, vec![line(1), line(2)])]);
        assert_eq!(look(&g, 0), Look::Test(GroupId(0)));
        note(&g, 1, Some(100));
        assert_eq!(look(&g, 0), auto(1));
        note(&g, 2, Some(60));
        assert_eq!(look(&g, 0), auto(1));
        note(&g, 2, Some(40));
        assert_eq!(look(&g, 0), auto(2));
        note(&g, 2, None);
        assert_eq!(look(&g, 0), auto(1));
        note(&g, 1, None);
        assert_eq!(look(&g, 0), Look::Down(GroupId(0)));
    }

    #[test]
    fn first_waits_for_the_ones_before_it() {
        let g = groups(vec![group(How::First, vec![line(1), line(2)])]);
        // 排在前面的还没测出来，不能先用后面的。
        note(&g, 2, Some(1));
        assert_eq!(look(&g, 0), Look::Test(GroupId(0)));
        note(&g, 1, None);
        assert_eq!(look(&g, 0), auto(2));
        note(&g, 1, Some(900));
        assert_eq!(look(&g, 0), auto(1));
    }

    #[test]
    fn spread_moves_only_those_whose_line_is_gone() {
        let g = groups(vec![group(How::Spread(Spread::Site), (1..=5).map(line).collect())]);
        (1..=5).for_each(|n| note(&g, n, Some(10)));
        let all = |g: &Groups| -> Vec<Look> {
            let keys = (0..500).map(|site| Keys { site, source: site });
            keys.map(|k| g.look(To::Group(GroupId(0)), k)).collect()
        };
        let before = all(&g);
        for n in 1..=5 {
            let share = before.iter().filter(|l| **l == auto(n)).count();
            assert!((60..140).contains(&share), "{share}");
        }
        note(&g, 3, None);
        for (old, new) in before.iter().zip(all(&g)) {
            assert!(if *old == auto(3) { new != auto(3) } else { *old == new });
        }
    }

    #[test]
    fn groups_inside_groups() {
        let mut inner = group(How::Pick, vec![line(1), line(2)]);
        inner.picked = Picked::One(line(2));
        let fastest = || How::Fastest { margin_ms: 0 };
        let g = groups(vec![
            group(fastest(), vec![To::Group(GroupId(1)), To::Group(GroupId(2)), line(3)]),
            inner,
            group(How::First, vec![line(4), line(5)]),
        ]);
        // 手选的组只测选中的那条；自动的组每个成员都要测。
        let ways: HashSet<Way> = g.targets(GroupId(0)).into_iter().map(|(w, _)| w).collect();
        assert_eq!(ways, HashSet::from([2, 3, 4, 5].map(way)));
        note(&g, 2, Some(30));
        note(&g, 3, Some(20));
        assert_eq!(look(&g, 0), auto(3));
        note(&g, 4, Some(10));
        assert_eq!(look(&g, 0), auto(4));
        // 换了手选的，没测过的那条先不算通。
        g.pick(GroupId(1), line(1)).unwrap();
        let path = |n| g.path(To::Group(GroupId(0)), way(n)).iter().map(|g| g.0).collect();
        let paths: [Vec<u32>; 4] = [path(5), path(3), path(1), path(2)];
        assert_eq!(paths, [vec![0, 2], vec![0], vec![0, 1], vec![]]);
        note(&g, 3, None);
        note(&g, 4, None);
        assert_eq!(look(&g, 0), Look::Test(GroupId(0)));
        // 正在用的连接：还在组里就算数，手选的组只认选中的那条。
        let allows = |id, n| g.allows(To::Group(GroupId(id)), way(n));
        assert!(allows(0, 5) && allows(0, 1) && !allows(0, 2) && !allows(0, 9));
        assert!(allows(1, 1) && !allows(1, 2));
        assert!(!g.allows(To::Group(GroupId(0)), Way::Direct));
    }

    #[test]
    fn nothing_picked_means_refused() {
        let why = |picked| {
            let mut spec = group(How::Pick, vec![To::Direct, line(1)]);
            spec.picked = picked;
            match look(&groups(vec![spec]), 0) {
                Look::Settled { way: Way::Refuse(why), auto: false } => why,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!((why(Picked::Nothing), why(Picked::Gone)), (Why::NoPick, Why::PickGone));
    }
}
