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

/// 还没测出来时先拿一条线路顶着：通了的优先，直连和拒绝绝不拿来顶。
#[test]
fn a_line_stands_in_until_the_tests_are_done() {
    let now =
        |g: &Groups| (g.current(GroupId(0)), g.look_now(To::Group(GroupId(0)), Keys::default()));
    let members = vec![To::Direct, To::Refuse, line(1), line(2)];
    for how in [How::First, How::Fastest { margin_ms: 0 }] {
        let g = groups(vec![group(how, members.clone())]);
        assert_eq!(look(&g, 0), Look::Test(GroupId(0)));
        assert_eq!(now(&g), (Some(line(1)), auto(1)));
        if how == How::First {
            note(&g, 2, Some(5));
            assert_eq!(now(&g), (Some(line(2)), auto(2)));
            assert_eq!(look(&g, 0), Look::Test(GroupId(0)));
        }
    }
    // 里面套着的组自己也没结果：一路顶下去。只有直连可顶的，照旧等。
    let fastest = How::Fastest { margin_ms: 0 };
    let g = groups(vec![
        group(fastest, vec![To::Group(GroupId(1)), To::Direct]),
        group(How::First, vec![line(3)]),
    ]);
    assert_eq!(now(&g), (Some(To::Group(GroupId(1))), auto(3)));
    let g = groups(vec![group(fastest, vec![To::Direct])]);
    assert_eq!(now(&g), (None, Look::Test(GroupId(0))));
}

#[test]
fn an_automatic_group_can_be_held_on_one_line() {
    let fastest = How::Fastest { margin_ms: 0 };
    let mut spec = group(fastest, vec![line(1), line(2), line(3)]);
    let g = groups(vec![spec.clone(), group(How::Spread(Spread::Turn), vec![line(1)])]);
    (1..=3).for_each(|n| note(&g, n, Some(10 * u64::from(n))));
    assert_eq!(look(&g, 0), auto(1));
    assert!(g.pick(GroupId(0), line(3)).unwrap() && !g.pick(GroupId(0), line(3)).unwrap());
    assert_eq!(look(&g, 0), auto(3));
    // 正在用别的线路的连接不算数了。
    let allows = |n| g.allows(To::Group(GroupId(0)), way(n));
    assert!(allows(3) && !allows(1));
    // 它不通就照常自动挑，通了再回来。
    note(&g, 3, None);
    assert_eq!(look(&g, 0), auto(1));
    assert!(allows(1));
    note(&g, 3, Some(900));
    assert_eq!(look(&g, 0), auto(3));
    assert!(g.unpin(GroupId(0)).unwrap() && !g.unpin(GroupId(0)).unwrap());
    assert_eq!(look(&g, 0), auto(1));
    assert!(g.pick(GroupId(0), line(9)).is_err());
    assert!(g.pick(GroupId(1), line(1)).is_err() && g.unpin(GroupId(1)).is_err());
    // 配置里写好的一样算。固定的那条没有了，就当没固定。
    spec.picked = Picked::One(line(2));
    assert_eq!(look(&groups(vec![spec.clone()]), 0), auto(2));
    spec.picked = Picked::Gone;
    let g = groups(vec![spec]);
    note(&g, 1, Some(10));
    assert_eq!(look(&g, 0), auto(1));
}
