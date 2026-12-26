//! The walk over every order of a scenario, and what a group of scenarios
//! reports.

use std::collections::{BTreeMap, HashMap};

use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use std::num::NonZeroUsize;

use crate::site::{Act, Build, Held};
use crate::statements::{Broken, broken};
use crate::world::{Move, Opening, Start, Trouble, World};

/// What the limit leaves for the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    /// No limit, and another device signed in.
    Open,
    /// A limit of one, and no other device.
    One,
    /// A limit of one, and another device signed in.
    OneTaken,
    /// A limit of two, and another device signed in.
    Two,
}

/// Some requests over one opening.
#[derive(Clone)]
pub struct Scenario {
    pub start: Start,
    pub held: Held,
    pub room: Room,
    pub acts: Vec<Act>,
    pub trouble: Trouble,
    /// How often an order may leave a request that could go on for another;
    /// `None` for any number.
    pub switches: Option<u32>,
}

impl Scenario {
    fn name(&self) -> String {
        let acts: Vec<&str> = self.acts.iter().map(|act| act.name()).collect();
        format!(
            "{} | {:?}, {:?}, limit {:?}, {:?}",
            acts.join(" + "),
            self.start,
            self.held,
            self.room,
            self.trouble
        )
    }

    fn build(&self) -> Build {
        Build {
            held: self.held,
            limit: match self.room {
                Room::Open => None,
                Room::One | Room::OneTaken => NonZeroUsize::new(1),
                Room::Two => NonZeroUsize::new(2),
            },
        }
    }
}

/// A place in the walk: every order that leads to the same world meets here.
#[derive(Default)]
struct Node {
    /// The moves on from here, each with the place it leads to.
    next: Vec<(Move, usize)>,
    /// What an order that ends here breaks.
    broken: Vec<Broken>,
}

/// What a place is known by: the digest of its world and, where the switches
/// are counted, how many were made and which request moved last.
type Name = ((u64, u64), Option<(u32, Option<usize>)>);

/// The places of one scenario.
#[derive(Default)]
struct Walk {
    names: HashMap<Name, usize>,
    nodes: Vec<Node>,
    runs: usize,
}

/// A path that is still to be walked: the place it leaves, and its moves.
struct Ahead {
    from: Option<usize>,
    path: Vec<Move>,
}

/// Count `step` when it leaves a request that could have gone on.
fn switches(path: &[Move], could: &[Move], step: Move) -> u32 {
    let last = path.last().map(|step| step.request);
    let left = last.is_some_and(|last| {
        last != step.request && could.iter().any(|other| other.request == last)
    });
    u32::from(left)
}

impl Walk {
    /// Take the moves of `ahead`, and go on from there until a place that is
    /// known, or the end.
    async fn run(
        &mut self,
        scenario: &Scenario,
        clock: &MockClock,
        opening: &Opening,
        ahead: Ahead,
        waiting: &mut Vec<Ahead>,
    ) {
        self.runs += 1;
        let mut world = World::new(clock, opening, &scenario.acts, scenario.trouble).await;
        let mut path: Vec<Move> = Vec::new();
        let mut made = 0;
        // The moves up to the place the path branches from, in runs of one
        // request's moves that go right, then the move it branches with.
        let (branch, before) = ahead
            .path
            .split_last()
            .map_or((None, &ahead.path[..]), |(last, before)| {
                (Some(*last), before)
            });
        let mut at = 0;
        while at < before.len() {
            let step = before[at];
            if scenario.switches.is_some() {
                made += switches(&path, &world.moves(), step);
            }
            let run = before[at..]
                .iter()
                .take_while(|next| next.request == step.request && !next.wrong)
                .count();
            if run > 1 {
                world.make_run(step.request, run).await;
            } else {
                world.make(step).await;
            }
            path.extend_from_slice(&before[at..at + run.max(1)]);
            at += run.max(1);
        }
        if let (Some(from), Some(step)) = (ahead.from, branch) {
            let last = path.last().map(|step| step.request);
            let counted = scenario.switches.map(|_| (made, last));
            let name = (world.digest().await, counted);
            assert_eq!(
                self.names.get(&name),
                Some(&from),
                "a replay of {} moves did not reach the place it branched from",
                path.len()
            );
            if scenario.switches.is_some() {
                made += switches(&path, &world.moves(), step);
            }
            world.make(step).await;
            path.push(step);
        }
        let mut from = ahead.from;
        loop {
            let last = path.last().map(|step| step.request);
            let counted = scenario.switches.map(|_| (made, last));
            let name = (world.digest().await, counted);
            let known = self.names.get(&name).copied();
            let place = known.unwrap_or(self.nodes.len());
            if let (Some(from), Some(step)) = (from, path.last()) {
                self.nodes[from].next.push((*step, place));
            }
            if known.is_some() {
                return;
            }
            self.names.insert(name, place);
            self.nodes.push(Node::default());
            let could = world.moves();
            let allowed = |step: &Move| {
                scenario
                    .switches
                    .is_none_or(|most| made + switches(&path, &could, *step) <= most)
            };
            let mut moves: Vec<Move> = could.iter().copied().filter(allowed).collect();
            if moves.is_empty() {
                let findings = broken(&world, opening).await;
                self.nodes[place].broken = findings.into_iter().collect();
                return;
            }
            let step = moves.remove(0);
            for other in moves {
                let mut path = path.clone();
                path.push(other);
                let from = Some(place);
                waiting.push(Ahead { from, path });
            }
            made += switches(&path, &could, step);
            world.make(step).await;
            path.push(step);
            from = Some(place);
        }
    }

    /// How many orders lead from each place to an end.
    fn orders(&self) -> u128 {
        fn from(nodes: &[Node], at: usize, known: &mut [Option<u128>]) -> u128 {
            if let Some(orders) = known[at] {
                return orders;
            }
            let next = &nodes[at].next;
            let orders = if next.is_empty() {
                1
            } else {
                next.iter().map(|(_, to)| from(nodes, *to, known)).sum()
            };
            known[at] = Some(orders);
            orders
        }
        from(&self.nodes, 0, &mut vec![None; self.nodes.len()])
    }

    /// The order to each end that breaks something, with the fewest changes
    /// from one request to another.
    fn plainest(&self) -> BTreeMap<Broken, Vec<Move>> {
        // The way to a place by its last request, as (changes, moves, place
        // and request before).
        type Way = (usize, usize, Option<(usize, usize, Move)>);
        let mut ways: HashMap<(usize, usize), Way> = HashMap::new();
        let mut level = vec![(0, usize::MAX)];
        ways.insert((0, usize::MAX), (0, 0, None));
        while let Some((at, last)) = level.pop() {
            let (changes, moves, _) = ways[&(at, last)];
            for (step, to) in &self.nodes[at].next {
                let there = (*to, step.request);
                let way = (
                    changes + usize::from(step.request != last),
                    moves + 1,
                    Some((at, last, *step)),
                );
                let better = ways
                    .get(&there)
                    .is_none_or(|known| (way.0, way.1) < (known.0, known.1));
                if better {
                    ways.insert(there, way);
                    level.push(there);
                }
            }
        }
        let mut best: BTreeMap<Broken, (usize, usize, usize, usize)> = BTreeMap::new();
        for ((at, last), (changes, moves, _)) in &ways {
            for broken in &self.nodes[*at].broken {
                let end = (*changes, *moves, *at, *last);
                let known = best.entry(broken.clone()).or_insert(end);
                *known = (*known).min(end);
            }
        }
        best.into_iter()
            .map(|(broken, (_, _, at, last))| {
                let mut order = Vec::new();
                let mut here = (at, last);
                while let Some((at, last, step)) = ways[&here].2 {
                    order.push(step);
                    here = (at, last);
                }
                order.reverse();
                (broken, order)
            })
            .collect()
    }
}

/// An order as it is printed: the numbers of the requests, with a mark where
/// the call goes wrong.
fn written(order: &[Move]) -> String {
    let word = |step: &Move| {
        let mark = if step.wrong { "!" } else { "" };
        format!("{}{mark}", step.request + 1)
    };
    order.iter().map(word).collect::<Vec<_>>().join(" ")
}

fn in_a_runtime<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime")
        .block_on(work)
}

/// Walk one order, and tell its steps and what it breaks.
fn retell(clock: &MockClock, scenario: &Scenario, order: &[Move]) -> (String, Vec<Broken>) {
    in_a_runtime(async {
        let other = scenario.room != Room::One;
        let opening = Opening::new(clock, scenario.start, other, scenario.build()).await;
        let mut world = World::new(clock, &opening, &scenario.acts, scenario.trouble).await;
        let mut told = String::new();
        let mut last = None;
        for step in order {
            if last != Some(step.request) {
                told.push_str(&format!("\n        {}:", step.request + 1));
                last = Some(step.request);
            }
            let mark = if step.wrong { "!" } else { "" };
            told.push_str(&format!(" {}{mark},", world.describe(*step)));
            world.make(*step).await;
        }
        assert!(world.moves().is_empty(), "the order ends with every answer");
        let findings = broken(&world, &opening).await;
        (told, findings.into_iter().collect())
    })
}

/// The scenarios of one test.
pub struct Group {
    clock: MockClock,
    name: &'static str,
    scenarios: usize,
    orders: u128,
    runs: usize,
    places: usize,
    failures: BTreeMap<Broken, Vec<(String, Scenario, Vec<Move>)>>,
}

impl Group {
    pub fn new(name: &'static str) -> Self {
        Self {
            clock: common::test_clock(),
            name,
            scenarios: 0,
            orders: 0,
            runs: 0,
            places: 0,
            failures: BTreeMap::new(),
        }
    }

    pub fn walk(&mut self, scenario: &Scenario) {
        let other = scenario.room != Room::One;
        let build = scenario.build();
        let opening = in_a_runtime(Opening::new(&self.clock, scenario.start, other, build));
        let mut walk = Walk::default();
        let mut waiting = vec![Ahead {
            from: None,
            path: Vec::new(),
        }];
        while let Some(ahead) = waiting.pop() {
            in_a_runtime(walk.run(scenario, &self.clock, &opening, ahead, &mut waiting));
        }
        self.scenarios += 1;
        self.orders += walk.orders();
        self.runs += walk.runs;
        self.places += walk.nodes.len();
        for (broken, order) in walk.plainest() {
            let failure = (scenario.name(), scenario.clone(), order);
            self.failures.entry(broken).or_default().push(failure);
        }
    }

    /// Print what was walked, and fail when an order broke a statement.
    pub fn finish(self) {
        println!(
            "{}: {} orders of {} scenarios, by {} runs over {} places",
            self.name, self.orders, self.scenarios, self.runs, self.places
        );
        for (broken, failures) in &self.failures {
            let shortest = failures
                .iter()
                .min_by_key(|(_, _, order)| order.len())
                .expect("a failure has an order");
            let (name, scenario, order) = shortest;
            let (told, again) = retell(&self.clock, scenario, order);
            assert!(
                again.contains(broken),
                "an order walked again breaks the same"
            );
            println!("  {:?}: {}", broken.statement, broken.how);
            println!(
                "    in {} scenarios; the shortest order is of",
                failures.len()
            );
            println!("    {name}");
            println!("    {}{told}", written(order));
            for (name, _, _) in failures {
                println!("      also: {name}");
            }
        }
        assert!(
            self.failures.is_empty(),
            "{}: {} statements broken",
            self.name,
            self.failures.len()
        );
    }
}
