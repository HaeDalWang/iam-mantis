//! Runs many wildcard patterns at once to find the shortest string that matches these and not those.
//! All patterns become one Shift-And NFA in a bit string, and its state sets are searched breadth-first.

use std::collections::{BTreeSet, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Class {
    Any,
    /// Inside an ARN field: anything but ':'
    Seg,
    /// One name part in an ARN format: anything but ':' and '/'
    Part,
    Digit,
    Region,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Tok {
    Lit(char),
    /// Ignores case. Stored in lower case.
    Ci(char),
    One(Class),
    Many(Class),
    /// A policy variable without a value (its number). `Need::new` removes it before the search.
    Hole(usize),
}

pub type Pat = Vec<Tok>;

/// (does any of `pats` match) == `positive`
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Need {
    pub pats: Vec<Pat>,
    pub positive: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Found {
    Str(String),
    None,
    /// Over the state limit. This means "unknown", not "none".
    GaveUp,
}

/// Characters that stand for the value of a policy variable like `${aws:username}` (Unicode private use).
pub fn is_symbol(c: char) -> bool {
    ('\u{E000}'..='\u{F8FF}').contains(&c)
}

impl Class {
    fn has(self, c: char) -> bool {
        match self {
            Class::Any => true,
            Class::Seg => c != ':',
            Class::Part => c != ':' && c != '/',
            Class::Digit => c.is_ascii_digit(),
            Class::Region => {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || is_symbol(c)
            }
        }
    }
}

impl Tok {
    fn has(self, c: char) -> bool {
        match self {
            Tok::Lit(l) => l == c,
            Tok::Ci(l) => c.to_lowercase().eq(l.to_lowercase()),
            Tok::One(k) | Tok::Many(k) => k.has(c),
            Tok::Hole(_) => unreachable!("removed by Need::new"),
        }
    }
}

fn matches(p: &Pat, s: &str) -> bool {
    let mut row = vec![false; p.len() + 1];
    let close = |row: &mut Vec<bool>| {
        for (i, t) in p.iter().enumerate() {
            row[i + 1] |= row[i] && matches!(t, Tok::Many(_));
        }
    };
    row[0] = true;
    close(&mut row);
    for c in s.chars() {
        let mut next = vec![false; p.len() + 1];
        for (i, t) in p.iter().enumerate().filter(|(i, _)| row[*i]) {
            if t.has(c) {
                next[if matches!(t, Tok::Many(_)) { i } else { i + 1 }] = true;
            }
        }
        close(&mut next);
        row = next;
        if !row.contains(&true) {
            return false;
        }
    }
    row[p.len()]
}

impl Need {
    /// Open variables always widen the answer: "must match" accepts any value, "must not match" is dropped.
    pub fn new(pats: &[Pat], positive: bool) -> Need {
        let hole = |p: &Pat| p.iter().any(|t| matches!(t, Tok::Hole(_)));
        let fill = |t: &Tok| {
            if matches!(t, Tok::Hole(_)) { Tok::Many(Class::Any) } else { *t }
        };
        let pats = pats
            .iter()
            .filter(|p| positive || !hole(p))
            .map(|p| p.iter().map(fill).collect())
            .collect();
        Need { pats, positive }
    }

    pub fn accepts(&self, s: &str) -> bool {
        self.pats.iter().any(|p| matches(p, s)) == self.positive
    }
}

pub fn lits(s: &str) -> Pat {
    s.chars().map(Tok::Lit).collect()
}

pub fn any() -> Pat {
    vec![Tok::Many(Class::Any)]
}

/// Does the pattern match every string?
pub fn is_universal(p: &Pat) -> bool {
    p.first() == Some(&Tok::Many(Class::Any)) && p.iter().all(|t| *t == Tok::Many(Class::Any))
}

fn alphabet(needs: &[Need]) -> Vec<char> {
    let mut used = BTreeSet::from([':', '/', '-', '*']);
    for t in needs.iter().flat_map(|n| &n.pats).flatten() {
        match *t {
            Tok::Lit(c) => {
                used.insert(c);
            }
            Tok::Ci(c) => used.extend(c.to_lowercase().chain(c.to_uppercase())),
            _ => {}
        }
    }
    // One character per class is enough for those in no pattern: no pattern can tell them apart.
    let fresh = |pool: &str| pool.chars().find(|c| !used.contains(c));
    let mut out: Vec<char> = [
        fresh("xyzabcdefghijklmnopqrstuvw"),
        fresh("1234567890"),
        fresh("XYZABCDEFGHIJKLMNOPQRSTUVW_.~!αβγδεζη"),
    ]
    .into_iter()
    .flatten()
    .collect();
    out.extend(used);
    out
}

const MAX_STATES: usize = 100_000;

pub fn shortest(needs: &[Need]) -> Found {
    let mut needs: Vec<&Need> = needs.iter().collect();
    let mut dedup = HashSet::new();
    needs.retain(|n| dedup.insert(*n));

    let bits: usize = needs.iter().flat_map(|n| &n.pats).map(|p| p.len() + 1).sum();
    let words = bits.div_ceil(64).max(1);
    let zero = vec![0u64; words];
    let set = |v: &mut [u64], i: usize| v[i / 64] |= 1 << (i % 64);

    let owned: Vec<Need> = needs.iter().map(|n| (*n).clone()).collect();
    let alpha = alphabet(&owned);
    let mut start = zero.clone();
    let mut many = zero.clone();
    let mut step = vec![zero.clone(); alpha.len()];
    let mut stay = vec![zero.clone(); alpha.len()];
    struct Track {
        positive: bool,
        all: Vec<u64>,
        accept: Vec<u64>,
        forever: Vec<u64>,
    }
    let mut tracks = Vec::new();
    let mut at = 0;
    for n in &needs {
        let mut t = Track {
            positive: n.positive,
            all: zero.clone(),
            accept: zero.clone(),
            forever: zero.clone(),
        };
        for p in &n.pats {
            set(&mut start, at);
            for (i, tok) in p.iter().enumerate() {
                set(&mut t.all, at + i);
                let is_many = matches!(tok, Tok::Many(_));
                if is_many {
                    set(&mut many, at + i);
                }
                for (a, c) in alpha.iter().enumerate() {
                    if tok.has(*c) {
                        set(if is_many { &mut stay[a] } else { &mut step[a] }, at + i);
                    }
                }
            }
            set(&mut t.all, at + p.len());
            set(&mut t.accept, at + p.len());
            if p.last() == Some(&Tok::Many(Class::Any)) {
                set(&mut t.forever, at + p.len() - 1);
            }
            at += p.len() + 1;
        }
        tracks.push(t);
    }

    let hits = |a: &[u64], b: &[u64]| a.iter().zip(b).any(|(x, y)| x & y != 0);
    let shift_or = |into: &mut [u64], from: &[u64], mask: &[u64]| {
        let mut carry = 0;
        for w in 0..into.len() {
            let v = from[w] & mask[w];
            into[w] |= (v << 1) | carry;
            carry = v >> 63;
        }
    };
    // Being at a `*` means also being right after it. Spread until nothing changes.
    let spread = |s: &mut [u64], mask: &[u64]| {
        loop {
            let (mut carry, mut changed) = (0, false);
            for w in 0..s.len() {
                let v = s[w] & mask[w];
                let add = (v << 1) | carry;
                changed |= add & !s[w] != 0;
                s[w] |= add;
                carry = v >> 63;
            }
            if !changed {
                return;
            }
        }
    };
    // Closure and pruning. False: no point in going on.
    let settle = |s: &mut [u64]| -> bool {
        spread(s, &many);
        for t in &tracks {
            let forever = hits(s, &t.forever);
            if t.positive {
                if !hits(s, &t.all) {
                    return false;
                }
                if forever {
                    // met for good: clear the other bits so that states merge
                    let (w, b) = (0..words)
                        .find_map(|w| {
                            let v = s[w] & t.forever[w];
                            (v != 0).then(|| (w, v.trailing_zeros()))
                        })
                        .unwrap();
                    s.iter_mut().zip(&t.all).for_each(|(x, m)| *x &= !m);
                    s[w] |= 1 << b;
                    spread(s, &t.forever);
                }
            } else if forever {
                return false;
            }
        }
        true
    };
    let accepts = |s: &[u64]| tracks.iter().all(|t| hits(s, &t.accept) == t.positive);

    if !settle(&mut start) {
        return Found::None;
    }
    // (number of the previous state, character)
    let mut back: Vec<(usize, char)> = vec![(0, '\0')];
    let mut states = vec![start.clone()];
    let mut seen = HashSet::from([start]);
    let mut next = zero.clone();
    let mut head = 0;
    while head < states.len() {
        if accepts(&states[head]) {
            let mut out = Vec::new();
            let mut i = head;
            while i != 0 {
                out.push(back[i].1);
                i = back[i].0;
            }
            return Found::Str(out.iter().rev().collect());
        }
        for (a, c) in alpha.iter().enumerate() {
            let cur = &states[head];
            for (n, (x, m)) in next.iter_mut().zip(cur.iter().zip(&stay[a])) {
                *n = x & m;
            }
            shift_or(&mut next, cur, &step[a]);
            if settle(&mut next) && !seen.contains(&next) {
                if states.len() >= MAX_STATES {
                    return Found::GaveUp;
                }
                seen.insert(next.clone());
                states.push(next.clone());
                back.push((head, *c));
            }
        }
        head += 1;
    }
    Found::None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Pat {
        s.chars()
            .map(|c| match c {
                '*' => Tok::Many(Class::Any),
                '?' => Tok::One(Class::Any),
                c => Tok::Lit(c),
            })
            .collect()
    }
    fn find(yes: &[&str], no: &[&str]) -> Found {
        let mut n: Vec<Need> =
            yes.iter().map(|s| Need { pats: vec![p(s)], positive: true }).collect();
        n.push(Need { pats: no.iter().map(|s| p(s)).collect(), positive: false });
        shortest(&n)
    }

    #[test]
    fn finds_string_in_the_gap() {
        assert_eq!(find(&["a*"], &["ab*"]), Found::Str("a".into()));
        assert_eq!(find(&["a?*"], &["ax*"]), Found::Str("ay".into()));
        assert_eq!(find(&["a*", "*b"], &["ab"]), Found::Str("axb".into()));
    }

    #[test]
    fn proves_there_is_no_gap() {
        assert_eq!(find(&["ab*"], &["a*"]), Found::None);
        // covered only by several wildcards together
        assert_eq!(find(&["a*"], &["a", "a?*"]), Found::None);
        assert_eq!(find(&["*a*b*"], &["*a*"]), Found::None);
        assert_eq!(find(&["a", "b"], &[]), Found::None);
    }

    #[test]
    fn classes_limit_the_string() {
        let digits = Need { pats: vec![vec![Tok::One(Class::Digit); 2]], positive: true };
        let not = Need { pats: vec![p("1*"), p("2*")], positive: false };
        assert_eq!(shortest(&[digits, not]), Found::Str("33".into()));
    }
}
