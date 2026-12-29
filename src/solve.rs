//! Finds a request that makes a goal formula true ("the new policy allows it and the old one does not").
//! The resource, the principal and each condition key are independent, so each can be solved on its own.

use crate::catalog::{Action, Catalog, any_arn, format_pattern, key_listed};
use crate::eval::{ANONYMOUS, Layers, NullRule, Request};
use crate::glob::{Class, Found, Need, Pat, Tok, is_universal, lits, shortest};
use crate::policy::{Cmp, Cond, Kind, Op, Piece, Principal, Quantifier, Stmt, pieces};
use crate::value;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Clone, PartialEq, Debug)]
pub enum Expr {
    Const(bool),
    Lit(usize, bool),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Atom {
    Resource(Vec<Pat>),
    Principal(Vec<Principal>),
    Cond(Cond),
    /// Is `NullRule::Applies` the right reading? Left open.
    AppliesRule,
}

#[derive(Debug)]
pub enum Outcome {
    Sat(Request),
    Unsat,
    /// Over a limit, or a combination we do not handle. Must never be treated as "none".
    Unknown(String),
}

/// Keys that the AWS docs say every signed request carries
pub const ALWAYS: [&str; 11] = [
    "aws:principalarn",
    "aws:principalaccount",
    "aws:principalisawsservice",
    "aws:principaltype",
    "aws:userid",
    "aws:viaawsservice",
    "aws:currenttime",
    "aws:epochtime",
    "aws:requestedregion",
    "aws:securetransport",
    "aws:useragent",
];
/// Keys named after a service that role sessions carry into every request
const SESSION: [&str; 9] = [
    "ec2:roledelivery",
    "ec2:sourceinstancearn",
    "glue:roleassumedby",
    "glue:credentialissuingservice",
    "codebuild:buildarn",
    "codebuild:projectarn",
    "lambda:sourcefunctionarn",
    "ssm:sourceinstancearn",
    "identitystore:userid",
];
const MULTI: [&str; 8] = [
    "aws:principalorgpaths",
    "aws:principalservicenameslist",
    "aws:vpceorgpaths",
    "aws:resourceorgpaths",
    "aws:sourceorgpaths",
    "aws:calledvia",
    "aws:tagkeys",
    "kms:encryptioncontextkeys",
];

/// How the values of policy variables are treated
#[derive(Clone, Debug, PartialEq)]
pub enum Vars {
    /// One value per key. None: the request does not have the key.
    Fixed(BTreeMap<String, Option<String>>),
    /// Could be anything. No answer here means there really is none; an answer proves nothing.
    /// The same key with another default counts as another variable.
    Open(Vec<(String, Option<String>)>),
}

/// An `aws:` key without a user-chosen part (as tags have)?
pub fn is_global(key: &str) -> bool {
    key.starts_with("aws:") && !key.contains('/')
}

pub struct Problem<'a> {
    catalog: &'a Catalog,
    atoms: Vec<Atom>,
    index: HashMap<Atom, usize>,
    vars: Vars,
    /// Do the policies name principals (bucket, key, trust policies)?
    resource_based: bool,
    /// None: both readings are possible
    rule: Option<NullRule>,
    /// ARN partitions: `aws` and those the policies name
    partitions: &'a [String],
    /// Does a statement name an AWS principal that is not `arn:...:iam::<account>:...`,
    /// such as a role session or a unique ID?
    unusual_principals: bool,
    /// Strings found before. If one also fits new needs, no search is necessary.
    pool: RefCell<VecDeque<String>>,
}

const POOL: usize = 64;

pub fn negate(e: Expr) -> Expr {
    match e {
        Expr::Const(b) => Expr::Const(!b),
        Expr::Lit(a, w) => Expr::Lit(a, !w),
        Expr::And(v) => Expr::Or(v.into_iter().map(negate).collect()),
        Expr::Or(v) => Expr::And(v.into_iter().map(negate).collect()),
    }
}

/// Folds constants and fills in atoms that are already decided.
fn simplify(e: &Expr, known: &BTreeMap<usize, bool>) -> Expr {
    match e {
        Expr::Lit(a, w) => match known.get(a) {
            Some(v) => Expr::Const(v == w),
            None => e.clone(),
        },
        Expr::Const(_) => e.clone(),
        Expr::And(v) | Expr::Or(v) => {
            let is_and = matches!(e, Expr::And(_));
            let mut out = Vec::new();
            for x in v {
                match simplify(x, known) {
                    Expr::Const(b) if b == is_and => {}
                    Expr::Const(b) => return Expr::Const(b),
                    Expr::And(i) if is_and => out.extend(i),
                    Expr::Or(i) if !is_and => out.extend(i),
                    x if out.contains(&x) => {}
                    x => out.push(x),
                }
            }
            match out.len() {
                0 => Expr::Const(is_and),
                1 => out.pop().unwrap(),
                _ if is_and => Expr::And(out),
                _ => Expr::Or(out),
            }
        }
    }
}

impl<'a> Problem<'a> {
    pub fn new(
        catalog: &'a Catalog,
        resource_based: bool,
        vars: Vars,
        rule: Option<NullRule>,
        partitions: &'a [String],
    ) -> Self {
        Problem {
            catalog,
            resource_based,
            atoms: vec![],
            index: HashMap::new(),
            vars,
            rule,
            partitions,
            unusual_principals: false,
            pool: RefCell::default(),
        }
    }

    fn atom(&mut self, a: Atom) -> usize {
        if let Some(i) = self.index.get(&a) {
            return *i;
        }
        if let Atom::Principal(list) = &a {
            let usual = |p: &Principal| match p {
                Principal::Exact(e) => e.strip_prefix("AWS:").is_none_or(|arn| {
                    let f: Vec<&str> = arn.splitn(6, ':').collect();
                    matches!(f[..], ["arn", _, "iam", "", id, _]
                        if id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit()))
                }),
                _ => true,
            };
            self.unusual_principals |= !list.iter().all(usual);
        }
        self.atoms.push(a.clone());
        self.index.insert(a, self.atoms.len() - 1);
        self.atoms.len() - 1
    }

    /// What goes in place of a variable. None: the pattern matches nothing.
    fn var(&self, key: &str, default: &Option<String>) -> Option<Pat> {
        match &self.vars {
            Vars::Open(keys) => {
                let n = keys
                    .iter()
                    .position(|(k, d)| k == key && d == default)
                    .expect("a collected variable");
                Some(vec![Tok::Hole(n)])
            }
            Vars::Fixed(m) => {
                let v = m.get(key).expect("a collected variable").as_ref();
                v.or(default.as_ref()).map(|v| lits(v))
            }
        }
    }

    /// Keys used as variables that have a value in this try
    fn chosen_keys(&self) -> impl Iterator<Item = &String> {
        let m = match &self.vars {
            Vars::Fixed(m) => Some(m),
            Vars::Open(_) => None,
        };
        m.into_iter().flatten().filter(|(_, v)| v.is_some()).map(|(k, _)| k)
    }

    /// Outer Some: the key is used as a variable. Inner: the value chosen for it.
    fn fixed(&self, key: &str) -> Option<Option<&String>> {
        match &self.vars {
            Vars::Fixed(m) => m.get(key).map(Option::as_ref),
            Vars::Open(_) => None,
        }
    }

    fn resource_pattern(&self, s: &str, vars: bool) -> Option<Pat> {
        let ps = pieces(s, vars);
        let mut colons = 0;
        let mut out = Pat::new();
        for (i, x) in ps.iter().enumerate() {
            match x {
                Piece::Char(c) => {
                    colons += (*c == ':') as usize;
                    out.push(Tok::Lit(*c));
                }
                Piece::Question => out.push(Tok::One(Class::Any)),
                Piece::Star => {
                    let last = matches!(ps.get(i + 1), None | Some(Piece::Char(':')));
                    let class = if last || colons >= 5 { Class::Any } else { Class::Seg };
                    out.push(Tok::Many(class));
                }
                Piece::Var(k, d) => out.extend(self.var(k, d)?),
            }
        }
        Some(out)
    }

    fn value_pattern(&self, s: &str, c: &Cond) -> Option<Pat> {
        let (fold, wild, arn) = match c.op.kind {
            Kind::Str { ignore_case, wild } => (ignore_case, wild, false),
            Kind::Arn => (false, true, s != "*"),
            _ => (true, false, false),
        };
        let mut colons = 0;
        let mut out = Pat::new();
        for x in pieces(s, c.vars) {
            let class = if arn && colons < 5 { Class::Seg } else { Class::Any };
            match x {
                Piece::Star if wild => out.push(Tok::Many(class)),
                Piece::Question if wild => out.push(Tok::One(class)),
                Piece::Var(k, d) => out.extend(self.var(&k, &d)?),
                x => {
                    let ch = match x {
                        Piece::Char(ch) => ch,
                        Piece::Star => '*',
                        _ => '?',
                    };
                    colons += (ch == ':') as usize;
                    out.push(if fold { Tok::Ci(ch) } else { Tok::Lit(ch) });
                }
            }
        }
        Some(out)
    }

    /// When a statement applies to a request, given that the action matches
    fn applies(&mut self, s: &Stmt) -> Expr {
        let pats: Vec<Pat> =
            s.resources.iter().filter_map(|r| self.resource_pattern(r, s.vars)).collect();
        let mut all = vec![];
        if s.not_resource {
            let vars: Vec<String> = s
                .resources
                .iter()
                .flat_map(|r| pieces(r, s.vars))
                .filter_map(|p| match p {
                    Piece::Var(k, None) => Some(k),
                    _ => None,
                })
                .collect();
            match self.rule {
                Some(NullRule::Applies) => {}
                Some(NullRule::Invalid) => {
                    if vars.iter().any(|k| self.fixed(k) == Some(None)) {
                        return Expr::Const(false);
                    }
                }
                // with or without a value, under either reading
                None if !vars.is_empty() => {
                    let present = vars.into_iter().map(|key| {
                        let op =
                            Op { quant: None, negated: false, if_exists: false, kind: Kind::Null };
                        let c = Cond { key, op, values: vec!["false".into()], vars: false };
                        Expr::Lit(self.atom(Atom::Cond(c)), true)
                    });
                    let present = Expr::And(present.collect());
                    let applies = Expr::Lit(self.atom(Atom::AppliesRule), true);
                    all.push(Expr::Or(vec![present, applies]));
                }
                None => {}
            }
        }
        let res = if pats.iter().any(is_universal) {
            Expr::Const(true)
        } else {
            // Patterns with open variables become one atom each.
            // The same pattern in both policies is then the same atom, and cancels out whatever the value is.
            let open = |p: &Pat| p.iter().any(|t| matches!(t, Tok::Hole(_)));
            let (open, plain): (Vec<Pat>, Vec<Pat>) = pats.into_iter().partition(open);
            let mut any: Vec<Expr> = open
                .into_iter()
                .map(|p| Expr::Lit(self.atom(Atom::Resource(vec![p])), true))
                .collect();
            if !plain.is_empty() {
                any.push(Expr::Lit(self.atom(Atom::Resource(plain)), true));
            }
            Expr::Or(any)
        };
        all.push(if s.not_resource { negate(res) } else { res });
        if let Some(p) = &s.principals {
            all.push(if p.contains(&Principal::Everyone) {
                Expr::Const(true)
            } else {
                Expr::Lit(self.atom(Atom::Principal(p.clone())), true)
            });
        }
        for c in &s.conds {
            all.push(Expr::Lit(self.atom(Atom::Cond(c.clone())), true));
        }
        Expr::And(all)
    }

    pub fn any_applies<'s>(&mut self, s: impl Iterator<Item = &'s Stmt>, action: &str) -> Expr {
        Expr::Or(s.filter(|s| s.covers_action(action)).map(|s| self.applies(s)).collect())
    }

    pub fn allowed(&mut self, layers: &Layers, action: &str) -> Expr {
        let mut all = Vec::new();
        for layer in layers {
            let stmts = || layer.iter().flat_map(|d| &d.stmts);
            all.push(self.any_applies(stmts().filter(|s| s.allow), action));
            all.push(negate(self.any_applies(stmts().filter(|s| !s.allow), action)));
        }
        Expr::And(all)
    }

    /// `strict`: only ARN formats and condition keys from the catalog. Otherwise any ARN and any key.
    ///
    /// `bind`: the goal uses policy variables, so the values chosen for them must fit the caller.
    pub fn solve(&self, goal: &Expr, a: &Action, strict: bool, bind: bool) -> Outcome {
        let goal = simplify(goal, &BTreeMap::new());
        if goal == Expr::Const(false) {
            return Outcome::Unsat;
        }
        let star = || Need { pats: vec![lits("*")], positive: true };
        let mut shapes: Vec<(Need, Option<Need>, &[String])> = Vec::new();
        if !strict {
            // if the resource types are known, stay within ARNs of their services
            let mut services: Vec<Option<&str>> = a
                .types
                .iter()
                .flat_map(|t| &t.formats)
                .map(|f| f.split(':').nth(2).filter(|s| !s.contains(['*', '$'])))
                .collect();
            if services.is_empty() || services.contains(&None) {
                services = vec![None];
            }
            services.sort();
            services.dedup();
            let mut pats = vec![lits("*")];
            for p in self.partitions {
                pats.extend(services.iter().map(|s| any_arn(p, *s)));
            }
            shapes.push((Need { pats, positive: true }, None, &[]));
        } else if a.types.is_empty() {
            shapes.push((star(), None, &[]));
        } else {
            for t in &a.types {
                let need = |pretty| Need {
                    pats: t
                        .formats
                        .iter()
                        .flat_map(|f| {
                            self.partitions.iter().map(move |p| format_pattern(f, p, pretty))
                        })
                        .collect(),
                    positive: true,
                };
                shapes.push((need(false), Some(need(true)), &t.keys));
            }
        }
        let mut unknown = None;
        let callers = if self.resource_based { callers(&a.name) } else { &[Caller::Identity] };
        for ((shape, pretty, type_keys), caller) in
            shapes.iter().flat_map(|s| callers.iter().map(move |c| (s, *c)))
        {
            // An anonymous caller has no aws:username that could be filled in.
            let chosen =
                |k: &&String| !caller.can_send(k) || caller.never(k, self.fixed(k).flatten());
            if bind && caller != Caller::Identity && self.chosen_keys().any(|k| chosen(&k)) {
                continue;
            }
            let mut s = Search {
                bind,
                p: self,
                a,
                strict,
                shape: shape.clone(),
                pretty: pretty.clone(),
                type_keys,
                caller,
                forced: HashMap::new(),
                cache: HashMap::new(),
                steps: 0,
                gave_up: None,
                last: false,
            };
            if let Some(r) = s.run(vec![goal.clone()], BTreeMap::new()) {
                return Outcome::Sat(r);
            }
            unknown = unknown.or(s.gave_up);
        }
        unknown.map_or(Outcome::Unsat, Outcome::Unknown)
    }
}

/// The value of one unknown
#[derive(Clone, Debug)]
enum Value {
    Absent,
    Is(Vec<String>),
}

/// Keys whose value follows from the principal
const LINKED: [&str; 2] = ["aws:principalarn", "aws:principalaccount"];

/// The independent unknowns of a request.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Var {
    Resource,
    Principal,
    /// A free yes/no: which reading of `NullRule` is right
    Rule,
    Key(String),
}

type VarLits = (Var, Vec<(usize, bool)>);

/// Who sends the request. It decides which condition keys can be there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Caller {
    /// The holder of the identity policy being checked
    Identity,
    /// Nobody signed in
    Anonymous,
    /// A user or role of some account
    Aws,
    Service,
    /// SAML, OIDC or canonical user principals
    Other,
}

fn callers(action: &str) -> &'static [Caller] {
    use Caller::*;
    match action.to_ascii_lowercase().as_str() {
        "sts:assumerole" => &[Aws, Service],
        "sts:assumerolewithsaml" | "sts:assumerolewithwebidentity" => &[Other],
        // these services refuse unsigned requests whatever the policy says
        a if a.starts_with("sts:") || a.starts_with("kms:") => &[Aws, Service, Other],
        _ => &[Anonymous, Aws, Service, Other],
    }
}

/// An account that is not the reader's own, for examples.
const OTHER_ACCOUNT: &str = "444455556666";

/// `s` and at least one more character
fn any_after(s: &str) -> Pat {
    let mut p = lits(s);
    p.extend([Tok::One(Class::Any), Tok::Many(Class::Any)]);
    p
}

impl Caller {
    /// Principal strings of this kind, most readable first; the last one covers all of them.
    ///
    /// A role session counts as its role, so sessions only appear when a policy names one (`unusual`).
    fn shapes(self, partitions: &[String], unusual: bool) -> Vec<Need> {
        let need = |pats| Need { pats, positive: true };
        let arns = |account: Pat, name: Pat| {
            let one = |p: &String| {
                let head = lits(&format!("AWS:arn:{p}:iam::"));
                [head, account.clone(), lits(":"), name.clone()].concat()
            };
            need(partitions.iter().map(one).collect())
        };
        let digits = || vec![Tok::One(Class::Digit); 12];
        match self {
            Caller::Identity => vec![],
            Caller::Anonymous => vec![need(vec![lits(ANONYMOUS)])],
            Caller::Aws => {
                let mut v = vec![
                    arns(lits(OTHER_ACCOUNT), lits("role/any")),
                    arns(digits(), lits("role/any")),
                    arns(lits(OTHER_ACCOUNT), any_after("role/")),
                    arns(digits(), any_after("role/")),
                    arns(digits(), any_after("")),
                ];
                if unusual {
                    v.push(need(vec![any_after("AWS:")]));
                }
                v
            }
            Caller::Service => vec![
                need(vec![lits("Service:any-service.amazonaws.com")]),
                need(vec![any_after("Service:")]),
            ],
            Caller::Other => vec![need(vec![any_after("Federated:"), any_after("CanonicalUser:")])],
        }
    }

    /// Can this caller's requests carry the key at all (AWS global condition key reference)?
    fn can_send(self, key: &str) -> bool {
        let about_principal = key.starts_with("aws:principaltag/")
            || [
                "aws:principalorgid",
                "aws:principalorgpaths",
                "aws:username",
                "aws:sourceidentity",
            ]
            .contains(&key);
        let from_service = [
            "aws:sourcearn",
            "aws:sourceaccount",
            "aws:sourceorgid",
            "aws:sourceorgpaths",
            "aws:principalservicename",
            "aws:principalservicenameslist",
        ]
        .contains(&key);
        match self {
            Caller::Anonymous => {
                !about_principal
                    && !from_service
                    && !["aws:principalarn", "aws:principalisawsservice", "aws:tokenissuetime"]
                        .contains(&key)
                    && !key.starts_with("aws:multifactorauth")
            }
            Caller::Service => {
                !about_principal
                    && !["aws:principalarn", "aws:principalaccount", "aws:principaltype"]
                        .contains(&key)
            }
            Caller::Aws => !from_service,
            Caller::Other => !from_service && key != "aws:principaltype",
            Caller::Identity => true,
        }
    }

    fn always_sends(self, key: &str) -> bool {
        ALWAYS.contains(&key) && self.can_send(key)
    }

    fn never(self, key: &str, value: Option<&String>) -> bool {
        let all = self.values(key);
        !all.is_empty() && !value.is_some_and(|v| all.contains(&v.as_str()))
    }

    /// The only values the key can have for this caller; empty when not limited.
    fn values(self, key: &str) -> &'static [&'static str] {
        match (self, key) {
            (Caller::Service, "aws:principalisawsservice") => &["true"],
            (Caller::Aws | Caller::Other, "aws:principalisawsservice") => &["false"],
            (Caller::Aws, "aws:principaltype") => {
                &["AssumedRole", "User", "FederatedUser", "Account"]
            }
            (Caller::Anonymous, "aws:principaltype") => &["Anonymous"],
            (Caller::Anonymous, "aws:principalaccount" | "aws:userid") => &["anonymous"],
            _ => &[],
        }
    }
}

/// Patterns over principal strings (`AWS:arn:...`, `Service:...`) that an entry stands for.
fn principal_patterns(list: &[Principal]) -> Vec<Pat> {
    let account = |partition: &str, service: &str, id: &str| {
        let mut p = lits(&format!("AWS:arn:{partition}:{service}::{id}:"));
        p.push(Tok::Many(Class::Any));
        p
    };
    list.iter()
        .flat_map(|p| match p {
            Principal::Everyone => vec![vec![Tok::Many(Class::Any)]],
            Principal::AnySigned => {
                let mut p = lits("AWS:");
                p.push(Tok::Many(Class::Any));
                vec![p]
            }
            Principal::Account { partition, id } => {
                vec![account(partition, "iam", id), account(partition, "sts", id)]
            }
            Principal::Exact(e) => vec![lits(e)],
        })
        .collect()
}

struct Search<'a> {
    p: &'a Problem<'a>,
    a: &'a Action,
    strict: bool,
    shape: Need,
    pretty: Option<Need>,
    type_keys: &'a [String],
    caller: Caller,
    bind: bool,
    /// Key values that follow from the chosen principal
    forced: HashMap<String, String>,
    cache: HashMap<VarLits, Option<Value>>,
    steps: usize,
    gave_up: Option<String>,
    /// Final pass: look for the shortest, most readable values instead of reusing old ones
    last: bool,
}

const MAX_STEPS: usize = 20_000;

impl Search<'_> {
    fn var(&self, atom: usize) -> Var {
        match &self.p.atoms[atom] {
            Atom::Resource(_) => Var::Resource,
            Atom::Principal(_) => Var::Principal,
            Atom::Cond(c) if self.about_principal(c) => Var::Principal,
            Atom::Cond(c) => Var::Key(c.key.clone()),
            Atom::AppliesRule => Var::Rule,
        }
    }

    fn run(&mut self, mut goals: Vec<Expr>, mut known: BTreeMap<usize, bool>) -> Option<Request> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            self.gave_up.get_or_insert("too many combinations".into());
            return None;
        }
        // fill in everything that is already forced
        loop {
            let mut next = Vec::new();
            let mut learned = false;
            for g in &goals {
                match simplify(g, &known) {
                    Expr::Const(true) => {}
                    Expr::Const(false) => return None,
                    Expr::Lit(a, w) => {
                        known.insert(a, w);
                        self.value(&self.var(a), &known)?;
                        learned = true;
                    }
                    Expr::And(v) => {
                        next.extend(v);
                        learned = true;
                    }
                    e => next.push(e),
                }
            }
            goals = next;
            if !learned {
                break;
            }
        }
        let Some(i) = (0..goals.len()).min_by_key(|i| match &goals[*i] {
            Expr::Or(v) => v.len(),
            _ => 0,
        }) else {
            return self.request(&known);
        };
        let Expr::Or(branches) = goals.swap_remove(i) else { unreachable!("only Or is left") };
        for b in branches {
            let mut g = goals.clone();
            g.push(b.clone());
            if let Some(r) = self.run(g, known.clone()) {
                return Some(r);
            }
            // this branch failed, so the next ones may assume it is false
            goals.push(negate(b));
        }
        None
    }

    fn request(&mut self, known: &BTreeMap<usize, bool>) -> Option<Request> {
        self.last = true;
        self.cache.clear();
        let mut ctx: BTreeMap<String, Vec<String>> = match &self.p.vars {
            Vars::Fixed(m) => {
                m.iter().filter_map(|(k, v)| Some((k.clone(), vec![v.clone()?]))).collect()
            }
            Vars::Open(_) => BTreeMap::new(),
        };
        let keys: BTreeSet<String> = known
            .keys()
            .filter_map(|a| match &self.p.atoms[*a] {
                Atom::Cond(c) => Some(c.key.clone()),
                _ => None,
            })
            .collect();
        let principal = self.principal_and_its_keys(&keys, known)?;
        for k in keys {
            if let Some(v) = self.forced.get(&k) {
                ctx.insert(k, vec![v.clone()]);
            } else if let Value::Is(v) = self.value(&Var::Key(k.clone()), known)? {
                ctx.insert(k, v);
            }
        }
        let Value::Is(mut res) = self.value(&Var::Resource, known)? else { unreachable!() };
        Some(Request { action: self.a.name.clone(), resource: res.remove(0), principal, ctx })
    }

    /// Conditions on `aws:PrincipalArn` and `aws:PrincipalAccount` are statements about the principal.
    /// Not for role sessions (`arn:aws:sts::1:assumed-role/r/s`), whose `aws:PrincipalArn` is the role.
    fn about_principal(&self, c: &Cond) -> bool {
        self.caller == Caller::Aws
            && !self.p.unusual_principals
            && c.op.quant.is_none()
            && matches!(c.op.kind, Kind::Str { .. } | Kind::Arn)
            && LINKED.contains(&c.key.as_str())
    }

    /// The principal, and in `self.forced` the values of the keys that follow from it.
    fn principal_and_its_keys(
        &mut self,
        keys: &BTreeSet<String>,
        known: &BTreeMap<usize, bool>,
    ) -> Option<Option<String>> {
        if self.caller == Caller::Identity {
            return Some(None);
        }
        let Value::Is(mut v) = self.value(&Var::Principal, known)? else { unreachable!() };
        let who = v.remove(0);
        let linked: Vec<&str> = LINKED.into_iter().filter(|k| keys.contains(*k)).collect();
        if self.caller != Caller::Aws || linked.is_empty() {
            return Some(Some(who));
        }
        let arn = who.trim_start_matches("AWS:");
        if let Some(account) = arn.split(':').nth(4).filter(|_| !arn.contains(":sts:")) {
            self.forced = HashMap::from([
                (LINKED[0].to_string(), arn.to_string()),
                (LINKED[1].to_string(), account.to_string()),
            ]);
            self.cache.clear();
            let fits = |s: &mut Self, k: &str| match s.p.fixed(k) {
                Some(v) => v == s.forced.get(k),
                None => s.value(&Var::Key(k.to_string()), known).is_some(),
            };
            if linked.iter().all(|k| fits(self, k)) {
                return Some(Some(who));
            }
        }
        self.gave_up.get_or_insert(
            "cannot match Principal with aws:PrincipalArn or aws:PrincipalAccount".into(),
        );
        None
    }

    fn principal_needs(&self, known: &BTreeMap<usize, bool>) -> Vec<Need> {
        let of_cond = |c: &Cond, holds: bool| {
            let mut pats = Vec::new();
            for v in c.values.iter().filter_map(|v| self.p.value_pattern(v, c)) {
                if c.key == LINKED[0] {
                    pats.push([lits("AWS:"), v].concat());
                } else {
                    for p in self.p.partitions {
                        let head = lits(&format!("AWS:arn:{p}:iam::"));
                        pats.push(
                            [head, v.clone(), vec![Tok::Lit(':'), Tok::Many(Class::Any)]].concat(),
                        );
                    }
                }
            }
            Need::new(&pats, holds != c.op.negated)
        };
        // a value chosen for ${aws:PrincipalAccount} is the account of the principal
        let chosen =
            LINKED.iter().filter(|_| self.bind && self.caller == Caller::Aws).filter_map(|k| {
                let v = lits(self.p.fixed(k)??);
                let pat = |p: &String| {
                    [lits(&format!("AWS:arn:{p}:iam::")), v.clone(), any_after(":")].concat()
                };
                let pats = match *k == LINKED[0] {
                    true => vec![[lits("AWS:"), v].concat()],
                    false => self.p.partitions.iter().map(pat).collect(),
                };
                Some(Need { pats, positive: true })
            });
        known
            .iter()
            .filter_map(|(a, w)| match &self.p.atoms[*a] {
                Atom::Principal(p) => Some(Need { pats: principal_patterns(p), positive: *w }),
                Atom::Cond(c) if self.about_principal(c) => Some(of_cond(c, *w)),
                _ => None,
            })
            .chain(chosen)
            .collect()
    }

    fn principal(&mut self, known: &BTreeMap<usize, bool>) -> Option<Value> {
        let needs = self.principal_needs(known);
        for shape in self.caller.shapes(self.p.partitions, self.p.unusual_principals) {
            let mut all = vec![shape];
            all.extend(needs.iter().cloned());
            if let Some(s) = self.string(&all) {
                return Some(Value::Is(vec![s]));
            }
        }
        None
    }

    /// A value that meets every condition on `var`; None if there is none.
    fn value(&mut self, var: &Var, known: &BTreeMap<usize, bool>) -> Option<Value> {
        let lits: Vec<(usize, bool)> =
            known.iter().filter(|(a, _)| self.var(**a) == *var).map(|(a, w)| (*a, *w)).collect();
        let id = (var.clone(), lits);
        if let Some(v) = self.cache.get(&id) {
            return v.clone();
        }
        let v = match var {
            Var::Resource => self.resource(&id.1),
            Var::Principal => self.principal(known),
            Var::Rule => Some(Value::Absent),
            Var::Key(k) => self.key(k, &id.1),
        };
        self.cache.insert(id, v.clone());
        v
    }

    fn string(&mut self, needs: &[Need]) -> Option<String> {
        if !self.last {
            let pool = self.p.pool.borrow();
            if let Some(s) = pool.iter().find(|s| needs.iter().all(|n| n.accepts(s))) {
                return Some(s.clone());
            }
        }
        match shortest(needs) {
            Found::Str(s) => {
                let mut pool = self.p.pool.borrow_mut();
                pool.push_front(s.clone());
                pool.truncate(POOL);
                Some(s)
            }
            Found::None => None,
            Found::GaveUp => {
                self.gave_up.get_or_insert("too many wildcard combinations".into());
                None
            }
        }
    }

    fn resource(&mut self, lits: &[(usize, bool)]) -> Option<Value> {
        let mut needs = vec![self.shape.clone()];
        for (a, w) in lits {
            if let Atom::Resource(p) = &self.p.atoms[*a] {
                needs.push(Need::new(p, *w));
            }
        }
        let plain = self.string(&needs)?;
        if self.last
            && let Some(p) = &self.pretty
        {
            needs[0] = p.clone();
            if let Found::Str(s) = shortest(&needs) {
                return Some(Value::Is(vec![s]));
            }
        }
        Some(Value::Is(vec![plain]))
    }

    fn can_be_present(&self, key: &str) -> bool {
        let global = key.starts_with("aws:")
            && !["aws:requesttag/", "aws:resourcetag/", "aws:tagkeys"]
                .iter()
                .any(|p| key.starts_with(p));
        // OIDC and SAML providers bring their own keys: token.actions.githubusercontent.com:sub
        let provider = self.a.name.starts_with("sts:")
            && key.rsplit_once(':').is_some_and(|(host, _)| host.contains('.'));
        if !self.caller.can_send(key) {
            return false;
        }
        !self.strict
            || provider
            || !self.a.known
            || global
            || SESSION.contains(&key)
            || key_listed(&self.a.keys, key)
            || key_listed(self.type_keys, key)
    }

    fn key(&mut self, key: &str, lits: &[(usize, bool)]) -> Option<Value> {
        let conds: Vec<(Cond, bool)> = lits
            .iter()
            .map(|(a, w)| match &self.p.atoms[*a] {
                Atom::Cond(c) => (c.clone(), *w),
                _ => unreachable!(),
            })
            .collect();
        let fixed = self.p.fixed(key);
        let absent_ok = !matches!(fixed, Some(Some(_))) && !self.caller.always_sends(key);
        if absent_ok
            && conds.iter().all(|(c, w)| {
                let holds = match (c.op.kind, c.op.quant) {
                    (Kind::Null, _) => c.values[0].eq_ignore_ascii_case("true"),
                    (_, Some(Quantifier::All)) => true,
                    (_, Some(Quantifier::Any)) => c.op.if_exists,
                    (_, None) => c.op.negated || c.op.if_exists,
                };
                holds == *w
            })
        {
            return Some(Value::Absent);
        }
        if fixed == Some(None) || (fixed.is_none() && !self.can_be_present(key)) {
            // The docs do not say what these keys hold when a service calls. Certainly not an account
            // that a policy names, but "present" or a wildcard in its place might be true.
            let vague = |c: &Cond, holds: bool| {
                let named = |v: &String| {
                    let account = v.split(':').nth(4).unwrap_or(v);
                    !account.contains(['*', '?'])
                };
                c.op.kind == Kind::Null || holds == c.op.negated || !c.values.iter().all(named)
            };
            if self.caller == Caller::Service
                && ["aws:principalarn", "aws:principalaccount", "aws:principaltype"].contains(&key)
                && conds.iter().all(|(c, w)| vague(c, *w))
            {
                self.gave_up.get_or_insert(format!(
                    "opens if AWS services send {key}, which the AWS docs do not say"
                ));
            }
            return None;
        }
        // The key is present: split into needs for every value and needs for at least one value
        let (mut every, mut some) = (Vec::new(), Vec::new());
        let ty = self.p.catalog.key_type(key);
        let mut single = !(MULTI.contains(&key)
            || ty.map_or(conds.iter().any(|(c, _)| c.op.quant.is_some()), |t| {
                t.starts_with("ArrayOf")
            }));
        for (c, w) in &conds {
            if c.op.kind == Kind::Null {
                if c.values[0].eq_ignore_ascii_case("false") != *w {
                    return None;
                }
                continue;
            }
            // must "matches" be true for a single value v?
            let hit = *w != c.op.negated;
            match c.op.quant {
                None => {
                    single = true;
                    every.push((c.clone(), hit));
                }
                Some(Quantifier::All) if *w => every.push((c.clone(), hit)),
                Some(Quantifier::Any) if !*w => every.push((c.clone(), hit)),
                Some(_) => some.push((c.clone(), hit)),
            }
        }
        let ty = ty.map(str::to_string);
        if single {
            every.append(&mut some);
        }
        if some.is_empty() {
            return self.one_value(key, ty.as_deref(), &every).map(|v| Value::Is(vec![v]));
        }
        let mut out: Vec<String> = Vec::new();
        for s in some {
            let mut all = every.clone();
            all.push(s);
            let v = self.one_value(key, ty.as_deref(), &all)?;
            if !out.contains(&v) {
                out.push(v);
            }
        }
        Some(Value::Is(out))
    }

    fn one_value(&mut self, key: &str, ty: Option<&str>, cs: &[(Cond, bool)]) -> Option<String> {
        let ty = ty.unwrap_or("").trim_start_matches("ArrayOf");
        let family = |k: Kind| match k {
            Kind::Num(_) => 1,
            Kind::Date(_) => 2,
            Kind::Ip => 3,
            _ => 0,
        };
        let fam = cs.first().map_or(0, |c| family(c.0.op.kind));
        if cs.iter().any(|c| family(c.0.op.kind) != fam) {
            self.gave_up.get_or_insert(format!("{key}: conditions of different types are mixed"));
            return None;
        }
        if fam == 0 {
            let mut needs: Vec<Need> = cs
                .iter()
                .map(|(c, hit)| {
                    let pats = c.values.iter().filter_map(|v| self.p.value_pattern(v, c));
                    Need::new(&pats.collect::<Vec<_>>(), *hit)
                })
                .collect();
            let is_bool = ty == "Bool" || cs.iter().any(|c| c.0.op.kind == Kind::Bool);
            // People choose tag names (aws:PrincipalTag/learn), so a name says nothing about the value format.
            let plain = is_global(key);
            let mut domain = None;
            if let Some(Some(s)) = self.p.fixed(key) {
                domain = Some(vec![lits(s)]);
            } else if let Some(s) = self.forced.get(key) {
                domain = Some(vec![lits(s)]);
            } else if !self.caller.values(key).is_empty() {
                domain = Some(self.caller.values(key).iter().map(|s| lits(s)).collect());
            } else if key == "aws:principalarn" && self.caller == Caller::Aws {
                // the same shapes as the principal itself, without "AWS:"
                for mut shape in self.caller.shapes(self.p.partitions, self.p.unusual_principals) {
                    shape.pats.iter_mut().for_each(|p| drop(p.drain(.."AWS:".len())));
                    let mut all = needs.clone();
                    all.push(shape);
                    if let Some(v) = self.string(&all) {
                        return Some(v);
                    }
                }
                return None;
            } else if is_bool {
                domain = Some(vec![lits("true"), lits("false")]);
            } else if ty == "ARN" || (plain && key.ends_with("arn")) {
                domain = Some(self.p.partitions.iter().map(|p| any_arn(p, None)).collect());
            } else if plain && key.ends_with("account") {
                domain = Some(vec![vec![Tok::One(Class::Digit); 12]]);
            }
            match domain {
                Some(pats) => needs.push(Need { pats, positive: true }),
                None => {
                    let some = Need {
                        pats: vec![vec![Tok::One(Class::Any), Tok::Many(Class::Any)]],
                        positive: true,
                    };
                    let mut full = needs.clone();
                    full.push(some);
                    // for multivalued keys an empty value is the same as none (docs): only if a policy writes one
                    let empty_ok = cs.iter().all(|(c, _)| c.op.quant.is_none())
                        || cs.iter().any(|(c, _)| c.values.iter().any(String::is_empty));
                    let found = self.string(&full);
                    if found.is_some() || !empty_ok {
                        return found;
                    }
                }
            }
            return self.string(&needs);
        }
        // Numbers, dates, IPs: values next to a boundary are enough, nothing changes between boundaries
        if fam == 3 {
            let nets: Vec<_> = cs
                .iter()
                .map(|(c, hit)| {
                    (c.values.iter().filter_map(|v| value::cidr(v)).collect::<Vec<_>>(), *hit)
                })
                .collect();
            // aws:SourceIp is a public address. Requests through a VPC endpoint do not have the key, and
            // Access Analyzer does not count a private range as access either.
            let public = key == "aws:sourceip";
            let private = |n: u128| value::PRIVATE.iter().any(|(lo, hi)| *lo <= n && n <= *hi);
            let mut points = vec![(false, 0xCB00_710A), (false, 0x0A00_0005)];
            for (v6, lo, hi) in nets.iter().flat_map(|n| &n.0) {
                let max = if *v6 { u128::MAX } else { u32::MAX as u128 };
                points.push((*v6, *lo));
                points.extend((*hi < max).then(|| (*v6, hi + 1)));
            }
            points.extend(value::PRIVATE.iter().map(|(_, hi)| (false, hi + 1)));
            points.extend([(false, 0), (true, 0)]);
            return points
                .into_iter()
                .filter(|(v6, n)| *v6 || !public || !private(*n))
                .find(|(v6, n)| {
                    nets.iter().all(|(ns, hit)| {
                        ns.iter().any(|(s, lo, hi)| s == v6 && lo <= n && n <= hi) == *hit
                    })
                })
                .map(|(v6, n)| value::ip_text(v6, n));
        }
        let parse = |s: &str| {
            if fam == 2 { value::date(s) } else { s.parse().ok() }
        };
        let mut bounds: Vec<f64> =
            cs.iter().flat_map(|c| &c.0.values).filter_map(|v| parse(v)).collect();
        let mut points: Vec<f64> = vec![0.0];
        for b in &bounds {
            points.extend([*b, b.floor() + 1.0, b.ceil() - 1.0]);
        }
        // Whole boundaries: whole numbers. Fractional boundaries: also values in between.
        if bounds.iter().any(|b| b.fract() != 0.0) {
            bounds.sort_by(f64::total_cmp);
            points.extend(bounds.windows(2).map(|w| (w[0] + w[1]) / 2.0));
        }
        points
            .into_iter()
            .filter(|x| *x >= 0.0 || bounds.iter().any(|b| *b < 0.0))
            .find(|x| {
                cs.iter().all(|(c, hit)| {
                    let cmp = match c.op.kind {
                        Kind::Num(m) | Kind::Date(m) => m,
                        _ => Cmp::Eq,
                    };
                    c.values.iter().filter_map(|v| parse(v)).any(|b| value::compare(cmp, *x, b))
                        == *hit
                })
            })
            .map(|x| x.to_string())
    }
}
