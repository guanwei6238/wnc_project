use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::system::command::{self, CommandError};
use nftables::batch::Batch;
use nftables::expr::{
    BinaryOperation, CT, Expression, Meta, MetaKey, NamedExpression, Payload, PayloadField, SetItem, SymHash, Verdict,
};
use nftables::schema::{self, FlushObject, NfCmd, NfListObject};
use nftables::stmt::{self, Counter, JumpTarget, Log, Operator, QueueFlag, VerdictMap};
use nftables::types::{NfChainPolicy, NfChainType, NfFamily, NfHook};
use super::nfqueue::QueueRange;

pub const DEFAULT_PATH: &str = "/usr/sbin/nft";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nft {
    path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftInfo {
    pub version: Option<String>,
    pub json: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Inet,
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inet => "inet",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Accept,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    Counter,
    Jump(String),
    Queue { queue: QueueRange, bypass: bool },
    Log { group: u16 },
    JumpBySymhash(Vec<String>),
    Drop,
    Accept,
    InputName(String),
    OutputName(String),
    CtMarkHas(u32),
    CtMarkLacks(u32),
    CtMarkSet(u32),
    CtMarkClear(u32),
    TcpFlagsAny(Vec<TcpFlag>),
    TcpFlagsEq { mask: Vec<TcpFlag>, value: Vec<TcpFlag> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpFlag {
    Fin,
    Syn,
    Rst,
    Ack,
}

impl TcpFlag {
    fn name(self) -> &'static str {
        match self {
            Self::Fin => "fin",
            Self::Syn => "syn",
            Self::Rst => "rst",
            Self::Ack => "ack",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub family: Family,
    pub name: String,
    pub chains: Vec<BaseChain>,
    pub regular_chains: Vec<RegularChain>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseChain {
    pub name: String,
    pub hook: Hook,
    pub priority: i32,
    pub policy: Policy,
    pub rules: Vec<Vec<Statement>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegularChain {
    pub name: String,
    pub rules: Vec<Vec<Statement>>,
}

pub type NftError = CommandError;

impl Nft {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn info(&self) -> Result<NftInfo, NftError> {
        let stdout = self.run(&["-V"], b"").await?;
        Ok(NftInfo::parse(&String::from_utf8_lossy(&stdout)))
    }

    pub async fn replace_table(&self, table: &Table) -> Result<(), NftError> {
        self.apply(replace_batch(table)).await
    }

    pub async fn delete_table(&self, family: Family, name: &str) -> Result<(), NftError> {
        self.apply(delete_batch(family, name)).await
    }

    pub async fn replace_rules(
        &self,
        family: Family,
        table: &str,
        chain: &str,
        rules: &[Vec<Statement>],
    ) -> Result<(), NftError> {
        self.apply(replace_rules_batch(family, table, chain, rules)).await
    }

    async fn apply(&self, batch: Batch<'_>) -> Result<(), NftError> {
        let json = serde_json::to_vec(&batch.to_nftables()).expect("nftables schema serializes to JSON");
        self.run(&["-j", "-f", "-"], &json).await.map(drop)
    }

    async fn run(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>, NftError> {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        command::run(&self.path, &args, input).await
    }
}

impl NftInfo {
    fn parse(output: &str) -> Self {
        let mut lines = output.lines();
        let version = lines
            .next()
            .and_then(|line| line.strip_prefix("nftables v"))
            .and_then(|rest| rest.split_whitespace().next())
            .map(str::to_owned);
        let json = lines
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim() == "json")
            .and_then(|(_, value)| match value.trim() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            });
        Self { version, json }
    }
}

fn replace_batch(table: &Table) -> Batch<'_> {
    let mut batch = delete_batch(table.family, &table.name);
    batch.add(NfListObject::Table(schema_table(table.family, &table.name)));
    for chain in &table.regular_chains {
        batch.add(NfListObject::Chain(schema_chain(table.family, &table.name, &chain.name)));
    }
    for chain in &table.chains {
        batch.add(NfListObject::Chain(schema::Chain {
            _type: Some(NfChainType::Filter),
            hook: Some(hook(chain.hook)),
            prio: Some(chain.priority),
            policy: Some(policy(chain.policy)),
            ..schema_chain(table.family, &table.name, &chain.name)
        }));
    }
    let rules = table.regular_chains.iter().map(|c| (&c.name, &c.rules));
    for (chain, rules) in rules.chain(table.chains.iter().map(|c| (&c.name, &c.rules))) {
        add_rules(&mut batch, table.family, &table.name, chain, rules);
    }
    batch
}

fn replace_rules_batch<'a>(family: Family, table: &'a str, chain: &'a str, rules: &'a [Vec<Statement>]) -> Batch<'a> {
    let mut batch = Batch::new();
    batch.add_cmd(NfCmd::Flush(FlushObject::Chain(schema_chain(family, table, chain))));
    add_rules(&mut batch, family, table, chain, rules);
    batch
}

fn add_rules<'a>(batch: &mut Batch<'a>, f: Family, table: &'a str, chain: &'a str, rules: &'a [Vec<Statement>]) {
    for rule in rules {
        batch.add(NfListObject::Rule(schema::Rule {
            family: family(f),
            table: table.into(),
            chain: chain.into(),
            expr: rule.iter().map(statement).collect::<Vec<_>>().into(),
            ..Default::default()
        }));
    }
}

fn delete_batch(family: Family, name: &str) -> Batch<'_> {
    let mut batch = Batch::new();
    batch.add(NfListObject::Table(schema_table(family, name)));
    batch.delete(NfListObject::Table(schema_table(family, name)));
    batch
}

fn schema_table(f: Family, name: &str) -> schema::Table<'_> {
    schema::Table {
        family: family(f),
        name: name.into(),
        handle: None,
    }
}

fn schema_chain<'a>(f: Family, table: &'a str, name: &'a str) -> schema::Chain<'a> {
    schema::Chain {
        family: family(f),
        table: table.into(),
        name: name.into(),
        ..Default::default()
    }
}

fn family(family: Family) -> NfFamily {
    match family {
        Family::Inet => NfFamily::INet,
    }
}

fn hook(hook: Hook) -> NfHook {
    match hook {
        Hook::Forward => NfHook::Forward,
    }
}

fn policy(policy: Policy) -> NfChainPolicy {
    match policy {
        Policy::Accept => NfChainPolicy::Accept,
    }
}

fn statement(statement: &Statement) -> stmt::Statement<'_> {
    match statement {
        Statement::Counter => stmt::Statement::Counter(Counter::Anonymous(None)),
        Statement::Jump(chain) => stmt::Statement::Jump(JumpTarget {
            target: chain.as_str().into(),
        }),
        Statement::Queue { queue, bypass } => stmt::Statement::Queue(stmt::Queue {
            num: queue_num(*queue),
            flags: bypass.then(|| HashSet::from([QueueFlag::Bypass])),
        }),
        Statement::Log { group } => stmt::Statement::Log(Some(Log::new(Some(u32::from(*group))))),
        Statement::JumpBySymhash(chains) => stmt::Statement::VerdictMap(VerdictMap {
            key: Expression::Named(NamedExpression::SymHash(SymHash {
                hash_mod: chains.len() as u32,
                offset: Some(0),
            })),
            data: Expression::Named(NamedExpression::Set(
                chains
                    .iter()
                    .enumerate()
                    .map(|(i, chain)| {
                        SetItem::Mapping(
                            Expression::Number(i as u32),
                            Expression::Verdict(Verdict::Jump(JumpTarget { target: chain.as_str().into() })),
                        )
                    })
                    .collect(),
            )),
        }),
        Statement::Drop => stmt::Statement::Drop(None),
        Statement::Accept => stmt::Statement::Accept(None),
        Statement::InputName(name) => interface_is(MetaKey::Iifname, name),
        Statement::OutputName(name) => interface_is(MetaKey::Oifname, name),
        Statement::CtMarkHas(bits) => stmt::Statement::Match(stmt::Match {
            left: Expression::BinaryOperation(Box::new(BinaryOperation::AND(ct_mark(), Expression::Number(*bits)))),
            right: Expression::Number(*bits),
            op: Operator::EQ,
        }),
        Statement::CtMarkLacks(bits) => stmt::Statement::Match(stmt::Match {
            left: Expression::BinaryOperation(Box::new(BinaryOperation::AND(ct_mark(), Expression::Number(*bits)))),
            right: Expression::Number(0),
            op: Operator::EQ,
        }),
        Statement::CtMarkSet(bits) => stmt::Statement::Mangle(stmt::Mangle {
            key: ct_mark(),
            value: Expression::BinaryOperation(Box::new(BinaryOperation::OR(vec![ct_mark(), Expression::Number(*bits)]))),
        }),
        Statement::CtMarkClear(bits) => stmt::Statement::Mangle(stmt::Mangle {
            key: ct_mark(),
            value: Expression::BinaryOperation(Box::new(BinaryOperation::AND(ct_mark(), Expression::Number(!*bits)))),
        }),
        Statement::TcpFlagsAny(flags) => stmt::Statement::Match(stmt::Match {
            left: tcp_flags(),
            right: Expression::List(flags.iter().map(|f| Expression::String(f.name().into())).collect()),
            op: Operator::IN,
        }),
        Statement::TcpFlagsEq { mask, value } => stmt::Statement::Match(stmt::Match {
            left: Expression::BinaryOperation(Box::new(BinaryOperation::AND(tcp_flags(), flag_set(mask)))),
            right: flag_set(value),
            op: Operator::EQ,
        }),
    }
}

fn interface_is(key: MetaKey, name: &str) -> stmt::Statement<'static> {
    stmt::Statement::Match(stmt::Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key })),
        right: Expression::String(name.to_owned().into()),
        op: Operator::EQ,
    })
}

fn ct_mark() -> Expression<'static> {
    Expression::Named(NamedExpression::CT(CT {
        key: "mark".into(),
        family: None,
        dir: None,
    }))
}

fn tcp_flags() -> Expression<'static> {
    Expression::Named(NamedExpression::Payload(Payload::PayloadField(PayloadField {
        protocol: "tcp".into(),
        field: "flags".into(),
    })))
}

fn flag_set(flags: &[TcpFlag]) -> Expression<'static> {
    match flags {
        [] => Expression::Number(0),
        [flag] => Expression::String(flag.name().into()),
        flags => Expression::BinaryOperation(Box::new(BinaryOperation::OR(
            flags.iter().map(|f| Expression::String(f.name().into())).collect(),
        ))),
    }
}

fn queue_num(queue: QueueRange) -> Expression<'static> {
    if queue.first() == queue.last() {
        return Expression::Number(queue.first().into());
    }
    Expression::Named(NamedExpression::SymHash(SymHash {
        hash_mod: u32::from(queue.last() - queue.first()) + 1,
        offset: Some(queue.first().into()),
    }))
}

#[cfg(test)]
mod tests;
