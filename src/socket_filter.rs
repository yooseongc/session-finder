use ipnet::IpNet;
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

#[derive(Clone, Debug, PartialEq)]
pub struct Expression {
    pub text: String,
    node: Node,
}
#[derive(Clone, Debug, PartialEq)]
enum Node {
    Tcp,
    Family(bool),
    Endpoint(Side, Predicate),
    Not(Box<Node>),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Side {
    Either,
    Local,
    Peer,
}
#[derive(Clone, Debug, PartialEq)]
enum Predicate {
    Host(IpAddr),
    Net(IpNet),
    Ports(u16, u16),
}
impl Predicate {
    fn matches(&self, addr: SocketAddr) -> bool {
        match self {
            Self::Host(ip) => addr.ip() == *ip,
            Self::Net(net) => net.contains(&addr.ip()),
            Self::Ports(lo, hi) => (*lo..=*hi).contains(&addr.port()),
        }
    }
}
impl Node {
    fn matches(&self, local: SocketAddr, peer: SocketAddr) -> bool {
        match self {
            Self::Tcp => true,
            Self::Family(v6) => local.is_ipv6() == *v6,
            Self::Endpoint(side, p) => match side {
                Side::Local => p.matches(local),
                Side::Peer => p.matches(peer),
                Side::Either => p.matches(local) || p.matches(peer),
            },
            Self::Not(n) => !n.matches(local, peer),
            Self::And(a, b) => a.matches(local, peer) && b.matches(local, peer),
            Self::Or(a, b) => a.matches(local, peer) || b.matches(local, peer),
        }
    }
}
impl Expression {
    pub fn matches(&self, local: SocketAddr, peer: SocketAddr) -> bool {
        self.node.matches(local, peer)
    }
}
type Tokens<'a> = std::iter::Peekable<std::str::SplitWhitespace<'a>>;
fn atom(tokens: &mut Tokens<'_>) -> Result<Node, String> {
    let mut word = tokens.next().ok_or("expected endpoint predicate")?;
    match word {
        "(" => {
            let n = expression(tokens)?;
            if tokens.next() != Some(")") {
                return Err("missing ')'".into());
            }
            return Ok(n);
        }
        "not" => return Ok(Node::Not(Box::new(atom(tokens)?))),
        "tcp" => {
            if !matches!(
                tokens.peek(),
                Some(&("src" | "dst" | "host" | "net" | "port" | "portrange"))
            ) {
                return Ok(Node::Tcp);
            }
            word = tokens.next().unwrap();
        }
        "ip" | "ip6" => return Ok(Node::Family(word == "ip6")),
        _ => (),
    }
    let side = match word {
        "src" => Side::Local,
        "dst" => Side::Peer,
        _ => Side::Either,
    };
    if !matches!(side, Side::Either) {
        word = tokens
            .next()
            .ok_or("expected host, net, port or portrange")?;
    }
    let value = tokens
        .next()
        .ok_or_else(|| format!("missing value for {word}"))?;
    let port = |s: &str| s.parse::<u16>().map_err(|_| format!("invalid port {s}"));
    let pred = match word {
        "host" => Predicate::Host(value.parse().map_err(|_| "expected numeric IP address")?),
        "net" => Predicate::Net(value.parse().map_err(|_| "expected IPv4/IPv6 CIDR")?),
        "port" => {
            let p = port(value)?;
            Predicate::Ports(p, p)
        }
        "portrange" => {
            let (a, b) = value.split_once('-').ok_or("expected low-high")?;
            let (a, b) = (port(a)?, port(b)?);
            if a > b {
                return Err("reversed port range".into());
            }
            Predicate::Ports(a, b)
        }
        _ => return Err(format!("unsupported endpoint predicate: {word}")),
    };
    Ok(Node::Endpoint(side, pred))
}
fn expression(tokens: &mut Tokens<'_>) -> Result<Node, String> {
    let mut n = atom(tokens)?;
    while let Some(op @ ("and" | "or")) = tokens.peek().copied() {
        tokens.next();
        let right = Box::new(atom(tokens)?);
        n = if op == "and" {
            Node::And(Box::new(n), right)
        } else {
            Node::Or(Box::new(n), right)
        };
    }
    Ok(n)
}
impl FromStr for Expression {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        if text.len() > 512 {
            return Err("endpoint filter exceeds 512 bytes".into());
        }
        let spaced = text.replace('(', " ( ").replace(')', " ) ");
        let mut tokens = spaced.split_whitespace().peekable();
        let node = expression(&mut tokens)?;
        if let Some(extra) = tokens.next() {
            return Err(format!(
                "unexpected '{extra}'; use and/or between predicates"
            ));
        }
        Ok(Self {
            text: text.trim().into(),
            node,
        })
    }
}
