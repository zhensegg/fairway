//! Exact virtual hosts, then longest path prefix within the selected site.
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hyper::Uri;

use crate::config::RouteConfig;
use crate::lb::Upstream;

type Rules = Vec<(String, Arc<Upstream>)>;

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidHost;

pub struct Router {
    sites: HashMap<String, Rules>,
    legacy: Rules,
}

// ASCII DNS names only. Accept an optional root dot, never an empty label.
pub(crate) fn domain(name: &str) -> Result<&str, InvalidHost> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(InvalidHost);
    }
    Ok(name)
}

fn authority(value: &str) -> Result<&str, InvalidHost> {
    let name = match value.split_once(':') {
        Some((host, port)) => {
            if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                return Err(InvalidHost);
            }
            host
        }
        None => value,
    };
    domain(name)
}

pub fn validate(routes: &[RouteConfig]) -> Result<(), String> {
    let scoped = routes.iter().any(|r| r.host.is_some());
    let mut keys = HashSet::new();
    for r in routes {
        let host = match r.host.as_deref() {
            Some(name) => domain(name)
                .map_err(|_| "route host must be an exact ASCII domain without a port")?
                .to_ascii_lowercase(),
            None if scoped => {
                return Err("set host on every route or omit it on every route".into())
            }
            None => String::new(),
        };
        if !keys.insert((host, &r.path)) {
            return Err(format!("duplicate route for host and path {:?}", r.path));
        }
    }
    Ok(())
}

fn path_matches(path: &str, prefix: &str) -> bool {
    path == prefix
        || (path.starts_with(prefix)
            && (prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')))
}

impl Router {
    pub fn build(cfg: &crate::config::Config, upstreams: &[Arc<Upstream>]) -> Self {
        let mut router = Self {
            sites: HashMap::new(),
            legacy: Vec::new(),
        };
        for r in &cfg.routes {
            let rules = match &r.host {
                Some(name) => router
                    .sites
                    .entry(name.trim_end_matches('.').to_ascii_lowercase())
                    .or_default(),
                None => &mut router.legacy,
            };
            let up = upstreams
                .iter()
                .find(|up| up.name == r.upstream)
                .expect("validated upstream");
            rules.push((r.path.clone(), Arc::clone(up)));
        }
        for rules in router
            .sites
            .values_mut()
            .chain(std::iter::once(&mut router.legacy))
        {
            rules.sort_by_key(|(prefix, _)| Reverse(prefix.len()));
        }
        router
    }

    /// The caller passes all Host headers before removing hop-by-hop fields.
    pub fn select<'h>(
        &self,
        uri: &Uri,
        mut hosts: impl Iterator<Item = &'h [u8]>,
    ) -> Result<Option<&Arc<Upstream>>, InvalidHost> {
        let rules = if self.sites.is_empty() {
            &self.legacy
        } else {
            let header = hosts
                .next()
                .map(|v| authority(std::str::from_utf8(v).map_err(|_| InvalidHost)?))
                .transpose()?;
            if hosts.next().is_some() {
                return Err(InvalidHost);
            }
            let target = uri.authority().map(|a| authority(a.as_str())).transpose()?;
            let host = match (target, header) {
                (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => return Err(InvalidHost),
                (Some(a), _) | (_, Some(a)) => a,
                _ => return Err(InvalidHost),
            };
            let key = if host.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(host.to_ascii_lowercase())
            } else {
                Cow::Borrowed(host)
            };
            let Some(rules) = self.sites.get(key.as_ref()) else {
                return Ok(None);
            };
            rules
        };
        Ok(rules
            .iter()
            .find(|(p, _)| path_matches(uri.path(), p))
            .map(|(_, u)| u))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scoped() -> Router {
        Router {
            sites: HashMap::from([("a.test".into(), vec![])]),
            legacy: vec![],
        }
    }

    #[test]
    fn duplicate_or_missing_authority_is_rejected() {
        let router = scoped();
        let uri = Uri::from_static("/");
        let host = b"a.test".as_slice();
        assert!(router.select(&uri, std::iter::empty()).is_err());
        assert!(router.select(&uri, [host, host].into_iter()).is_err());
        assert!(router
            .select(&uri, [b"\xff".as_slice()].into_iter())
            .is_err());
    }

    #[test]
    fn authority_and_host_must_agree() {
        let router = scoped();
        let uri = Uri::from_static("https://a.test:443/");
        assert!(router.select(&uri, std::iter::empty()).is_ok());
        assert!(router
            .select(&uri, std::iter::once(b"A.Test.".as_slice()))
            .is_ok());
        assert!(router
            .select(&uri, std::iter::once(b"b.test".as_slice()))
            .is_err());
    }
}
