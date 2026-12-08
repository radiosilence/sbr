//! Cross-references between sections: every tag a field names exists.

use std::collections::HashSet;

use crate::{
    DnsOptions, DnsRuleAction, Error, Options, OutboundKind, Result, Rule, RuleAction, RuleKind, RuleSetSource,
};

impl Options {
    pub(crate) fn check_references(&self) -> Result<()> {
        let mut tags = HashSet::new();
        for (i, o) in self.outbounds.iter().enumerate() {
            if !tags.insert(o.tag.as_str()) {
                return Err(Error::at(
                    &format!("outbounds[{i}].tag"),
                    format!("duplicate tag {:?}", o.tag),
                ));
            }
        }
        let mut in_tags = HashSet::new();
        for (i, o) in self.inbounds.iter().enumerate() {
            if !in_tags.insert(o.tag.as_str()) {
                return Err(Error::at(
                    &format!("inbounds[{i}].tag"),
                    format!("duplicate tag {:?}", o.tag),
                ));
            }
        }
        let need = |path: String, tag: &str| -> Result<()> {
            if tags.contains(tag) {
                Ok(())
            } else {
                Err(Error::at(&path, format!("outbound not found: {tag}")))
            }
        };
        for (i, o) in self.outbounds.iter().enumerate() {
            let path = format!("outbounds[{i}]");
            let dial = match &o.kind {
                OutboundKind::Direct(d) => Some(d),
                OutboundKind::Socks(s) => Some(&s.dial),
                OutboundKind::Http(s) => Some(&s.dial),
                OutboundKind::Shadowsocks(s) => Some(&s.dial),
                OutboundKind::Trojan(s) => Some(&s.common.dial),
                OutboundKind::Vless(s) => Some(&s.common.dial),
                OutboundKind::Vmess(s) => Some(&s.common.dial),
                OutboundKind::Hysteria2(h) => Some(&h.dial),
                OutboundKind::Tuic(t) => Some(&t.dial),
                OutboundKind::ShadowTls(s) => Some(&s.dial),
                OutboundKind::AnyTls(s) => Some(&s.dial),
                OutboundKind::Ssh(s) => Some(&s.dial),
                OutboundKind::WireGuard(w) => Some(&w.dial),
                OutboundKind::Selector(g) => {
                    for t in &g.outbounds {
                        need(format!("{path}.outbounds"), t)?;
                    }
                    if let Some(d) = &g.default
                        && !g.outbounds.contains(d)
                    {
                        return Err(Error::at(
                            &format!("{path}.default"),
                            format!("{d} is not in outbounds"),
                        ));
                    }
                    None
                }
                OutboundKind::UrlTest(g) => {
                    for t in &g.outbounds {
                        need(format!("{path}.outbounds"), t)?;
                    }
                    None
                }
                OutboundKind::Block => None,
            };
            if let Some(det) = dial.and_then(|d| d.detour.as_deref()) {
                if det == o.tag {
                    return Err(Error::at(&format!("{path}.detour"), "detour to itself"));
                }
                need(format!("{path}.detour"), det)?;
            }
            if let Some(r) = dial.and_then(|d| d.domain_resolver.as_ref()) {
                self.need_dns_server(&format!("{path}.domain_resolver"), &r.server)?;
            }
        }
        if let Some(r) = &self.route.default_domain_resolver {
            self.need_dns_server("route.default_domain_resolver", &r.server)?;
        }
        if let Some(dns) = &self.dns {
            self.check_dns(dns, &tags, &in_tags)?;
        }
        if let Some(f) = &self.route.final_outbound {
            need("route.final".into(), f)?;
        }
        for rs in &self.route.rule_sets {
            if let RuleSetSource::Remote(r) = &rs.source
                && let Some(d) = &r.download_detour
            {
                need(format!("route.rule_set[{}].download_detour", rs.tag), d)?;
            }
        }
        if let Some(d) = self
            .experimental
            .clash_api
            .as_ref()
            .and_then(|c| c.external_ui_download_detour.as_deref())
        {
            need("experimental.clash_api.external_ui_download_detour".into(), d)?;
        }
        let mut stack: Vec<(&Rule, String)> = self
            .route
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r, format!("route.rules[{i}]")))
            .collect();
        while let Some((rule, path)) = stack.pop() {
            if let RuleAction::Route { outbound, .. } = &rule.action {
                need(format!("{path}.outbound"), outbound)?;
            }
            if let RuleAction::Resolve { server: Some(s), .. } = &rule.action {
                self.need_dns_server(&format!("{path}.server"), s)?;
            }
            if let RuleKind::Logical { rules, .. } = &rule.kind {
                stack.extend(rules.iter().enumerate().map(|(i, r)| (r, format!("{path}.rules[{i}]"))));
            }
            if let RuleKind::Default(m) = &rule.kind {
                for i in &m.inbound {
                    if !in_tags.contains(i.as_str()) {
                        return Err(Error::at(&format!("{path}.inbound"), format!("inbound not found: {i}")));
                    }
                }
                for rs in &m.rule_set {
                    if !self.route.rule_sets.iter().any(|r| &r.tag == rs) {
                        return Err(Error::at(
                            &format!("{path}.rule_set"),
                            format!("rule-set not found: {rs}"),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn need_dns_server(&self, path: &str, tag: &str) -> Result<()> {
        if self
            .dns
            .as_ref()
            .is_some_and(|d| d.servers.iter().any(|s| s.tag == tag))
        {
            Ok(())
        } else {
            Err(Error::at(path, format!("DNS server not found: {tag}")))
        }
    }

    fn check_dns(&self, dns: &DnsOptions, outbounds: &HashSet<&str>, inbounds: &HashSet<&str>) -> Result<()> {
        let mut tags = HashSet::new();
        for (i, s) in dns.servers.iter().enumerate() {
            let path = format!("dns.servers[{i}]");
            if !tags.insert(s.tag.as_str()) {
                return Err(Error::at(&format!("{path}.tag"), format!("duplicate tag {:?}", s.tag)));
            }
            if let Some(d) = &s.dial.detour
                && !outbounds.contains(d.as_str())
            {
                return Err(Error::at(&format!("{path}.detour"), format!("outbound not found: {d}")));
            }
            if let Some(r) = &s.dial.domain_resolver {
                let rpath = if s.legacy.is_some() {
                    format!("{path}.address_resolver")
                } else {
                    format!("{path}.domain_resolver")
                };
                if r.server == s.tag {
                    return Err(Error::at(&rpath, "resolver is the server itself"));
                }
                self.need_dns_server(&rpath, &r.server)?;
            }
        }
        if let Some(f) = &dns.final_server {
            self.need_dns_server("dns.final", f)?;
        }
        let mut stack: Vec<(&Rule, String)> = Vec::new();
        for (i, r) in dns.rules.iter().enumerate() {
            let path = format!("dns.rules[{i}]");
            if let DnsRuleAction::Route { server, .. } = &r.action {
                self.need_dns_server(&format!("{path}.server"), server)?;
            }
            stack.push((&r.rule, path));
        }
        while let Some((rule, path)) = stack.pop() {
            match &rule.kind {
                RuleKind::Logical { rules, .. } => {
                    stack.extend(rules.iter().enumerate().map(|(i, r)| (r, format!("{path}.rules[{i}]"))));
                }
                RuleKind::Default(m) => {
                    for i in &m.inbound {
                        if !inbounds.contains(i.as_str()) {
                            return Err(Error::at(&format!("{path}.inbound"), format!("inbound not found: {i}")));
                        }
                    }
                    for o in &m.outbound {
                        if o != "any" && !outbounds.contains(o.as_str()) {
                            return Err(Error::at(
                                &format!("{path}.outbound"),
                                format!("outbound not found: {o}"),
                            ));
                        }
                    }
                    for rs in &m.rule_set {
                        if !self.route.rule_sets.iter().any(|r| &r.tag == rs) {
                            return Err(Error::at(
                                &format!("{path}.rule_set"),
                                format!("rule-set not found: {rs}"),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
