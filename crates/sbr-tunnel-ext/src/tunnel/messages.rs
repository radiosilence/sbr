//! Requests from the app.

use std::sync::Arc;

use sbr_apple::api::Sbr;
use sbr_message::{Connections, Group, Request, Response, Stats};

use super::{State, Tunnel, load_configuration, saved_state};
use crate::{logs, rules};

impl Tunnel {
    pub fn handle_message(self: &Arc<Self>, data: &[u8]) -> Vec<u8> {
        let response = serde_json::from_slice::<Request>(data)
            .map_err(|e| e.to_string())
            .and_then(|r| self.handle(r))
            .unwrap_or_else(|error| Response {
                error: Some(error),
                ..Response::default()
            });
        serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec())
    }

    fn handle(self: &Arc<Self>, request: Request) -> Result<Response, String> {
        match request {
            Request::Logs {} => {
                return Ok(Response {
                    logs: Some(logs::snapshot()),
                    ..Response::default()
                });
            }
            Request::Profile {} => {
                let current = self.state().remote.map(|r| r.url);
                let profile = self
                    .load_snapshot(&self.provider.config())
                    .filter(|s| Some(&s.url) == current.as_ref());
                return Ok(Response {
                    profile,
                    ..Response::default()
                });
            }
            Request::Erase {} => {
                self.erase();
                return Ok(Response::default());
            }
            _ => {}
        }
        let core = self.core().ok_or("sbr is not running")?;
        let groups = |core: &Sbr| Response {
            groups: Some(groups(core)),
            ..Response::default()
        };
        Ok(match request {
            Request::Groups {} => groups(&core),
            Request::Select { group, member } => {
                if !core.select(&group, &member) {
                    return Err(format!("no member {member} in group {group}"));
                }
                groups(&core)
            }
            Request::UrlTest { group } => {
                core.url_test(&group);
                groups(&core)
            }
            Request::Stats {} => Response {
                stats: Some(stats(&core)),
                ..Response::default()
            },
            Request::Connections {} => Response {
                connections: connections(&core),
                ..Response::default()
            },
            Request::CloseConnection { id } => {
                core.close_connection(&id);
                Response {
                    connections: connections(&core),
                    ..Response::default()
                }
            }
            Request::Reload {
                config,
                remote,
                log_level,
                rules,
            } => {
                let pc = self.provider.config();
                let current = self.state();
                let mut saved = match config {
                    None => saved_state(&pc),
                    Some(_) => State {
                        remote,
                        log_level,
                        rules: current.rules.clone(),
                    },
                };
                if let Some(rules) = rules {
                    saved.rules = rules;
                }
                // A copy the tunnel downloaded after the app's wins: the app
                // may not have picked it up yet.
                let text = match config {
                    Some(c) => c,
                    None => load_configuration(&pc)?,
                };
                let (text, latest) = self.newest(text, saved.remote.clone(), &pc);
                self.run(&text, saved.log_level.as_deref(), &saved.rules)?;
                for (domain, subdomains) in rules::changed_domains(&current.rules, &saved.rules) {
                    core.close_domain(&domain, subdomains);
                }
                self.set_state(State {
                    remote: latest,
                    ..saved
                });
                self.schedule_refresh(None);
                groups(&core)
            }
            Request::Logs {} | Request::Profile {} | Request::Erase {} => Response::default(),
        })
    }
}

fn groups(core: &Sbr) -> Vec<Group> {
    core.groups_json()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default()
}

fn connections(core: &Sbr) -> Option<Connections> {
    core.connections_json(200).and_then(|j| serde_json::from_str(&j).ok())
}

fn stats(core: &Sbr) -> Stats {
    let s = core.stats();
    Stats {
        memory_footprint: s.memory_footprint,
        memory_available: s.memory_available,
        active_connections: s.active_connections,
        udp_sessions: s.udp_sessions,
        uplink_bytes: s.uplink_bytes,
        downlink_bytes: s.downlink_bytes,
        cpu_time_micros: s.cpu_time_us,
    }
}
