//! Typed commands: the common MDM commands queued from checked input, for many enrollments or a group, in one statement.
//!
//! `fc-domain` builds the plist from validated typed input and says where each command may go; this module queues it:
//! the whole call is one transaction and one set-based statement however many enrollments it names (see
//! `fc_store::commands::enqueue_bulk_ids`), a command is stored once, and the User Enrollment restrictions of
//! `fc_domain::restrict` are applied as for any command.

use crate::{App, AppError, Result};
use fc_domain::command::SEALED_PAYLOAD_MAGIC;
use fc_domain::typed::{command_uuid, with_unlock_token, TypedCommand};
use fc_domain::{Command, EnrollmentId, Event, EventKind};
use fc_store::commands::{self, Applicability};
use fc_store::{desired, enrollments, groups, idempotency, push};
use serde_json::{json, Value};

/// Who a typed command goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandTarget {
    Enrollments(Vec<EnrollmentId>),
    /// Every member of a group, read inside the statement.
    Group(String),
}

#[derive(Debug, Clone)]
pub struct TypedRequest {
    pub command: TypedCommand,
    pub target: CommandTarget,
    /// Queue the command without waking the devices.
    pub no_push: bool,
    pub idempotency_key: Option<String>,
    /// The caller's reason for the command, stored with it and echoed on its result.
    pub correlation_id: String,
    /// Who asked (the `X-Actor` header): recorded in the event.
    pub actor: String,
}

/// What queuing a typed command did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TypedOutcome {
    /// The command's UUID (one for the whole call; empty for a command made for each device, such as `ClearPasscode`).
    pub command_uuid: String,
    pub request_type: String,
    /// Enrollments the target named that exist (the group's members, for a group).
    pub targets: i64,
    /// Queue rows added (an enrollment that already had the command adds none).
    pub queued: i64,
    /// Ids that are not enrollments (a sample, and how many).
    pub unknown: Vec<String>,
    pub unknown_total: i64,
    /// Enrollments the command may not go to (a platform it does not exist on, a device that must be supervised and is not, a
    /// device with no unlock token), a sample and how many.
    pub not_applicable: Vec<String>,
    pub not_applicable_total: i64,
}

impl TypedOutcome {
    fn to_json(&self) -> Value {
        json!({
            "command_uuid": self.command_uuid, "request_type": self.request_type, "targets": self.targets, "queued": self.queued,
            "unknown": self.unknown, "unknown_total": self.unknown_total, "not_applicable": self.not_applicable, "not_applicable_total": self.not_applicable_total,
        })
    }

    fn from_json(v: &Value) -> Result<Self> {
        let bad = || AppError::Internal("stored idempotent response is malformed".into());
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned).ok_or_else(bad);
        let num = |k: &str| v.get(k).and_then(Value::as_i64).ok_or_else(bad);
        let list = |k: &str| -> Result<Vec<String>> { Ok(v.get(k).and_then(Value::as_array).ok_or_else(bad)?.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect()) };
        Ok(Self {
            command_uuid: text("command_uuid")?,
            request_type: text("request_type")?,
            targets: num("targets")?,
            queued: num("queued")?,
            unknown: list("unknown")?,
            unknown_total: num("unknown_total")?,
            not_applicable: list("not_applicable")?,
            not_applicable_total: num("not_applicable_total")?,
        })
    }
}

fn random_uuid() -> String {
    command_uuid(*uuid::Uuid::new_v4().as_bytes())
}

fn problems_text(p: &[fc_domain::typed::Problem]) -> String {
    let shown: Vec<String> = p.iter().take(5).map(ToString::to_string).collect();
    let more = if p.len() > 5 { format!(" (and {} more problems)", p.len() - 5) } else { String::new() };
    format!("the command is not valid: {}{more}", shown.join("; "))
}

impl App {
    /// A stored payload as it is handed to a device: one that was sealed is opened. Anything else is returned as it is.
    pub(crate) fn open_command(&self, mut c: Command) -> Result<Command> {
        if fc_domain::command::is_sealed_payload(&c.payload) {
            let plain = self.inner.sealer.open(&c.payload[SEALED_PAYLOAD_MAGIC.len()..]).map_err(|_| AppError::Internal(format!("the sealed payload of command {} cannot be opened: was the master key changed?", c.uuid)))?;
            c.payload = plain;
        }
        Ok(c)
    }

    /// The bytes a command is stored as: the plist itself, or, when it holds a secret, the plist sealed behind a marker.
    pub(crate) fn storable_payload(&self, plist: Vec<u8>, secret: bool) -> Vec<u8> {
        if !secret {
            return plist;
        }
        let mut out = SEALED_PAYLOAD_MAGIC.to_vec();
        out.extend(self.inner.sealer.seal(&plist));
        out
    }

    /// Builds a typed command into a stored [`Command`] with `uuid`.
    pub(crate) fn make_command(&self, typed: &TypedCommand, uuid: &str, unlock_token: Option<&[u8]>) -> Result<Command> {
        let mut built = typed.build().map_err(|p| AppError::Invalid(problems_text(&p)))?;
        if let Some(t) = unlock_token {
            built = with_unlock_token(built, t);
        }
        let plist = self.encode_plist(&built.plist(uuid))?;
        Ok(Command { uuid: uuid.to_owned(), request_type: built.request_type, payload: self.storable_payload(plist, typed.carries_secret()), queries: built.queries, correlation_id: String::new() })
    }

    /// Queues a typed command for the enrollments named, or for every member of a group, and wakes them (unless `no_push`),
    /// in one transaction and one statement. With an idempotency key a repeat returns the first call's outcome.
    pub async fn enqueue_typed(&self, req: TypedRequest) -> Result<TypedOutcome> {
        let request_type = req.command.request_type();
        let refuse = |why: String| {
            self.inner.metrics.typed_command("refused");
            AppError::Invalid(why)
        };
        let problems = req.command.problems();
        if !problems.is_empty() {
            return Err(refuse(problems_text(&problems)));
        }
        if req.command.answer_is_secret() {
            return Err(refuse(format!("{request_type} is answered with a secret: start a workflow (WorkflowService/Start), which files the answer in the vault and keeps it out of the queue and the event feed")));
        }
        let max = self.settings().get_i64("commands.bulk_max").unwrap_or(1_000_000);
        match &req.target {
            CommandTarget::Enrollments(ids) if ids.is_empty() => return Err(refuse("name at least one enrollment to queue the command for".into())),
            CommandTarget::Enrollments(ids) if ids.len() as i64 > max => return Err(refuse(format!("the call names {} enrollments; at most {max} at a time (commands.bulk_max): split it, or use a group", ids.len()))),
            CommandTarget::Group(g) if g.is_empty() => return Err(refuse("name a group".into())),
            CommandTarget::Enrollments(_) | CommandTarget::Group(_) => {}
        }
        if req.command.needs_unlock_token() && !matches!(req.target, CommandTarget::Enrollments(_)) {
            return Err(refuse(format!("{request_type} uses each device's own unlock token: name the enrollments, not a group")));
        }
        let key = req.idempotency_key.as_deref().filter(|k| !k.is_empty()).map(|k| format!("typed:{k}"));
        let mut tx = self.begin().await?;
        if let Some(k) = &key {
            if let Some(v) = idempotency::get(&mut tx, k).await? {
                return TypedOutcome::from_json(&v);
            }
        }
        // A person's own device takes only the commands Apple allows on it.
        let (restricted, restricted_total): (Vec<(EnrollmentId, fc_domain::EnrollmentKind)>, i64) = match &req.target {
            CommandTarget::Enrollments(ids) => {
                let r = enrollments::restricted_kinds(&mut tx, ids).await?;
                let n = r.len() as i64;
                (r, n)
            }
            CommandTarget::Group(g) => {
                let Some(group) = groups::get(&mut tx, g).await? else { return Err(AppError::NotFound(format!("group {g}"))) };
                if group.member_count > max {
                    return Err(refuse(format!("group {} has {} members; at most {max} at a time (commands.bulk_max)", group.name, group.member_count)));
                }
                commands::restricted_in_group(&mut tx, g, 50).await?
            }
        };
        let queries = req.command.build().map(|b| b.queries).unwrap_or_default();
        let refused: Vec<String> = restricted.iter().filter_map(|(id, kind)| fc_domain::restrict::check_command(*kind, &request_type, &queries).err().map(|r| format!("{id}: {r}"))).collect();
        if !refused.is_empty() {
            let shown = refused.iter().take(3).cloned().collect::<Vec<_>>().join("; ");
            let more = if restricted_total > 3 { format!(" (and {} more enrollments)", restricted_total - 3) } else { String::new() };
            return Err(refuse(format!("the command was not queued for any enrollment: {shown}{more}")));
        }
        let req_info = req.command.requirements();
        let applicability = Applicability { platforms: req_info.platform_names().into_iter().map(str::to_owned).collect(), supervised_on: req_info.supervised_names().into_iter().map(str::to_owned).collect() };

        let outcome = if req.command.needs_unlock_token() {
            let CommandTarget::Enrollments(ids) = &req.target else { unreachable!("checked above") };
            self.enqueue_with_unlock_tokens(&mut tx, &req.command, ids, req.no_push, &request_type, &req.correlation_id).await?
        } else {
            let uuid = random_uuid();
            let mut command = self.make_command(&req.command, &uuid, None)?;
            command.correlation_id = req.correlation_id.clone();
            let wake = !req.no_push;
            let r = match &req.target {
                CommandTarget::Enrollments(ids) => commands::enqueue_bulk_ids(&mut tx, &command, ids, &applicability, wake).await?,
                CommandTarget::Group(g) => commands::enqueue_bulk_group(&mut tx, &command, g, &applicability, wake).await?,
            };
            TypedOutcome {
                command_uuid: uuid,
                request_type: request_type.clone(),
                targets: r.known,
                queued: r.queued,
                unknown: r.unknown,
                unknown_total: r.unknown_total,
                not_applicable: r.not_applicable,
                not_applicable_total: r.not_applicable_total,
            }
        };
        let (target_kind, target_n) = match &req.target {
            CommandTarget::Enrollments(ids) => ("enrollments", ids.len() as i64),
            CommandTarget::Group(_) => ("group", outcome.targets),
        };
        let mut payload = json!({ "command_uuid": outcome.command_uuid, "request_type": request_type, "target": target_kind, "targets": target_n, "queued": outcome.queued, "not_applicable": outcome.not_applicable_total, "by": req.actor });
        if let CommandTarget::Group(g) = &req.target {
            payload["group"] = json!(g);
        }
        self.append_event(&mut tx, &Event { kind: EventKind::CommandsQueued, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        if let Some(k) = &key {
            if !idempotency::put(&mut tx, k, &outcome.to_json()).await? {
                // A concurrent call with the same key committed first: undo ours and answer with theirs.
                drop(tx);
                let mut c = self.acquire().await?;
                let v = idempotency::get(&mut c, k).await?.ok_or_else(|| AppError::Internal("idempotency key vanished".into()))?;
                return TypedOutcome::from_json(&v);
            }
        }
        tx.commit().await?;
        self.inner.metrics.typed_command("queued");
        self.inner.metrics.command_queued(&request_type, outcome.queued.max(0) as u64);
        if outcome.queued > 0 && !req.no_push {
            self.inner.push_wake.notify_one();
        }
        Ok(outcome)
    }

    /// `ClearPasscode`: one command for each device, each with that device's own unlock token. The tokens are sealed in the
    /// database, so they are read and opened here, and the commands go in with the one statement `desired::enqueue_many` is.
    async fn enqueue_with_unlock_tokens(&self, tx: &mut sqlx::PgConnection, typed: &TypedCommand, ids: &[EnrollmentId], no_push: bool, request_type: &str, correlation: &str) -> Result<TypedOutcome> {
        let mut wanted: Vec<EnrollmentId> = ids.to_vec();
        wanted.sort();
        wanted.dedup();
        let tokens = enrollments::unlock_tokens(tx, &wanted).await?;
        let known: std::collections::BTreeSet<&EnrollmentId> = tokens.iter().map(|(i, _)| i).collect();
        let unknown: Vec<String> = wanted.iter().filter(|i| !known.contains(i)).map(|i| i.0.clone()).collect();
        let mut cmds: Vec<Command> = Vec::new();
        let mut pairs: Vec<(String, String, bool)> = Vec::new();
        let mut no_token: Vec<String> = Vec::new();
        for (id, sealed) in &tokens {
            let Some(token) = sealed.as_ref().and_then(|s| self.inner.sealer.open(s).ok()).filter(|t| !t.is_empty()) else {
                no_token.push(id.0.clone());
                continue;
            };
            let uuid = random_uuid();
            let mut command = self.make_command(typed, &uuid, Some(&token))?;
            command.correlation_id = correlation.to_owned();
            cmds.push(command);
            pairs.push((id.0.clone(), uuid, false));
        }
        let queued = desired::enqueue_many(tx, &cmds, &pairs).await?;
        if !no_push {
            push::enqueue_push(tx, &queued, self.inner.clock.now()).await?;
        }
        Ok(TypedOutcome {
            command_uuid: String::new(),
            request_type: request_type.to_owned(),
            targets: tokens.len() as i64,
            queued: queued.len() as i64,
            unknown_total: unknown.len() as i64,
            unknown: unknown.into_iter().take(20).collect(),
            not_applicable_total: no_token.len() as i64,
            not_applicable: no_token.into_iter().take(20).collect(),
        })
    }
}
