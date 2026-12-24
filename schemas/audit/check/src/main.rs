//! Checks audit records against the schema (SEC-AUD-001).
//!
//! With no arguments it checks every fixture. With file arguments it prints a verdict for each record.
//! It judges one record at a time. Rules that span records belong to the collector.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;
use std::{env, fmt, fs};

use data_encoding::BASE64;
use jsonschema::error::ValidationErrorKind;
use jsonschema::{Registry, Validator};
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const ENVELOPE: &str = include_str!("../../envelope.schema.json");
const EVENT: &str = include_str!("../../event.schema.json");
const EVIDENCE: &str = include_str!("../../evidence.schema.json");
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../fixtures/audit");

/// Why a record was rejected: where, and which schema keyword refused it. `decoded`, `contract` and `self_link` are the checker's own rules.
#[derive(Debug, Deserialize, PartialEq)]
struct Fault {
    path: String,
    keyword: String,
}

#[derive(Debug)]
enum Verdict {
    Valid,
    /// The envelope holds but this schema does not know the event type. Keep the record and do not interpret it.
    Unrecognised,
    Rejected(Vec<Fault>),
}

struct Schema {
    envelope: Validator,
    event: Validator,
    evidence: Validator,
    envelope_doc: Value,
    event_doc: Value,
}

impl Schema {
    fn load() -> Result<Self> {
        let envelope_doc: Value = serde_json::from_str(ENVELOPE)?;
        let event_doc: Value = serde_json::from_str(EVENT)?;
        let evidence_doc: Value = serde_json::from_str(EVIDENCE)?;
        let id = |doc: &Value| doc["$id"].as_str().map(str::to_owned).ok_or("no $id");
        let registry = Registry::new()
            .add(id(&envelope_doc)?, envelope_doc.clone())?
            .add(id(&event_doc)?, event_doc.clone())?
            .prepare()?;
        let build = |doc: &Value| {
            jsonschema::options()
                .with_registry(&registry)
                .should_validate_formats(true)
                .build(doc)
                .map_err(|e| e.to_string())
        };
        Ok(Self {
            envelope: build(&envelope_doc)?,
            event: build(&event_doc)?,
            evidence: build(&evidence_doc)?,
            envelope_doc,
            event_doc,
        })
    }

    fn event_types(&self) -> Vec<&str> {
        let types = self.event_doc["properties"]["event_type"]["enum"].as_array();
        types
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    }

    fn judge(&self, record: &Value) -> Verdict {
        let known = record["event_type"]
            .as_str()
            .is_none_or(|t| self.event_types().contains(&t));
        let validator = if known { &self.event } else { &self.envelope };
        let mut faults = faults(validator, record);
        if known {
            check_encoded(record, "", &mut faults);
            check_links(record, &mut faults);
            if record["event_type"] == "authorization.decision" {
                check_decision(record, &mut faults);
            }
        }
        match (faults.is_empty(), known) {
            (false, _) => Verdict::Rejected(faults),
            (true, true) => Verdict::Valid,
            (true, false) => Verdict::Unrecognised,
        }
    }

    /// The evidence that a launch's intent refers to, which is not a record.
    fn judge_evidence(&self, content: &Value) -> Verdict {
        let mut faults = faults(&self.evidence, content);
        check_encoded(content, "", &mut faults);
        match faults.is_empty() {
            true => Verdict::Valid,
            false => Verdict::Rejected(faults),
        }
    }

    /// The sensitivity class of every record field by path, or `None` where the schema gives no class.
    fn classes(&self) -> BTreeMap<String, Option<&str>> {
        let mut out = BTreeMap::new();
        let envelope = self.envelope_doc["properties"]
            .as_object()
            .expect("envelope properties");
        for (name, field) in envelope.iter().filter(|(name, _)| *name != "body") {
            self.classify(field, name, &mut out);
        }
        for branch in self.event_doc["allOf"].as_array().expect("event branches") {
            let definition = self.resolve(&branch["then"]);
            for layer in [definition, self.resolve(definition)] {
                for (name, field) in layer["properties"].as_object().into_iter().flatten() {
                    if name == "body" || !envelope.contains_key(name) {
                        self.classify(field, name, &mut out);
                    }
                }
            }
        }
        out
    }

    fn resolve<'a>(&'a self, schema: &'a Value) -> &'a Value {
        let pointer = schema["$ref"].as_str().and_then(|r| r.strip_prefix('#'));
        pointer.map_or(schema, |p| {
            self.event_doc.pointer(p).expect("local $ref resolves")
        })
    }

    fn classify<'a>(
        &'a self,
        field: &'a Value,
        path: &str,
        out: &mut BTreeMap<String, Option<&'a str>>,
    ) {
        if field.is_boolean() {
            return;
        }
        let class = field["x-sensitivity"]
            .as_str()
            .filter(|c| ["routine", "protected"].contains(c));
        if class.is_none()
            && let Some(members) = self.resolve(field)["properties"].as_object()
        {
            members
                .iter()
                .for_each(|(name, member)| self.classify(member, &format!("{path}.{name}"), out));
            return;
        }
        // Event types may share a path. Protected wins, and a missing class is never hidden.
        match (out.get(path), class) {
            (Some(None), _) | (Some(Some("protected")), Some(_)) => {}
            _ => _ = out.insert(path.to_owned(), class),
        }
    }
}

/// What the schema refuses.
fn faults(validator: &Validator, value: &Value) -> Vec<Fault> {
    validator
        .iter_errors(value)
        .map(|e| {
            let mut path = e.instance_path().as_str().to_owned();
            if let ValidationErrorKind::Required { property } = e.kind() {
                path = format!("{path}/{}", property.as_str().unwrap_or_default());
            }
            Fault {
                path,
                keyword: e.kind().keyword().to_owned(),
            }
        })
        .collect()
}

/// Checks what encoded arguments and paths decode to, which the schema cannot express.
fn check_encoded(value: &Value, path: &str, faults: &mut Vec<Fault>) {
    match value {
        Value::Object(members) => {
            if let (Some(encoding), Some(data)) =
                (value["encoding"].as_str(), value["data"].as_str())
                && !decodes(encoding, data)
            {
                faults.push(Fault {
                    path: format!("{path}/data"),
                    keyword: "decoded".into(),
                });
            }
            members.iter().for_each(|(name, member)| {
                check_encoded(member, &format!("{path}/{name}"), faults)
            });
        }
        Value::Array(items) => {
            items
                .iter()
                .enumerate()
                .for_each(|(i, item)| check_encoded(item, &format!("{path}/{i}"), faults));
        }
        _ => {}
    }
}

/// Encoded text must be canonical base64 of whole units, hold no NUL and be impossible to write as `utf8`.
fn decodes(encoding: &str, data: &str) -> bool {
    let bytes = BASE64.decode(data.as_bytes()).ok();
    match encoding {
        "base64" => bytes.is_some_and(|b| !b.contains(&0) && std::str::from_utf8(&b).is_err()),
        "utf16le_base64" => bytes.is_some_and(|b| {
            let (pairs, half) = b.as_chunks::<2>();
            let units: Vec<u16> = pairs.iter().map(|u| u16::from_le_bytes(*u)).collect();
            half.is_empty() && !units.contains(&0) && String::from_utf16(&units).is_err()
        }),
        _ => true,
    }
}

/// Refuses an event that names itself as its cause, or as any other event it links to.
fn check_links(record: &Value, faults: &mut Vec<Fault>) {
    let body = record["body"].as_object().into_iter().flatten();
    let mut links = vec![
        ("/intent_event_id".to_owned(), &record["intent_event_id"]),
        ("/caused_by/value".to_owned(), &record["caused_by"]["value"]),
    ];
    for (name, fact) in body {
        let path = format!("/body/{name}/value");
        if name.ends_with("event_id") {
            links.push((path, &fact["value"]));
        } else if name.ends_with("event_ids") {
            // A list, such as the decisions an intent names.
            let items = fact["value"].as_array().into_iter().flatten();
            links.extend(items.enumerate().map(|(i, id)| (format!("{path}/{i}"), id)));
        }
    }
    for (path, link) in links {
        if link.is_string() && *link == record["event_id"] {
            faults.push(Fault {
                path,
                keyword: "self_link".into(),
            });
        }
    }
}

/// Refuses a decision whose fields contradict each other under the decision contract (SEC-AUTH-001).
/// Fields the schema already refused are skipped here.
fn check_decision(record: &Value, faults: &mut Vec<Fault>) {
    let body = &record["body"];
    let value = |name: &str| &body[name]["value"];
    let names = |name: &str| -> Option<BTreeSet<&str>> {
        value(name).as_array()?.iter().map(Value::as_str).collect()
    };
    let millis = |name: &str| value(name).as_str().and_then(|v| v.parse::<u64>().ok());
    let mut require = |ok: bool, name: &str| {
        if !ok {
            faults.push(Fault {
                path: format!("/body/{name}/value"),
                keyword: "contract".into(),
            });
        }
    };
    // A grant, and every reason after `parent_unknown`, means the parent exists. Its ID is then in use.
    let reason = value("reason").as_str().unwrap_or_default();
    // Today's reasons that say something about the parent. A later name says nothing here.
    let of_the_parent = [
        "parent_unknown",
        "parent_not_held",
        "parent_resource_mismatch",
        "parent_invalid",
        "parent_terminated",
        "parent_revoked",
        "parent_expired",
    ];
    let after_parent = ["request_expired", "no_common_rights"].contains(&reason);
    let parent_exists = value("decision") == "granted"
        || (of_the_parent.contains(&reason) && reason != "parent_unknown")
        || after_parent;
    if let (Some(grant), Some(parent)) = (
        value("grant_id").as_str(),
        record["who"]["parent"]["value"].as_str(),
    ) {
        require(!parent_exists || grant != parent, "grant_id");
    }

    let (Some(requested), Some(to_delegate)) = (names("requested"), names("requested_delegable"))
    else {
        return;
    };
    let (now, requested_expiry) = (
        millis("decided_at_unix_ms"),
        millis("requested_expires_at_unix_ms"),
    );

    if value("decision") == "granted" {
        if let (Some(held), Some(delegable), Some(withheld)) =
            (names("held"), names("delegable"), names("withheld"))
        {
            require(held.is_subset(&requested), "held");
            require(delegable == &to_delegate & &held, "delegable");
            require(withheld == &requested - &held, "withheld");
        }
        if let (Some(now), Some(requested_expiry), Some(expiry)) =
            (now, requested_expiry, millis("expires_at_unix_ms"))
        {
            require(now < requested_expiry, "requested_expires_at_unix_ms");
            require(
                now < expiry && expiry <= requested_expiry,
                "expires_at_unix_ms",
            );
        }
        return;
    }

    // An earlier reason hides later ones, so only the reasons from `right_unknown` on say anything about the request.
    let defined: &[&str] = if body["resource"]["value"]["kind"] == "file_tree" {
        &["read", "write"]
    } else {
        &[]
    };
    let unknown = requested
        .union(&to_delegate)
        .any(|right| !defined.contains(right));
    // Under any vocabulary, a right that is unknown was asked for.
    if reason == "right_unknown" {
        require(!requested.is_empty() || !to_delegate.is_empty(), "reason");
    }
    // What a later vocabulary defines is not known here.
    if body["rights_vocabulary"]["value"] == 1 {
        match reason {
            "right_unknown" => require(unknown, "reason"),
            r if of_the_parent.contains(&r) || after_parent => require(!unknown, "reason"),
            _ => {}
        }
    }
    if let (Some(now), Some(requested_expiry)) = (now, requested_expiry) {
        match reason {
            "request_expired" => require(requested_expiry <= now, "reason"),
            "no_common_rights" => require(now < requested_expiry, "reason"),
            _ => {}
        }
    }
}

/// JSON that refuses duplicate member names, which readers would otherwise resolve differently.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
                Ok(v.into())
            }
            fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
                Ok(v.into())
            }
            fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
                Ok(v.into())
            }
            fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E> {
                Ok(v.into())
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
                Ok(v.into())
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(Strict(item)) = a.next_element()? {
                    items.push(item);
                }
                Ok(items.into())
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut members = Map::new();
                while let Some((name, Strict(member))) = a.next_entry::<String, _>()? {
                    if members.insert(name.clone(), member).is_some() {
                        return Err(A::Error::custom(format!("duplicate member {name:?}")));
                    }
                }
                Ok(members.into())
            }
        }
        d.deserialize_any(V).map(Strict)
    }
}

fn read(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(serde_json::from_str::<Strict>(&text)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .0)
}

/// Records in a fixture directory, by file name. An empty directory is an error, not a pass.
fn records(dir: &str) -> Result<Vec<(String, Value)>> {
    let mut paths = fs::read_dir(Path::new(FIXTURES).join(dir))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no fixtures in {dir}").into());
    }
    let name = |p: &Path| {
        p.file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    paths.iter().map(|p| Ok((name(p), read(p)?))).collect()
}

/// A record that must be rejected, written as one change to a fixture that is not.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reject {
    name: String,
    base: String,
    at: String,
    /// The replacement value, which may be null. Without it the member at `at` is removed.
    #[serde(default, deserialize_with = "present")]
    set: Option<Value>,
    expect: Fault,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// Sets or removes the member at a JSON pointer. Names in this schema need no pointer escapes.
fn change(record: &mut Value, at: &str, set: Option<Value>) -> Result<()> {
    let (parent, name) = at.rsplit_once('/').ok_or("not a JSON pointer")?;
    match (record.pointer_mut(parent), set) {
        (Some(Value::Object(members)), Some(value)) => {
            members.insert(name.to_owned(), value);
        }
        (Some(Value::Object(members)), None) => {
            members
                .remove(name)
                .ok_or_else(|| format!("{at} is not there to remove"))?;
        }
        (Some(Value::Array(items)), Some(value)) => {
            *items
                .get_mut(name.parse::<usize>()?)
                .ok_or_else(|| format!("{at} is out of range"))? = value;
        }
        _ => return Err(format!("{at} does not name a member").into()),
    }
    Ok(())
}

/// Every single change that must turn any accepted record into a rejected one.
fn sweep(value: &Value, path: &str, out: &mut Vec<(String, Option<Value>)>) {
    let mut set = |at: &str, to: Value| out.push((at.to_owned(), Some(to)));
    match value {
        Value::Object(members) => {
            set(&format!("{path}/unexpected"), Value::Null);
            if !path.is_empty() {
                set(path, json!([]));
            }
            // Only a decision or refusal may precede these values. Fixed cases cover the events that may not.
            let early = ["workload", "sandbox", "backend", "snapshot"]
                .iter()
                .any(|f| path.ends_with(f));
            if members.contains_key("status") && !early {
                set(
                    path,
                    json!({ "status": "absent", "reason": "not_yet_known" }),
                );
            }
            for (name, member) in members {
                let at = format!("{path}/{name}");
                // The limits are an open set of names, so any one of several may
                // be left out.
                let one_of_many = path.ends_with("/limits/value") && members.len() > 1;
                if !one_of_many {
                    out.push((at.clone(), None));
                }
                if name == "source" {
                    // Host and broker are both trusted, and some fields allow either.
                    let statements = ["workload_statement", "caller_statement"];
                    let others = statements.iter().filter(|s| member != **s);
                    others.for_each(|s| out.push((at.clone(), Some((*s).into()))));
                    if statements.iter().any(|s| member == *s) {
                        out.push((at.clone(), Some("host_observed".into())));
                        out.push((at.clone(), Some("broker_observed".into())));
                    }
                }
                sweep(member, &at, out);
            }
        }
        Value::Array(items) => {
            set(path, json!({}));
            items
                .iter()
                .enumerate()
                .for_each(|(i, v)| sweep(v, &format!("{path}/{i}"), out));
        }
        Value::String(_) => {
            set(path, json!([]));
            // Free text is the exception: any string can be an argument, claim, destination or requested right.
            if path.ends_with("/data") {
                set(path, "\0".into());
            } else if ![
                "/claimed_identity/",
                "/destination/",
                "/requested/value/",
                "/requested_delegable/value/",
            ]
            .iter()
            .any(|f| path.contains(f))
            {
                set(path, "Not a listed value!".into());
            }
        }
        Value::Number(_) => {
            set(path, json!(-1));
            set(path, json!(0.5));
            set(path, json!(u64::MAX));
        }
        _ => set(path, json!([])),
    }
}

fn check_fixtures(schema: &Schema) -> Result<Vec<String>> {
    let mut failures = Vec::new();
    let mut expect = |ok: bool, label: String| {
        println!("{} {label}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            failures.push(label);
        }
    };

    let accepted = records("accept")?;
    for (name, record) in &accepted {
        let verdict = schema.judge(record);
        expect(
            matches!(verdict, Verdict::Valid),
            format!("accept {name}: {verdict:?}"),
        );
    }
    let covered: BTreeSet<_> = accepted
        .iter()
        .filter_map(|(_, r)| r["event_type"].as_str())
        .collect();
    for event_type in schema.event_types() {
        expect(
            covered.contains(event_type),
            format!("covered {event_type}"),
        );
    }

    let unrecognised = records("unrecognised")?;
    for (name, record) in &unrecognised {
        let verdict = schema.judge(record);
        expect(
            matches!(verdict, Verdict::Unrecognised),
            format!("unrecognised {name}: {verdict:?}"),
        );
    }

    let evidence = records("evidence")?;
    for (name, content) in &evidence {
        let verdict = schema.judge_evidence(content);
        expect(
            matches!(verdict, Verdict::Valid),
            format!("evidence {name}: {verdict:?}"),
        );
    }

    let rejects: Vec<Reject> =
        serde_json::from_value(read(&Path::new(FIXTURES).join("reject.json"))?)?;
    expect(
        !rejects.is_empty(),
        format!("{} reject cases", rejects.len()),
    );
    for case in rejects {
        let named = |(name, _): &&(String, Value)| *name == case.base;
        let found = accepted.iter().chain(&unrecognised).find(named);
        let content = evidence.iter().find(named);
        let mut record = found
            .or(content)
            .ok_or_else(|| format!("{}: no fixture {}", case.name, case.base))?
            .1
            .clone();
        change(&mut record, &case.at, case.set)?;
        let verdict = match content {
            Some(_) => schema.judge_evidence(&record),
            None => schema.judge(&record),
        };
        let ok = matches!(&verdict, Verdict::Rejected(faults) if faults.contains(&case.expect));
        let detail = if ok {
            format!("{:?}", case.expect)
        } else {
            format!("wanted {:?}, got {verdict:?}", case.expect)
        };
        expect(ok, format!("reject {}: {detail}", case.name));
    }

    let malformed = fs::read_dir(Path::new(FIXTURES).join("malformed"))?
        .collect::<std::io::Result<Vec<_>>>()?;
    expect(
        !malformed.is_empty(),
        format!("{} malformed files", malformed.len()),
    );
    for entry in malformed {
        let error = read(&entry.path()).err().map(|e| e.to_string());
        let ok = error
            .as_ref()
            .is_some_and(|e| e.contains("duplicate member"));
        expect(
            ok,
            format!(
                "malformed {}: duplicate member refused",
                entry.file_name().display()
            ),
        );
    }

    let mut swept = 0;
    let records = accepted.iter().map(|r| (r, false));
    let contents = evidence.iter().map(|r| (r, true));
    for ((name, record), is_evidence) in records.chain(contents) {
        let mut changes = Vec::new();
        sweep(record, "", &mut changes);
        for (at, set) in changes {
            let mut changed = record.clone();
            change(&mut changed, &at, set.clone())?;
            swept += 1;
            let verdict = match is_evidence {
                true => schema.judge_evidence(&changed),
                false => schema.judge(&changed),
            };
            if !matches!(verdict, Verdict::Rejected(_)) {
                expect(
                    false,
                    format!("sweep {name}: still accepted after {at} -> {set:?}"),
                );
            }
        }
    }
    expect(
        swept > 0,
        format!("sweep tried {swept} single changes to accepted records and evidence"),
    );

    let classes = schema.classes();
    let unclassified: Vec<_> = classes
        .iter()
        .filter(|(_, class)| class.is_none())
        .map(|(path, _)| path)
        .collect();
    expect(
        unclassified.is_empty(),
        format!("fields without a sensitivity class: {unclassified:?}"),
    );
    let listed: BTreeSet<String> =
        serde_json::from_value(read(&Path::new(FIXTURES).join("protected-fields.json"))?)?;
    let protected: BTreeSet<String> = classes
        .into_iter()
        .filter(|(_, class)| *class == Some("protected"))
        .map(|(path, _)| path)
        .collect();
    let differ: Vec<_> = protected.symmetric_difference(&listed).collect();
    expect(
        differ.is_empty(),
        format!(
            "{} protected fields match the list, differing: {differ:?}",
            listed.len()
        ),
    );
    Ok(failures)
}

fn main() -> Result<ExitCode> {
    let schema = Schema::load()?;
    let files: Vec<String> = env::args().skip(1).collect();
    let mut failures = Vec::new();
    if files.is_empty() {
        failures = check_fixtures(&schema)?;
        println!("{} failures", failures.len());
    }
    for file in files {
        let verdict = schema.judge(&read(Path::new(&file))?);
        println!("{file}: {verdict:?}");
        if matches!(verdict, Verdict::Rejected(_)) {
            failures.push(file);
        }
    }
    Ok(if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
