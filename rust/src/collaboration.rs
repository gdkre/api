//! Storage-independent, versioned project state and replay contracts.
//!
//! The host supplies a portable document, never an IPC/session DTO. Content is
//! addressed by canonical JSON SHA-256. Entity revisions include tombstones so
//! delete/recreate cannot satisfy a stale precondition. Authorship is assigned
//! by the accepting server, not this client-authored request.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const SHARED_SCHEMA: u16 = 1;
pub const MAX_ENTITIES: usize = 1_000_000;
pub const MAX_SHARED_BYTES: usize = 384 * 1024 * 1024;
// SharedValue adds a tagged JSON wrapper at each level. Keep serialized output
// within ordinary JSON readers' default recursion bound as well.
const MAX_DEPTH: usize = 48;
const ROOT: &str = "/";
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContentRef {
    pub sha256: String,
    #[serde(with = "crate::address")]
    pub size: u64,
}

/// Objects with IDs become separately versioned entities. Container ordering is
/// explicit; names, array indices and provider runtime IDs are not identities.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum SharedValue {
    Scalar(Value),
    Object(BTreeMap<String, SharedValue>),
    List(Vec<SharedValue>),
    Entity(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntityVersion {
    #[serde(with = "crate::address")]
    pub revision: u64,
    pub content: Option<ContentRef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SharedSnapshot {
    pub schema_version: u16,
    pub project_id: String,
    pub entities: BTreeMap<String, EntityVersion>,
    pub contents: BTreeMap<String, SharedValue>,
    /// Source provenance only; excluded from the semantic state hash. Saving a
    /// local selection may advance a GDKB2 pin without changing shared data.
    pub database_anchors: BTreeMap<String, DatabaseAnchor>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntityMutation {
    pub entity_id: String,
    pub expected: Option<EntityVersion>,
    /// None deletes the entity, retaining a revisioned tombstone.
    pub content: Option<ContentRef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SharedChangeSet {
    pub schema_version: u16,
    pub project_id: String,
    /// Caller-generated UUID, retained unchanged when retrying this request.
    pub operation_id: String,
    pub base_state: String,
    pub result_state: String,
    pub mutations: Vec<EntityMutation>,
    pub contents: BTreeMap<String, SharedValue>,
    pub database_anchors: BTreeMap<String, DatabaseAnchor>,
}

/// Provenance anchor in an existing GDKB2 database. A shared revision has its
/// own state hash; the source pin never pretends to identify a modified graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DatabaseAnchor {
    pub database_id: String,
    pub original_sha256: String,
    pub commit: String,
    pub state_root: String,
}

pub fn canonical_hash<T: Serialize>(value: &T) -> Result<ContentRef> {
    fn sorted(value: Value) -> Value {
        match value {
            Value::Object(fields) => Value::Object(
                fields
                    .into_iter()
                    .map(|(k, v)| (k, sorted(v)))
                    .collect::<BTreeMap<_, _>>()
                    .into_iter()
                    .collect(),
            ),
            Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
            value => value,
        }
    }
    let value = serde_json::to_value(value).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(&sorted(value)).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_SHARED_BYTES {
        return Err("Shared content exceeds limit".into());
    }
    Ok(ContentRef {
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        size: bytes.len() as u64,
    })
}

impl SharedSnapshot {
    pub fn from_document(project_id: String, document: &Value) -> Result<Self> {
        Self::build(project_id, document, None)
    }

    pub fn update(&self, document: &Value) -> Result<Self> {
        self.validate()?;
        Self::build(self.project_id.clone(), document, Some(self))
    }

    fn build(project_id: String, document: &Value, previous: Option<&Self>) -> Result<Self> {
        let mut contents = BTreeMap::new();
        let mut refs = BTreeMap::new();
        let root = encode(document, ROOT, &mut refs, &mut contents, 0)?;
        let content = canonical_hash(&root)?;
        contents.insert(content.sha256.clone(), root);
        refs.insert(ROOT.to_owned(), content);
        let mut entities = previous.map(|s| s.entities.clone()).unwrap_or_default();
        for (id, old) in &mut entities {
            if !refs.contains_key(id) && old.content.is_some() {
                old.revision = next_revision(old.revision)?;
                old.content = None;
            }
        }
        for (id, content) in refs {
            let old = entities.get(&id);
            let revision = match old {
                Some(old) if old.content.as_ref() == Some(&content) => old.revision,
                Some(old) => next_revision(old.revision)?,
                None => 1,
            };
            entities.insert(
                id,
                EntityVersion {
                    revision,
                    content: Some(content),
                },
            );
        }
        let database_anchors = previous
            .map(|s| s.database_anchors.clone())
            .unwrap_or_default();
        let snapshot = Self {
            schema_version: SHARED_SCHEMA,
            project_id,
            entities,
            contents,
            database_anchors,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn state_hash(&self) -> Result<String> {
        Ok(canonical_hash(&(self.schema_version, &self.project_id, &self.entities))?.sha256)
    }

    pub fn document(&self) -> Result<Value> {
        self.checked_document()
    }

    pub fn validate(&self) -> Result<()> {
        self.checked_document().map(|_| ())
    }

    fn checked_document(&self) -> Result<Value> {
        if self.schema_version != SHARED_SCHEMA
            || !uuid(&self.project_id)
            || self.entities.len() > MAX_ENTITIES
            || self.contents.len() > MAX_ENTITIES
        {
            return Err("Unsupported shared schema or project limits".into());
        }
        let mut bytes = 0u64;
        if self.database_anchors.len() > 1000
            || self.database_anchors.iter().any(|(id, a)| {
                !uuid(id)
                    || id != &a.database_id
                    || !hash(&a.original_sha256)
                    || !hash(&a.commit)
                    || !hash(&a.state_root)
            })
        {
            return Err("Invalid shared database anchor".into());
        }
        let mut used = BTreeSet::new();
        for (id, entity) in &self.entities {
            if !id.starts_with('/') || id.len() > 8192 || id.contains('\0') || entity.revision == 0
            {
                return Err("Invalid shared entity identity or revision".into());
            }
            if let Some(content) = &entity.content {
                let value = self
                    .contents
                    .get(&content.sha256)
                    .ok_or("Missing shared content")?;
                if canonical_hash(value)? != *content {
                    return Err("Shared content checksum differs".into());
                }
                if used.insert(&content.sha256) {
                    bytes = bytes
                        .checked_add(content.size)
                        .ok_or("Shared content size overflow")?;
                }
            }
        }
        if bytes > MAX_SHARED_BYTES as u64 || used.len() != self.contents.len() {
            return Err("Shared content exceeds limit or contains unreferenced data".into());
        }
        let mut reached = BTreeSet::new();
        let document = decode(&SharedValue::Entity(ROOT.into()), self, &mut reached, 0)?;
        if self
            .entities
            .iter()
            .any(|(id, e)| e.content.is_some() && !reached.contains(id))
        {
            return Err("Unreachable shared entity".into());
        }
        Ok(document)
    }

    pub fn changes(&self, next: &Self, operation_id: String) -> Result<SharedChangeSet> {
        self.validate()?;
        next.validate()?;
        if self.project_id != next.project_id || !uuid(&operation_id) {
            return Err("Invalid change set project or operation identity".into());
        }
        let mut mutations = Vec::new();
        let mut contents = BTreeMap::new();
        if self
            .entities
            .keys()
            .any(|id| !next.entities.contains_key(id))
        {
            return Err("Entity tombstones must be retained".into());
        }
        for (id, entity) in &next.entities {
            let old = self.entities.get(id);
            if old == Some(entity) {
                continue;
            }
            if entity.revision
                != old
                    .map(|v| next_revision(v.revision))
                    .transpose()?
                    .unwrap_or(1)
            {
                return Err("Change set skipped an entity revision".into());
            }
            mutations.push(EntityMutation {
                entity_id: id.clone(),
                expected: old.cloned(),
                content: entity.content.clone(),
            });
            if let Some(content) = &entity.content
                && !self.contents.contains_key(&content.sha256)
            {
                contents.insert(
                    content.sha256.clone(),
                    next.contents[&content.sha256].clone(),
                );
            }
        }
        Ok(SharedChangeSet {
            schema_version: SHARED_SCHEMA,
            project_id: self.project_id.clone(),
            operation_id,
            base_state: self.state_hash()?,
            result_state: next.state_hash()?,
            mutations,
            contents,
            database_anchors: next.database_anchors.clone(),
        })
    }

    /// Atomic replay: a failed precondition, checksum or graph check leaves self intact.
    pub fn apply(&mut self, changes: &SharedChangeSet) -> Result<()> {
        self.validate()?;
        if changes.schema_version != SHARED_SCHEMA
            || changes.project_id != self.project_id
            || !uuid(&changes.operation_id)
            || changes.base_state != self.state_hash()?
            || changes.mutations.len() > MAX_ENTITIES
            || changes.contents.len() > MAX_ENTITIES
        {
            return Err("Stale or unsupported shared change set".into());
        }
        let mut next = self.clone();
        next.database_anchors = changes.database_anchors.clone();
        let mut seen = BTreeSet::new();
        for mutation in &changes.mutations {
            if !seen.insert(&mutation.entity_id)
                || self.entities.get(&mutation.entity_id) != mutation.expected.as_ref()
            {
                return Err("Shared entity version conflict".into());
            }
            let revision = mutation
                .expected
                .as_ref()
                .map(|v| next_revision(v.revision))
                .transpose()?
                .unwrap_or(1);
            next.entities.insert(
                mutation.entity_id.clone(),
                EntityVersion {
                    revision,
                    content: mutation.content.clone(),
                },
            );
        }
        for (hash, content) in &changes.contents {
            if canonical_hash(content)?.sha256 != *hash {
                return Err("Shared content checksum differs".into());
            }
            if next.contents.get(hash).is_some_and(|old| old != content) {
                return Err("Shared content collision".into());
            }
            next.contents.insert(hash.clone(), content.clone());
        }
        let used: BTreeSet<_> = next
            .entities
            .values()
            .filter_map(|e| e.content.as_ref().map(|c| c.sha256.clone()))
            .collect();
        if changes.contents.keys().any(|hash| !used.contains(hash)) {
            return Err("Unreferenced change set content".into());
        }
        next.contents.retain(|hash, _| used.contains(hash));
        next.validate()?;
        if next.state_hash()? != changes.result_state {
            return Err("Shared replay state hash differs".into());
        }
        *self = next;
        Ok(())
    }

    /// Rebase a verified change set onto a newer head. Validate the author's
    /// complete result against its retained base before checking head entities.
    /// Returned operations replay exactly against this head.
    pub fn rebase(&self, base: &Self, changes: &SharedChangeSet) -> Result<SharedChangeSet> {
        self.validate()?;
        let mut proposed = base.clone();
        proposed.apply(changes)?;
        if self.project_id != base.project_id {
            return Err("Shared baseline belongs to another project".into());
        }
        let mut next = self.clone();
        for mutation in &changes.mutations {
            if self.entities.get(&mutation.entity_id) != mutation.expected.as_ref() {
                return Err("Shared entity version conflict".into());
            }
            next.entities.insert(
                mutation.entity_id.clone(),
                proposed.entities[&mutation.entity_id].clone(),
            );
        }
        // Anchors are per database; an unrelated database keeps its current pin.
        let ids: BTreeSet<_> = base
            .database_anchors
            .keys()
            .chain(proposed.database_anchors.keys())
            .collect();
        for id in ids {
            let old = base.database_anchors.get(id);
            let new = proposed.database_anchors.get(id);
            if old == new {
                continue;
            }
            if self.database_anchors.get(id) != old {
                return Err("Shared database anchor conflict".into());
            }
            match new {
                Some(anchor) => {
                    next.database_anchors.insert(id.clone(), anchor.clone());
                }
                None => {
                    next.database_anchors.remove(id);
                }
            }
        }
        next.contents.extend(proposed.contents);
        let used: BTreeSet<_> = next
            .entities
            .values()
            .filter_map(|e| e.content.as_ref().map(|c| &c.sha256))
            .collect();
        next.contents.retain(|hash, _| used.contains(hash));
        next.validate()?;
        self.changes(&next, changes.operation_id.clone())
    }

    /// Prepare one local transition against a retained server snapshot. Only
    /// entities actually changed by this transition are replaced. Unseen remote
    /// entities survive; a changed entity with a different before-image fails.
    pub fn edit_document(
        &self,
        before: &Value,
        after: &Value,
        operation_id: String,
    ) -> Result<SharedChangeSet> {
        self.validate()?;
        let before = Self::from_document(self.project_id.clone(), before)?;
        let after = Self::from_document(self.project_id.clone(), after)?;
        let ids: BTreeSet<_> = before
            .entities
            .keys()
            .chain(after.entities.keys())
            .collect();
        let mut next = self.clone();
        for id in ids {
            let old = before.entities.get(id).and_then(|e| e.content.as_ref());
            let new = after.entities.get(id).and_then(|e| e.content.as_ref());
            if old == new {
                continue;
            }
            let current = self.entities.get(id);
            if current.and_then(|e| e.content.as_ref()) == new {
                continue;
            }
            if current.and_then(|e| e.content.as_ref()) != old {
                return Err(format!("Shared entity changed: {id}"));
            }
            next.entities.insert(
                id.clone(),
                EntityVersion {
                    revision: current
                        .map(|e| next_revision(e.revision))
                        .transpose()?
                        .unwrap_or(1),
                    content: new.cloned(),
                },
            );
        }
        next.contents.extend(after.contents);
        let used: BTreeSet<_> = next
            .entities
            .values()
            .filter_map(|e| e.content.as_ref().map(|c| &c.sha256))
            .collect();
        next.contents.retain(|hash, _| used.contains(hash));
        next.validate()?;
        self.changes(&next, operation_id)
    }
}

/// Strip machine-local paths, UI state, and ephemeral caches to produce a
/// portable project document for cloud sync. The GDKB2 graph adapter applies
/// the same field/path policy with separate database anchors.
pub fn portable_project_document(mut doc: Value) -> Result<Value> {
    if let Some(fields) = doc.as_object_mut() {
        for key in ["filePath", "revision", "liveWorkspace", "selectedBinaryId"] {
            fields.remove(key);
        }
        fields.insert("modifiedAt".into(), Value::from(0));
    }
    for binary in doc["binaries"].as_array_mut().into_iter().flatten() {
        binary["identity"]["lastPath"] = binary["identity"]["imageName"].clone();
        binary["identity"]["preferredMode"] = Value::from("usermode");
        for bookmark in binary["bookmarks"].as_array_mut().into_iter().flatten() {
            if bookmark["location"]["kind"] == "module" {
                bookmark["location"]["address"] = Value::from(0);
            }
        }
        if let Some(fields) = binary.as_object_mut() {
            for key in [
                "selectedClassId",
                "analysis_view",
                "analysisView",
                "provider_caches",
                "providerCaches",
            ] {
                fields.remove(key);
            }
        }
        if binary["binary_changes"].is_object() {
            binary["binary_changes"]["originalPath"] = binary["identity"]["imageName"].clone();
            binary["binary_changes"]["redo"] = Value::Array(vec![]);
            binary["binary_changes"]["exports"] = Value::Array(vec![]);
        }
        if binary["analysis"].is_object() {
            binary["analysis"]["binaryId"] = Value::from("");
            binary["analysis"]["database"] = Value::from("");
            binary["analysis"]["pdb"] = Value::Null;
        }
        for pointer in [
            "/fileDb/decompilations",
            "/fileDbV2/base/decompilations",
            "/fileDbV3/base/base/decompilations",
            "/managed_file_db/decompilations",
            "/managed_file_db/referenceRoots",
        ] {
            if let Some(value) = binary.pointer_mut(pointer) {
                *value = Value::Array(vec![]);
            }
        }
    }
    fn paths(value: &mut Value) -> Result<()> {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    match key.as_str() {
                        "candidatePaths" | "candidate_paths" | "referenceRoots" => {
                            *value = Value::Array(vec![])
                        }
                        "assemblyJson" | "recordsJson" | "records_json" => {
                            if let Some(text) = value.as_str() {
                                let mut embedded: Value =
                                    serde_json::from_str(text).map_err(|e| e.to_string())?;
                                if key == "assemblyJson" {
                                    embedded["path"] = Value::Null;
                                }
                                paths(&mut embedded)?;
                                *value = Value::String(
                                    serde_json::to_string(&embedded).map_err(|e| e.to_string())?,
                                );
                            }
                        }
                        "path" | "file" | "lastPath" | "originalPath" | "sourceFile"
                        | "source_file" | "directory" => {
                            if let Some(path) = value.as_str()
                                && (path.starts_with(['/', '\\'])
                                    || path.as_bytes().get(1) == Some(&b':'))
                            {
                                *value = Value::from(
                                    path.rsplit(['/', '\\']).next().unwrap_or_default(),
                                );
                            }
                        }
                        _ => paths(value)?,
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    paths(item)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    paths(&mut doc)?;
    Ok(doc)
}

fn next_revision(revision: u64) -> Result<u64> {
    revision
        .checked_add(1)
        .ok_or_else(|| "Entity revision exhausted".into())
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn segment(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}
fn child(path: &str, segment: &str) -> String {
    format!("{}/{}", path.trim_end_matches('/'), segment)
}

fn encode(
    value: &Value,
    path: &str,
    refs: &mut BTreeMap<String, ContentRef>,
    contents: &mut BTreeMap<String, SharedValue>,
    depth: usize,
) -> Result<SharedValue> {
    if depth > MAX_DEPTH || refs.len() >= MAX_ENTITIES {
        return Err("Shared document complexity exceeds limit".into());
    }
    let node = match value {
        Value::Object(fields) => SharedValue::Object(
            fields
                .iter()
                .map(|(key, value)| {
                    Ok((
                        key.clone(),
                        encode(
                            value,
                            &child(path, &segment(key)),
                            refs,
                            contents,
                            depth + 1,
                        )?,
                    ))
                })
                .collect::<Result<_>>()?,
        ),
        Value::Array(items) => {
            let mut ids = BTreeSet::new();
            SharedValue::List(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, value)| {
                        let id = value
                            .get("id")
                            .and_then(Value::as_str)
                            .map(|id| format!("@{}", segment(id)))
                            .or_else(|| {
                                value
                                    .get("token")
                                    .and_then(Value::as_u64)
                                    .map(|id| format!("@token:{id}"))
                            })
                            .unwrap_or_else(|| i.to_string());
                        if !ids.insert(id.clone()) {
                            return Err("Duplicate shared collection identity".into());
                        }
                        encode(value, &child(path, &id), refs, contents, depth + 1)
                    })
                    .collect::<Result<_>>()?,
            )
        }
        value => SharedValue::Scalar(value.clone()),
    };
    let large_value = value.as_str().is_some_and(|s| s.len() > 64 * 1024)
        || value
            .as_array()
            .is_some_and(|a| a.len() > 1024 && a.iter().all(Value::is_number));
    let graph_entity = path
        .rsplit_once("/entities/")
        .is_some_and(|(_, tail)| !tail.contains('/'));
    if path != ROOT
        && (large_value
            || graph_entity
            || path.ends_with("/original")
            || value.get("id").is_some_and(Value::is_string)
            || value.get("token").is_some_and(Value::is_u64))
    {
        let content = canonical_hash(&node)?;
        contents.insert(content.sha256.clone(), node);
        if refs.insert(path.to_owned(), content).is_some() {
            return Err("Duplicate shared entity identity".into());
        }
        Ok(SharedValue::Entity(path.to_owned()))
    } else {
        Ok(node)
    }
}

fn decode(
    node: &SharedValue,
    snapshot: &SharedSnapshot,
    reached: &mut BTreeSet<String>,
    depth: usize,
) -> Result<Value> {
    if depth > MAX_DEPTH {
        return Err("Shared document depth or cycle exceeds limit".into());
    }
    match node {
        SharedValue::Scalar(value) if !value.is_object() && !value.is_array() => Ok(value.clone()),
        SharedValue::Scalar(_) => Err("Shared scalar contains a container".into()),
        SharedValue::Object(fields) => Ok(Value::Object(
            fields
                .iter()
                .map(|(k, v)| Ok((k.clone(), decode(v, snapshot, reached, depth + 1)?)))
                .collect::<Result<_>>()?,
        )),
        SharedValue::List(items) => Ok(Value::Array(
            items
                .iter()
                .map(|v| decode(v, snapshot, reached, depth + 1))
                .collect::<Result<_>>()?,
        )),
        SharedValue::Entity(id) => {
            if !reached.insert(id.clone()) {
                return Err("Shared entity has multiple parents or a cycle".into());
            }
            let content = snapshot
                .entities
                .get(id)
                .and_then(|e| e.content.as_ref())
                .ok_or("Missing shared entity")?;
            decode(
                snapshot
                    .contents
                    .get(&content.sha256)
                    .ok_or("Missing shared content")?,
                snapshot,
                reached,
                depth + 1,
            )
        }
    }
}

/// Provenance kind distinguishing human reverse-engineer edits from AI agent/swarm edits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    #[default]
    Human,
    Agent,
    Swarm,
}

/// Ephemeral presence state for a collaborator or agent viewing a project binary/function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollaboratorPresence {
    pub actor_id: String,
    pub display_name: String,
    #[serde(default)]
    pub actor_kind: ActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_address: Option<u64>,
    pub updated_at_ms: u64,
}

/// Supported live-synced annotation mutation kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollaborationAnnotationKind {
    RenameSymbol,
    RenameLocal,
    SetLocalType,
    SetDataType,
    SetFunctionSignature,
    SetComment,
    AddBookmark,
    RemoveBookmark,
    PatchBytes,
}

/// Client-authored annotation edit submitted to [`CollaborationSession::publish_edit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollaborationEditRequest {
    pub binary_id: String,
    pub kind: CollaborationAnnotationKind,
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<String>,
    #[serde(default)]
    pub actor_kind: ActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Sequenced activity/history entry emitted by local, remote, or agent/swarm edits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollaborationActivityEntry {
    pub operation_id: String,
    pub sequence: u64,
    pub actor_id: String,
    #[serde(default)]
    pub actor_kind: ActorKind,
    pub binary_id: String,
    pub kind: CollaborationAnnotationKind,
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<String>,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub reverted: bool,
}

/// Batch of new activity events and active collaborator presence returned by [`CollaborationSession::poll_events`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollaborationPollResult {
    pub sequence: u64,
    #[serde(default)]
    pub events: Vec<CollaborationActivityEntry>,
    #[serde(default)]
    pub presence: Vec<CollaboratorPresence>,
}

/// Configuration for opening a [`CollaborationSession`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CollaborationSessionConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub project_id: String,
    pub project_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub actor_kind: ActorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presence_ttl_ms: Option<u64>,
    /// Operate purely in-process without contacting `gdk.re` (used for offline testing and loopback mode).
    pub local_loopback: bool,
}

/// Current connection and sync status for a [`CollaborationSession`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollaborationStatus {
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub project_id: String,
    pub sequence: u64,
    pub pending_count: usize,
    pub active_collaborators: usize,
}

#[cfg(any(feature = "native", feature = "link-time"))]
mod session_ffi {
    use std::ptr::NonNull;
    use std::sync::Arc;

    use serde::de::DeserializeOwned;

    use super::{
        CollaborationActivityEntry, CollaborationEditRequest, CollaborationPollResult,
        CollaborationSessionConfig, CollaborationStatus, CollaboratorPresence,
    };
    use crate::image::check;
    use crate::loader::{BackendVTable, load_default};
    use crate::{Error, Result, ffi};

    struct CollaborationSessionInner {
        vtable: &'static BackendVTable,
        handle: NonNull<ffi::GdkCollaborationSession>,
    }

    // SAFETY: `GdkCollaborationSession` in `gdk_backend` is internally synchronized.
    unsafe impl Send for CollaborationSessionInner {}
    unsafe impl Sync for CollaborationSessionInner {}

    impl Drop for CollaborationSessionInner {
        fn drop(&mut self) {
            if let Some(free_fn) = self.vtable.collaboration_session_free {
                unsafe { free_fn(self.handle.as_ptr()) };
            }
        }
    }

    /// Safe, thread-safe handle to a backend-hosted live collaboration session.
    #[derive(Clone)]
    pub struct CollaborationSession {
        inner: Arc<CollaborationSessionInner>,
    }

    impl CollaborationSession {
        /// Create or attach to a collaboration session through the loaded `gdk_backend`.
        pub fn open(config: CollaborationSessionConfig) -> Result<Self> {
            let vtable = load_default()?;
            let new_fn = vtable
                .collaboration_session_new
                .ok_or(Error::Unsupported)?;
            let json = serde_json::to_vec(&config).map_err(|_| Error::InvalidRequest)?;
            let mut raw = std::ptr::null_mut();
            check(unsafe { new_fn(ffi::Bytes::new(&json), &mut raw) })?;
            let handle = NonNull::new(raw).ok_or(Error::BackendUnavailable)?;
            Ok(Self {
                inner: Arc::new(CollaborationSessionInner { vtable, handle }),
            })
        }

        fn vtable(&self) -> &'static BackendVTable {
            self.inner.vtable
        }

        fn ptr(&self) -> *mut ffi::GdkCollaborationSession {
            self.inner.handle.as_ptr()
        }

        /// Return current collaboration connection status, sequence, and active collaborator count.
        pub fn status(&self) -> Result<CollaborationStatus> {
            let status_fn = self
                .vtable()
                .collaboration_status
                .ok_or(Error::Unsupported)?;
            let mut buf = std::ptr::null_mut();
            check(unsafe { status_fn(self.ptr(), &mut buf) })?;
            read_buffer_json(self.vtable(), buf)
        }

        /// Publish an annotation edit and return the sequenced [`CollaborationActivityEntry`].
        pub fn publish_edit(
            &self,
            request: &CollaborationEditRequest,
        ) -> Result<CollaborationActivityEntry> {
            let publish_fn = self
                .vtable()
                .collaboration_publish_edit
                .ok_or(Error::Unsupported)?;
            let json = serde_json::to_vec(request).map_err(|_| Error::InvalidRequest)?;
            let mut buf = std::ptr::null_mut();
            check(unsafe { publish_fn(self.ptr(), ffi::Bytes::new(&json), &mut buf) })?;
            read_buffer_json(self.vtable(), buf)
        }

        /// Poll new remote/local events and active presence state.
        pub fn poll_events(&self) -> Result<CollaborationPollResult> {
            let poll_fn = self
                .vtable()
                .collaboration_poll_events
                .ok_or(Error::Unsupported)?;
            let mut buf = std::ptr::null_mut();
            check(unsafe { poll_fn(self.ptr(), &mut buf) })?;
            read_buffer_json(self.vtable(), buf)
        }

        /// Broadcast this collaborator's current binary/function/cursor presence.
        pub fn push_presence(&self, presence: &CollaboratorPresence) -> Result<()> {
            let push_fn = self
                .vtable()
                .collaboration_push_presence
                .ok_or(Error::Unsupported)?;
            let json = serde_json::to_vec(presence).map_err(|_| Error::InvalidRequest)?;
            check(unsafe { push_fn(self.ptr(), ffi::Bytes::new(&json)) })
        }

        /// Fetch the recent activity timeline up to `limit` entries.
        pub fn timeline(&self, limit: usize) -> Result<Vec<CollaborationActivityEntry>> {
            let timeline_fn = self
                .vtable()
                .collaboration_timeline
                .ok_or(Error::Unsupported)?;
            let mut buf = std::ptr::null_mut();
            check(unsafe { timeline_fn(self.ptr(), limit as u64, &mut buf) })?;
            read_buffer_json(self.vtable(), buf)
        }

        /// Revert a previously sequenced operation by `operation_id`, returning the compensating entry.
        pub fn revert_operation(&self, operation_id: &str) -> Result<CollaborationActivityEntry> {
            let revert_fn = self
                .vtable()
                .collaboration_revert_operation
                .ok_or(Error::Unsupported)?;
            let mut buf = std::ptr::null_mut();
            check(unsafe {
                revert_fn(
                    self.ptr(),
                    ffi::Bytes::new(operation_id.as_bytes()),
                    &mut buf,
                )
            })?;
            read_buffer_json(self.vtable(), buf)
        }
    }

    fn read_buffer_json<T: DeserializeOwned>(
        vtable: &'static BackendVTable,
        buf: *mut ffi::GdkBuffer,
    ) -> Result<T> {
        let Some(ptr) = NonNull::new(buf) else {
            return Err(Error::BackendUnavailable);
        };
        let data = unsafe { (vtable.buffer_data)(ptr.as_ptr()) };
        let parsed = if data.data.is_null() || data.length == 0 {
            Err(Error::BackendUnavailable)
        } else {
            let slice = unsafe { std::slice::from_raw_parts(data.data, data.length) };
            serde_json::from_slice(slice).map_err(|_| Error::BackendUnavailable)
        };
        unsafe { (vtable.buffer_free)(ptr.as_ptr()) };
        parsed
    }
}

#[cfg(any(feature = "native", feature = "link-time"))]
pub use session_ffi::CollaborationSession;
