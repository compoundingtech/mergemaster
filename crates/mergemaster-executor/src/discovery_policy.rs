//! BASE-only discovery metadata. These digests and profiles do not authorize execution.
use crate::model::Occurrence;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, btree_map::Entry};
use std::fmt;

pub const MAX_POLICY_BYTES: usize = 1_048_576;
pub const MAX_LANES: usize = 64;
pub const MAX_HOLD_SECONDS: u64 = 604_800;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_LAUNCHER_BYTES: usize = 256;
const MAX_ARGV: usize = 128;
const MAX_ARGUMENT_BYTES: usize = 4096;
const MAX_ARGV_BYTES: usize = 65_536;
const WEEK_SECONDS: i64 = 604_800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lane {
    pub name: String,
    pub events: Vec<String>,
    pub launcher_identity: String,
    pub policy_digest: String,
    pub input_digest: String,
    pub schedule: Option<Calendar>,
}

/// A named weekly UTC schedule; Monday is weekday zero.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Calendar {
    pub name: String,
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    pub timezone: String,
}

impl Calendar {
    fn validate(&self) -> Result<(), PolicyError> {
        if !identifier(&self.name)
            || self.weekday > 6
            || self.hour > 23
            || self.minute > 59
            || self.timezone != "UTC"
        {
            return Err(PolicyError("invalid weekly UTC calendar"));
        }
        Ok(())
    }

    /// Returns just the most recent due occurrence, coalescing any missed weeks.
    ///
    /// # Errors
    /// Refuses invalid calendars and timestamps whose latest occurrence would
    /// precede the representable Unix-second range.
    pub fn latest_occurrence(&self, now: i64) -> Result<Occurrence, PolicyError> {
        self.validate()?;
        // Unix epoch was Thursday: Monday's offset within its epoch week is -3 days.
        let offset = (i64::from(self.weekday) - 3) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60;
        // Reduce first, so even i64::MIN/MAX do not overflow intermediate arithmetic.
        let elapsed = (now.rem_euclid(WEEK_SECONDS) - offset).rem_euclid(WEEK_SECONDS);
        let unix_seconds_utc = now
            .checked_sub(elapsed)
            .ok_or(PolicyError("calendar occurrence outside timestamp range"))?;
        Ok(Occurrence {
            name: self.name.clone(),
            unix_seconds_utc,
        })
    }
}

/// Sanitized policy refusal: never includes repository-provided strings or JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyError(&'static str);

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for PolicyError {}

#[derive(Deserialize)]
struct LaneDocument {
    version: u32,
    #[serde(deserialize_with = "unique_map")]
    lanes: BTreeMap<String, LaneDefinition>,
}

// Other gate fields remain the gate verifier's responsibility, not a second schema.
#[derive(Deserialize)]
struct LaneDefinition {
    events: Vec<String>,
    argv: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutorDocument {
    version: u32,
    launcher_identity: String,
    #[serde(deserialize_with = "unique_map")]
    lanes: BTreeMap<String, Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    max_hold_seconds: u64,
    #[serde(default, deserialize_with = "present_calendar")]
    schedule: Option<Calendar>,
}

fn present_calendar<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Calendar>, D::Error> {
    Calendar::deserialize(deserializer).map(Some)
}

// JSON object duplicates must not silently replace a lane's policy or opt-in.
fn unique_map<'de, D, T>(deserializer: D) -> Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct UniqueMap<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for UniqueMap<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded object with unique lane names")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some(name) = map.next_key::<String>()? {
                if result.len() >= MAX_LANES {
                    return Err(serde::de::Error::custom("too many lanes"));
                }
                match result.entry(name) {
                    Entry::Vacant(entry) => {
                        entry.insert(map.next_value()?);
                    }
                    Entry::Occupied(_) => {
                        return Err(serde::de::Error::custom("duplicate lane"));
                    }
                }
            }
            Ok(result)
        }
    }
    deserializer.deserialize_map(UniqueMap(std::marker::PhantomData))
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_definition(name: &str, definition: &LaneDefinition) -> Result<(), PolicyError> {
    if !identifier(name) {
        return Err(PolicyError("invalid lane identifier"));
    }
    if definition.events.is_empty() || definition.events.len() > 5 {
        return Err(PolicyError("invalid lane events"));
    }
    for (index, event) in definition.events.iter().enumerate() {
        if !matches!(
            event.as_str(),
            "pull_request" | "push" | "schedule" | "queue" | "merge_group"
        ) || definition.events[..index].contains(event)
        {
            return Err(PolicyError("unsupported or duplicate lane event"));
        }
    }
    if definition.argv.is_empty()
        || definition.argv.len() > MAX_ARGV
        || definition.argv[0].is_empty()
        || definition
            .argv
            .iter()
            .any(|argument| argument.len() > MAX_ARGUMENT_BYTES || argument.contains('\0'))
        || definition.argv.iter().map(String::len).sum::<usize>() > MAX_ARGV_BYTES
    {
        return Err(PolicyError("invalid lane argv"));
    }
    Ok(())
}

/// Parses the two accepted BASE blobs together, returning only explicit opt-ins.
/// Events and task argv belong exclusively to `lanes.json`; no path filtering is
/// performed here. Raw-byte digests bind observations, not execution authority.
///
/// # Errors
/// Refuses malformed, oversized, unsupported, unapproved, or inconsistent policy.
pub fn parse(
    lanes: &[u8],
    executor: &[u8],
    allowed_launchers: &[String],
) -> Result<Vec<Lane>, PolicyError> {
    if lanes.len() > MAX_POLICY_BYTES || executor.len() > MAX_POLICY_BYTES {
        return Err(PolicyError("policy document exceeds byte limit"));
    }
    let definitions: LaneDocument =
        serde_json::from_slice(lanes).map_err(|_| PolicyError("invalid lanes document"))?;
    let registry: ExecutorDocument =
        serde_json::from_slice(executor).map_err(|_| PolicyError("invalid executor document"))?;
    if definitions.version != 1 || registry.version != 1 {
        return Err(PolicyError("unsupported policy version"));
    }
    if registry.launcher_identity.is_empty()
        || registry.launcher_identity.len() > MAX_LAUNCHER_BYTES
        || !registry
            .launcher_identity
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
        || !allowed_launchers.contains(&registry.launcher_identity)
    {
        return Err(PolicyError("unapproved launcher identity"));
    }
    for (name, definition) in &definitions.lanes {
        validate_definition(name, definition)?;
    }
    let policy_digest = format!("sha256:{:x}", Sha256::digest(lanes));
    let input_digest = format!("sha256:{:x}", Sha256::digest(executor));
    registry
        .lanes
        .into_iter()
        .map(|(name, profile)| {
            let definition = definitions
                .lanes
                .get(&name)
                .ok_or(PolicyError("executor lane absent from BASE lane policy"))?;
            if definition
                .events
                .iter()
                .any(|event| matches!(event.as_str(), "queue" | "merge_group"))
            {
                return Err(PolicyError(
                    "native executor does not admit queue or merge-group streams",
                ));
            }
            if profile.max_hold_seconds == 0 || profile.max_hold_seconds > MAX_HOLD_SECONDS {
                return Err(PolicyError("invalid lane hold budget"));
            }
            if definition.events.iter().any(|event| event == "schedule")
                != profile.schedule.is_some()
            {
                return Err(PolicyError("schedule event and calendar must agree"));
            }
            if let Some(calendar) = &profile.schedule {
                calendar.validate()?;
            }
            Ok(Lane {
                name,
                events: definition.events.clone(),
                launcher_identity: registry.launcher_identity.clone(),
                policy_digest: policy_digest.clone(),
                input_digest: input_digest.clone(),
                schedule: profile.schedule,
            })
        })
        .collect()
}
