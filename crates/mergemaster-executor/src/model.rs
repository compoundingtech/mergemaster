//! Pure scheduling state. None of these records authorize execution or evidence.
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MODEL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventStream {
    PullRequest { number: u64 },
    Push { reference: String },
    Schedule { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkKey {
    pub repository_id: u64,
    pub lane: String,
    pub stream: EventStream,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkDescriptor {
    pub repository: String,
    pub base_ref: String,
    pub base: String,
    pub head: String,
    pub tree: String,
    pub policy_digest: String,
    pub input_digest: String,
    pub launcher_identity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Occurrence {
    pub name: String,
    pub unix_seconds_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptHandle {
    pub host: String,
    pub boot_id: String,
    pub unit: String,
    pub invocation_id: String,
    pub attempt: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancellationReason {
    Closed,
    Merged,
    DeEnrolled,
    HeadDeleted,
}

/// Scheduling observations only; in particular `Completed` is not green evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    Completed,
    Failed,
    NotRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustodyObservation {
    Live {
        handle: AttemptHandle,
    },
    Terminal {
        handle: AttemptHandle,
    },
    Gone {
        host: String,
        boot_id: String,
        unit: String,
    },
    Rebooted {
        host: String,
        boot_id: String,
    },
    Unknown {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub handle: AttemptHandle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Stage {
    Pending {},
    Preparing {},
    WaitingAdmission {},
    Running {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    pub admission: Admission,
    pub stage: Stage,
    pub attempt: Option<Attempt>,
}

/// Bounded admission checkpoint, not execution history or evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub number: u64,
    pub descriptor: WorkDescriptor,
    pub occurrence: Option<Occurrence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OccurrenceAdmission {
    pub occurrence: Occurrence,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkState {
    version: u32,
    key: WorkKey,
    open: bool,
    generations: Vec<Generation>,
    // The latest admission lives in its generation until retirement; then it moves here.
    latest: Option<Admission>,
    last_occurrence: Option<OccurrenceAdmission>,
    attempt_counter: u64,
    // Cancellation disables observed-head coalescing even after an explicit reopen.
    coalescing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Observe {
        generation: u64,
        descriptor: WorkDescriptor,
    },
    Retry {
        generation: u64,
        descriptor: WorkDescriptor,
    },
    AdmitOccurrence {
        generation: u64,
        descriptor: WorkDescriptor,
        occurrence: Occurrence,
    },
    Reopen {},
    Close {
        reason: CancellationReason,
    },
    Prepare {
        generation: u64,
        descriptor: WorkDescriptor,
    },
    WaitForAdmission {
        generation: u64,
        descriptor: WorkDescriptor,
    },
    ClaimStart {
        generation: u64,
        descriptor: WorkDescriptor,
        handle: AttemptHandle,
    },
    Complete {
        generation: u64,
        handle: AttemptHandle,
        completion: Completion,
    },
    Recover {
        generation: u64,
        handle: AttemptHandle,
        observation: CustodyObservation,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyOutcome {
    pub changed: bool,
    pub generation: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransitionError {
    InvalidField {
        field: String,
    },
    IncompatibleVersion {
        version: u32,
    },
    CorruptState {
        invariant: String,
    },
    Closed {},
    StaleGeneration {
        requested: u64,
        current: Option<u64>,
    },
    ImmutableGeneration {
        generation: u64,
    },
    OccurrenceRetarget {
        generation: u64,
    },
    OccurrenceReplay {
        generation: u64,
    },
    InvalidStage {
        generation: u64,
    },
    AlreadyRunning {
        generation: u64,
    },
    CustodyMismatch {},
    UnknownCustody {},
    AttemptSequence {
        expected: u64,
    },
}
impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for TransitionError {}

fn invalid(field: &str) -> TransitionError {
    TransitionError::InvalidField {
        field: field.into(),
    }
}
fn corrupt(invariant: &str) -> TransitionError {
    TransitionError::CorruptState {
        invariant: invariant.into(),
    }
}
fn text(value: &str, field: &str, max: usize) -> Result<(), TransitionError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(invalid(field));
    }
    Ok(())
}
fn hex(value: &str, lengths: &[usize], field: &str) -> Result<(), TransitionError> {
    if !lengths.contains(&value.len())
        || !value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(invalid(field));
    }
    Ok(())
}
fn boot(value: &str) -> Result<(), TransitionError> {
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
    {
        return Err(invalid("boot_id"));
    }
    Ok(())
}
impl WorkKey {
    /// Check bounded, nonempty stream identity.
    ///
    /// # Errors
    /// Returns `InvalidField` for invalid repository, lane or stream subjects.
    pub fn validate(&self) -> Result<(), TransitionError> {
        if self.repository_id == 0 {
            return Err(invalid("repository_id"));
        }
        text(&self.lane, "lane", 128)?;
        match &self.stream {
            EventStream::PullRequest { number } if *number == 0 => {
                Err(invalid("pull_request.number"))
            }
            EventStream::PullRequest { .. } => Ok(()),
            EventStream::Push { reference } => text(reference, "reference", 512),
            EventStream::Schedule { name } => text(name, "schedule.name", 128),
        }
    }
}
impl WorkDescriptor {
    /// Check immutable input bindings without granting policy authority.
    ///
    /// # Errors
    /// Returns `InvalidField` for malformed hashes or unbounded/empty bindings.
    pub fn validate(&self) -> Result<(), TransitionError> {
        text(&self.repository, "repository", 256)?;
        text(&self.base_ref, "base_ref", 512)?;
        for (value, field) in [
            (&self.base, "base"),
            (&self.head, "head"),
            (&self.tree, "tree"),
        ] {
            hex(value, &[40, 64], field)?;
        }
        text(&self.policy_digest, "policy_digest", 256)?;
        text(&self.input_digest, "input_digest", 256)?;
        text(&self.launcher_identity, "launcher_identity", 256)
    }
}
impl AttemptHandle {
    /// Check the full system-manager custody identity.
    ///
    /// # Errors
    /// Returns `InvalidField` for malformed boot UUID, invocation ID or fields.
    pub fn validate(&self) -> Result<(), TransitionError> {
        text(&self.host, "host", 253)?;
        boot(&self.boot_id)?;
        text(&self.unit, "unit", 256)?;
        hex(&self.invocation_id, &[32], "invocation_id")?;
        if self.attempt == 0 {
            return Err(invalid("attempt"));
        }
        Ok(())
    }
}
impl Stage {
    fn unstarted(&self) -> bool {
        matches!(
            self,
            Self::Pending {} | Self::Preparing {} | Self::WaitingAdmission {}
        )
    }
}
impl WorkState {
    /// Create an empty, open stream.
    ///
    /// # Errors
    /// Returns the key validation refusal without creating state.
    pub fn new(key: WorkKey) -> Result<Self, TransitionError> {
        key.validate()?;
        Ok(Self {
            version: MODEL_VERSION,
            key,
            open: true,
            generations: Vec::new(),
            latest: None,
            last_occurrence: None,
            attempt_counter: 0,
            coalescing: false,
        })
    }
    #[must_use]
    pub fn key(&self) -> &WorkKey {
        &self.key
    }
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open
    }
    #[must_use]
    pub fn generations(&self) -> &[Generation] {
        &self.generations
    }
    #[must_use]
    pub fn latest(&self) -> Option<&Admission> {
        self.latest
            .as_ref()
            .or_else(|| self.generations.last().map(|g| &g.admission))
    }
    #[must_use]
    pub fn last_occurrence(&self) -> Option<&OccurrenceAdmission> {
        self.last_occurrence.as_ref()
    }
    #[must_use]
    pub fn desired(&self) -> Option<&Generation> {
        if !self.open {
            return None;
        }
        let latest = self.latest()?;
        self.generations
            .iter()
            .find(|g| g.admission.number == latest.number)
    }
    #[must_use]
    pub fn running(&self) -> Option<&Generation> {
        self.generations
            .iter()
            .find(|g| g.stage == Stage::Running {})
    }
    /// Return the next globally unique attempt number within this work key.
    ///
    /// # Errors
    /// Returns `CorruptState` if the persisted counter cannot advance.
    pub fn next_attempt(&self) -> Result<u64, TransitionError> {
        self.attempt_counter
            .checked_add(1)
            .ok_or_else(|| corrupt("attempt number exhausted"))
    }
    fn occurrence_valid(&self, occurrence: &Occurrence) -> Result<(), TransitionError> {
        text(&occurrence.name, "occurrence.name", 128)?;
        if occurrence.unix_seconds_utc < 0 || occurrence.unix_seconds_utc > 253_402_300_799 {
            return Err(invalid("occurrence.unix_seconds_utc"));
        }
        match &self.key.stream {
            EventStream::Schedule { name } if name == &occurrence.name => Ok(()),
            _ => Err(invalid("occurrence.stream")),
        }
    }
    /// Validate a decoded snapshot, including live ownership and checkpoints.
    ///
    /// # Errors
    /// Refuses incompatible schemas, malformed fields and corrupt invariants.
    pub fn validate(&self) -> Result<(), TransitionError> {
        if self.version != MODEL_VERSION {
            return Err(TransitionError::IncompatibleVersion {
                version: self.version,
            });
        }
        self.key.validate()?;
        if self.generations.len() > 2 || (!self.open && self.coalescing) {
            return Err(corrupt("live state bounds"));
        }
        let Some(latest) = self.latest() else {
            return if self.generations.is_empty()
                && self.last_occurrence.is_none()
                && self.attempt_counter == 0
                && !self.coalescing
            {
                Ok(())
            } else {
                Err(corrupt("missing admission checkpoint"))
            };
        };
        if latest.number == 0 {
            return Err(corrupt("zero admission generation"));
        }
        latest.descriptor.validate()?;
        self.validate_occurrence(latest.number, latest.occurrence.as_ref())?;
        match (&self.key.stream, &self.last_occurrence) {
            (EventStream::Schedule { .. }, Some(watermark)) => {
                self.occurrence_valid(&watermark.occurrence)?;
                if watermark.generation == 0
                    || watermark.generation > latest.number
                    || latest.occurrence.as_ref() != Some(&watermark.occurrence)
                {
                    return Err(corrupt("latest occurrence checkpoint"));
                }
            }
            (EventStream::Schedule { .. }, None) | (_, Some(_)) => {
                return Err(corrupt("occurrence watermark stream"));
            }
            _ => {}
        }
        let mut previous = 0;
        let mut running = false;
        for generation in &self.generations {
            let admission = &generation.admission;
            if admission.number <= previous || admission.number > latest.number {
                return Err(corrupt("live generation order"));
            }
            if self.latest.is_some() && admission.number == latest.number {
                return Err(corrupt("duplicated admission checkpoint"));
            }
            previous = admission.number;
            admission.descriptor.validate()?;
            self.validate_occurrence(admission.number, admission.occurrence.as_ref())?;
            match (&generation.stage, &generation.attempt) {
                (Stage::Running {}, Some(attempt)) => {
                    attempt.handle.validate()?;
                    if running || attempt.handle.attempt != self.attempt_counter {
                        return Err(corrupt("running custody counter"));
                    }
                    running = true;
                }
                (stage, None)
                    if stage.unstarted() && self.open && admission.number == latest.number => {}
                _ => return Err(corrupt("live stage custody")),
            }
        }
        Ok(())
    }
    fn validate_occurrence(
        &self,
        number: u64,
        occurrence: Option<&Occurrence>,
    ) -> Result<(), TransitionError> {
        match (&self.key.stream, occurrence) {
            (EventStream::Schedule { .. }, Some(occurrence)) => {
                self.occurrence_valid(occurrence)?;
                let watermark = self
                    .last_occurrence
                    .as_ref()
                    .ok_or_else(|| corrupt("missing occurrence watermark"))?;
                let ordered = if occurrence == &watermark.occurrence {
                    number >= watermark.generation
                } else {
                    occurrence.unix_seconds_utc < watermark.occurrence.unix_seconds_utc
                        && number < watermark.generation
                };
                if !ordered {
                    return Err(corrupt("occurrence generation binding"));
                }
                Ok(())
            }
            (EventStream::Schedule { .. }, None) | (_, Some(_)) => {
                Err(corrupt("occurrence stream binding"))
            }
            _ => Ok(()),
        }
    }
    fn stale(&self, requested: u64) -> TransitionError {
        TransitionError::StaleGeneration {
            requested,
            current: self.latest().map(|g| g.number),
        }
    }
    fn index(&self, number: u64) -> Result<usize, TransitionError> {
        self.generations
            .iter()
            .position(|g| g.admission.number == number)
            .ok_or_else(|| self.stale(number))
    }
    fn current(&self, number: u64, descriptor: &WorkDescriptor) -> Result<usize, TransitionError> {
        if !self.open {
            return Err(TransitionError::Closed {});
        }
        if self.latest().is_none_or(|g| g.number != number) {
            return Err(self.stale(number));
        }
        let index = self.index(number)?;
        if &self.generations[index].admission.descriptor != descriptor {
            return Err(TransitionError::ImmutableGeneration { generation: number });
        }
        Ok(index)
    }
    fn admit(
        &mut self,
        number: u64,
        descriptor: WorkDescriptor,
        occurrence: Option<Occurrence>,
        retry: bool,
    ) -> Result<ApplyOutcome, TransitionError> {
        descriptor.validate()?;
        if number == 0 {
            return Err(invalid("generation"));
        }
        if let Some(occurrence) = &occurrence {
            self.occurrence_valid(occurrence)?;
            if !retry
                && let Some(watermark) = &self.last_occurrence
                && occurrence.unix_seconds_utc <= watermark.occurrence.unix_seconds_utc
            {
                if occurrence == &watermark.occurrence
                    && self.latest().is_some_and(|a| a.descriptor != descriptor)
                {
                    return Err(TransitionError::OccurrenceRetarget {
                        generation: watermark.generation,
                    });
                }
                return Err(TransitionError::OccurrenceReplay {
                    generation: watermark.generation,
                });
            }
        }
        if let Some(latest) = self.latest() {
            if !retry && number == latest.number {
                if latest.descriptor == descriptor && latest.occurrence == occurrence {
                    return Ok(ApplyOutcome {
                        changed: false,
                        generation: Some(number),
                    });
                }
                return Err(TransitionError::ImmutableGeneration { generation: number });
            }
            if number <= latest.number {
                return Err(self.stale(number));
            }
        }
        if !self.open {
            return Err(TransitionError::Closed {});
        }
        if !retry
            && self.coalescing
            && let Some(latest) = self.latest()
            && ((latest.descriptor == descriptor && latest.occurrence == occurrence)
                || (matches!(self.key.stream, EventStream::PullRequest { .. })
                    && latest.descriptor.head == descriptor.head))
        {
            return Ok(ApplyOutcome {
                changed: false,
                generation: Some(latest.number),
            });
        }
        if !retry && let Some(occurrence) = &occurrence {
            self.last_occurrence = Some(OccurrenceAdmission {
                occurrence: occurrence.clone(),
                generation: number,
            });
        }
        self.generations.retain(|g| g.stage == Stage::Running {});
        self.latest = None;
        self.coalescing = true;
        self.generations.push(Generation {
            admission: Admission {
                number,
                descriptor,
                occurrence,
            },
            stage: Stage::Pending {},
            attempt: None,
        });
        Ok(ApplyOutcome {
            changed: true,
            generation: Some(number),
        })
    }
    /// Apply one atomic scheduling command. Refusals never modify any record.
    ///
    /// # Errors
    /// Returns a typed validation, lifecycle, ordering or custody refusal.
    /// No completion or outcome is successful evidence.
    pub fn apply(&mut self, command: Command) -> Result<ApplyOutcome, TransitionError> {
        self.validate()?;
        match command {
            Command::Observe {
                generation,
                descriptor,
            } => {
                if matches!(self.key.stream, EventStream::Schedule { .. }) {
                    return Err(invalid("schedule requires occurrence admission"));
                }
                self.admit(generation, descriptor, None, false)
            }
            Command::Retry {
                generation,
                descriptor,
            } => {
                let latest = self
                    .latest()
                    .ok_or_else(|| invalid("retry requires admission checkpoint"))?;
                let occurrence = latest.occurrence.clone();
                self.admit(generation, descriptor, occurrence, true)
            }
            Command::AdmitOccurrence {
                generation,
                descriptor,
                occurrence,
            } => self.admit(generation, descriptor, Some(occurrence), false),
            Command::Reopen {} => {
                let changed = !self.open;
                self.open = true;
                Ok(ApplyOutcome {
                    changed,
                    generation: self.latest().map(|g| g.number),
                })
            }
            Command::Close { reason: _ } => {
                let changed = self.open;
                self.open = false;
                self.coalescing = false;
                if self.generations.last().is_some_and(|g| g.stage.unstarted())
                    && let Some(generation) = self.generations.pop()
                {
                    self.latest = Some(generation.admission);
                }
                Ok(ApplyOutcome {
                    changed,
                    generation: self.latest().map(|g| g.number),
                })
            }
            Command::Prepare {
                generation,
                descriptor,
            } => self.advance(generation, &descriptor, false),
            Command::WaitForAdmission {
                generation,
                descriptor,
            } => self.advance(generation, &descriptor, true),
            Command::ClaimStart {
                generation,
                descriptor,
                handle,
            } => self.claim_start(generation, &descriptor, handle),
            Command::Complete {
                generation,
                handle,
                completion: _,
            } => self.close_attempt(generation, &handle, false),
            Command::Recover {
                generation,
                handle,
                observation,
            } => {
                self.exact_attempt(generation, &handle)?;
                if recovery_closes(&handle, &observation)? {
                    self.close_attempt(generation, &handle, true)
                } else {
                    Ok(ApplyOutcome {
                        changed: false,
                        generation: Some(generation),
                    })
                }
            }
        }
    }
    fn claim_start(
        &mut self,
        number: u64,
        descriptor: &WorkDescriptor,
        handle: AttemptHandle,
    ) -> Result<ApplyOutcome, TransitionError> {
        handle.validate()?;
        let index = self.current(number, descriptor)?;
        if let Some(attempt) = &self.generations[index].attempt {
            if attempt.handle == handle {
                return Ok(ApplyOutcome {
                    changed: false,
                    generation: Some(number),
                });
            }
            return Err(TransitionError::CustodyMismatch {});
        }
        if let Some(running) = self.running() {
            return Err(TransitionError::AlreadyRunning {
                generation: running.admission.number,
            });
        }
        if !self.generations[index].stage.unstarted() {
            return Err(TransitionError::InvalidStage { generation: number });
        }
        let expected = self.next_attempt()?;
        if handle.attempt != expected {
            return Err(TransitionError::AttemptSequence { expected });
        }
        self.attempt_counter = expected;
        self.generations[index].attempt = Some(Attempt { handle });
        self.generations[index].stage = Stage::Running {};
        Ok(ApplyOutcome {
            changed: true,
            generation: Some(number),
        })
    }
    fn advance(
        &mut self,
        number: u64,
        descriptor: &WorkDescriptor,
        waiting: bool,
    ) -> Result<ApplyOutcome, TransitionError> {
        let index = self.current(number, descriptor)?;
        let target = if waiting {
            Stage::WaitingAdmission {}
        } else {
            Stage::Preparing {}
        };
        if self.generations[index].stage == target {
            return Ok(ApplyOutcome {
                changed: false,
                generation: Some(number),
            });
        }
        if !matches!(
            self.generations[index].stage,
            Stage::Pending {} | Stage::Preparing {}
        ) {
            return Err(TransitionError::InvalidStage { generation: number });
        }
        self.generations[index].stage = target;
        Ok(ApplyOutcome {
            changed: true,
            generation: Some(number),
        })
    }
    fn exact_attempt(&self, number: u64, handle: &AttemptHandle) -> Result<usize, TransitionError> {
        handle.validate()?;
        let index = self.index(number)?;
        if self.generations[index].stage != (Stage::Running {})
            || self.generations[index].attempt.as_ref().map(|a| &a.handle) != Some(handle)
        {
            return Err(TransitionError::CustodyMismatch {});
        }
        Ok(index)
    }
    fn close_attempt(
        &mut self,
        number: u64,
        handle: &AttemptHandle,
        recovered: bool,
    ) -> Result<ApplyOutcome, TransitionError> {
        let index = self.exact_attempt(number, handle)?;
        let current = self.latest().is_some_and(|g| g.number == number);
        if recovered && self.open && current {
            self.generations[index].attempt = None;
            self.generations[index].stage = Stage::Pending {};
        } else {
            let retired = self.generations.remove(index);
            if current {
                self.latest = Some(retired.admission);
            }
        }
        Ok(ApplyOutcome {
            changed: true,
            generation: Some(number),
        })
    }
}
fn recovery_closes(
    expected: &AttemptHandle,
    observation: &CustodyObservation,
) -> Result<bool, TransitionError> {
    expected.validate()?;
    match observation {
        CustodyObservation::Unknown {} => Err(TransitionError::UnknownCustody {}),
        CustodyObservation::Live { handle } | CustodyObservation::Terminal { handle } => {
            if handle != expected {
                return Err(TransitionError::CustodyMismatch {});
            }
            Ok(matches!(observation, CustodyObservation::Terminal { .. }))
        }
        CustodyObservation::Gone {
            host,
            boot_id,
            unit,
        } => {
            if host != &expected.host || boot_id != &expected.boot_id || unit != &expected.unit {
                return Err(TransitionError::CustodyMismatch {});
            }
            Ok(true)
        }
        CustodyObservation::Rebooted { host, boot_id } => {
            boot(boot_id)?;
            if host != &expected.host || boot_id == &expected.boot_id {
                return Err(TransitionError::CustodyMismatch {});
            }
            Ok(true)
        }
    }
}
