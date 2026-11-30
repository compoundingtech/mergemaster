//! Pure scheduling state. None of these records authorize execution or evidence.
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MODEL_VERSION: u32 = 1;
pub const MAX_GENERATIONS: usize = 128;
pub const MAX_ATTEMPTS: usize = 256;
pub const MAX_OCCURRENCES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventStream {
    PullRequest { number: u64 },
    Push { reference: String },
    Schedule { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Closure {
    Completion { completion: Completion },
    Recovery { observation: CustodyObservation },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub handle: AttemptHandle,
    pub closure: Option<Closure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Stage {
    Pending {},
    Preparing {},
    WaitingAdmission {},
    Running {},
    Terminal { reason: TerminalReason },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalReason {
    Superseded {},
    Closed { reason: CancellationReason },
    Completed { completion: Completion },
    NotRun {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    pub number: u64,
    pub descriptor: WorkDescriptor,
    pub occurrence: Option<Occurrence>,
    pub stage: Stage,
    pub attempts: Vec<Attempt>,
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
    occurrences: Vec<OccurrenceAdmission>,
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
    Capacity {
        resource: String,
        limit: usize,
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
            occurrences: Vec::new(),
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
    pub fn occurrences(&self) -> &[OccurrenceAdmission] {
        &self.occurrences
    }
    #[must_use]
    pub fn desired(&self) -> Option<&Generation> {
        self.generations.last()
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
    /// Returns `CorruptState` if the counter cannot advance.
    pub fn next_attempt(&self) -> Result<u64, TransitionError> {
        self.generations
            .iter()
            .flat_map(|g| &g.attempts)
            .map(|a| a.handle.attempt)
            .max()
            .unwrap_or(0)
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
    /// Validate a decoded snapshot, including cross-record ownership bindings.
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
        if self.generations.len() > MAX_GENERATIONS || self.occurrences.len() > MAX_OCCURRENCES {
            return Err(corrupt("history capacity exceeded"));
        }
        let mut previous = 0;
        let mut running = 0;
        let mut attempt_count = 0_u64;
        for (index, generation) in self.generations.iter().enumerate() {
            if generation.number <= previous {
                return Err(corrupt("generation order"));
            }
            previous = generation.number;
            generation.descriptor.validate()?;
            if generation.stage.unstarted() && (!self.open || index + 1 != self.generations.len()) {
                return Err(corrupt("unstarted work is not current and open"));
            }
            let mut active = 0;
            for (attempt_index, attempt) in generation.attempts.iter().enumerate() {
                attempt.handle.validate()?;
                if attempt.handle.attempt != attempt_count + 1
                    || attempt_count == MAX_ATTEMPTS as u64
                {
                    return Err(corrupt("unordered or excessive attempt number"));
                }
                attempt_count += 1;
                if matches!(attempt.closure, Some(Closure::Completion { .. }))
                    && (attempt_index + 1 != generation.attempts.len()
                        || !matches!(
                            generation.stage,
                            Stage::Terminal {
                                reason: TerminalReason::Completed { .. }
                            }
                        ))
                {
                    return Err(corrupt("completion must terminate generation"));
                }
                if let Some(Closure::Recovery { observation }) = &attempt.closure
                    && !recovery_closes(&attempt.handle, observation)?
                {
                    return Err(corrupt("live recovery closure"));
                }
                if attempt.closure.is_none() {
                    active += 1;
                }
            }
            if generation.stage == (Stage::Running {}) {
                running += 1;
                if active != 1
                    || generation
                        .attempts
                        .last()
                        .is_none_or(|a| a.closure.is_some())
                {
                    return Err(corrupt("running custody"));
                }
            } else if active != 0 {
                return Err(corrupt("inactive generation owns custody"));
            }
            if let Stage::Terminal {
                reason: TerminalReason::Completed { completion },
            } = &generation.stage
                && generation.attempts.last().and_then(|a| a.closure.as_ref())
                    != Some(&Closure::Completion {
                        completion: *completion,
                    })
            {
                return Err(corrupt("completion binding"));
            }
            if matches!(
                generation.stage,
                Stage::Terminal {
                    reason: TerminalReason::NotRun {}
                }
            ) && !matches!(
                generation.attempts.last().and_then(|a| a.closure.as_ref()),
                Some(Closure::Recovery { .. })
            ) {
                return Err(corrupt("not-run recovery binding"));
            }
        }
        if running > 1 {
            return Err(corrupt("multiple running owners"));
        }
        self.validate_occurrence_bindings()
    }
    fn validate_occurrence_bindings(&self) -> Result<(), TransitionError> {
        for generation in &self.generations {
            match (&self.key.stream, &generation.occurrence) {
                (EventStream::Schedule { .. }, Some(occurrence)) => {
                    self.occurrence_valid(occurrence)?;
                    if !self
                        .occurrences
                        .iter()
                        .any(|a| &a.occurrence == occurrence && a.generation <= generation.number)
                    {
                        return Err(corrupt("missing occurrence admission"));
                    }
                }
                (EventStream::Schedule { .. }, None) | (_, Some(_)) => {
                    return Err(corrupt("occurrence stream binding"));
                }
                _ => {}
            }
        }
        for (index, admission) in self.occurrences.iter().enumerate() {
            self.occurrence_valid(&admission.occurrence)?;
            if self.occurrences[..index]
                .iter()
                .any(|a| a.occurrence == admission.occurrence)
            {
                return Err(corrupt("duplicate occurrence"));
            }
            if !self.generations.iter().any(|g| {
                g.number == admission.generation
                    && g.occurrence.as_ref() == Some(&admission.occurrence)
            }) {
                return Err(corrupt("occurrence generation binding"));
            }
        }
        Ok(())
    }
    fn index(&self, generation: u64) -> Result<usize, TransitionError> {
        self.generations
            .iter()
            .position(|g| g.number == generation)
            .ok_or(TransitionError::StaleGeneration {
                requested: generation,
                current: self.desired().map(|g| g.number),
            })
    }
    fn current(
        &self,
        generation: u64,
        descriptor: &WorkDescriptor,
    ) -> Result<usize, TransitionError> {
        if !self.open {
            return Err(TransitionError::Closed {});
        }
        let index = self.index(generation)?;
        if index + 1 != self.generations.len() {
            return Err(TransitionError::StaleGeneration {
                requested: generation,
                current: self.desired().map(|g| g.number),
            });
        }
        if &self.generations[index].descriptor != descriptor {
            return Err(TransitionError::ImmutableGeneration { generation });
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
        }
        if let Some(old) = self.generations.iter().find(|g| g.number == number) {
            if old.descriptor == descriptor && old.occurrence == occurrence {
                return Ok(ApplyOutcome {
                    changed: false,
                    generation: Some(number),
                });
            }
            return Err(TransitionError::ImmutableGeneration { generation: number });
        }
        if !retry
            && let Some(occurrence) = &occurrence
            && let Some(outcome) = self.replayed_occurrence(occurrence, &descriptor)?
        {
            return Ok(outcome);
        }
        if !self.open {
            return Err(TransitionError::Closed {});
        }
        if let Some(current) = self.desired() {
            if number <= current.number {
                return Err(TransitionError::StaleGeneration {
                    requested: number,
                    current: Some(current.number),
                });
            }
            if !retry
                && current.descriptor == descriptor
                && current.occurrence == occurrence
                && !matches!(
                    current.stage,
                    Stage::Terminal {
                        reason: TerminalReason::Closed { .. }
                    }
                )
            {
                return Ok(ApplyOutcome {
                    changed: false,
                    generation: Some(current.number),
                });
            }
            if !retry
                && matches!(self.key.stream, EventStream::PullRequest { .. })
                && current.descriptor.head == descriptor.head
                && !matches!(
                    current.stage,
                    Stage::Terminal {
                        reason: TerminalReason::Closed { .. }
                    }
                )
            {
                return Ok(ApplyOutcome {
                    changed: false,
                    generation: Some(current.number),
                });
            }
        }
        let new_occurrence = occurrence
            .as_ref()
            .filter(|o| !self.occurrences.iter().any(|a| &a.occurrence == *o));
        self.check_admission_capacity(new_occurrence.is_some())?;
        if let Some(occurrence) = new_occurrence {
            self.occurrences.push(OccurrenceAdmission {
                occurrence: occurrence.clone(),
                generation: number,
            });
        }
        if let Some(old) = self.generations.last_mut()
            && old.stage.unstarted()
        {
            old.stage = Stage::Terminal {
                reason: TerminalReason::Superseded {},
            };
        }
        self.generations.push(Generation {
            number,
            descriptor,
            occurrence,
            stage: Stage::Pending {},
            attempts: Vec::new(),
        });
        Ok(ApplyOutcome {
            changed: true,
            generation: Some(number),
        })
    }
    fn check_admission_capacity(&self, new_occurrence: bool) -> Result<(), TransitionError> {
        if new_occurrence && self.occurrences.len() == MAX_OCCURRENCES {
            return Err(TransitionError::Capacity {
                resource: "occurrences".into(),
                limit: MAX_OCCURRENCES,
            });
        }
        if self.generations.len() == MAX_GENERATIONS {
            return Err(TransitionError::Capacity {
                resource: "generations".into(),
                limit: MAX_GENERATIONS,
            });
        }
        Ok(())
    }
    fn replayed_occurrence(
        &self,
        occurrence: &Occurrence,
        descriptor: &WorkDescriptor,
    ) -> Result<Option<ApplyOutcome>, TransitionError> {
        let Some(admission) = self
            .occurrences
            .iter()
            .find(|a| &a.occurrence == occurrence)
        else {
            return Ok(None);
        };
        let original = &self.generations[self.index(admission.generation)?];
        if &original.descriptor != descriptor {
            return Err(TransitionError::OccurrenceRetarget {
                generation: admission.generation,
            });
        }
        Ok(Some(ApplyOutcome {
            changed: false,
            generation: Some(admission.generation),
        }))
    }
    /// Apply one atomic scheduling command. Refusals never modify any record.
    ///
    /// # Errors
    /// Returns a typed validation, capacity, lifecycle, ordering or custody
    /// refusal. Callers must not interpret any outcome as successful evidence.
    pub fn apply(&mut self, command: Command) -> Result<ApplyOutcome, TransitionError> {
        self.validate()?;
        let changed;
        let generation;
        match command {
            Command::Observe {
                generation,
                descriptor,
            } => {
                if matches!(self.key.stream, EventStream::Schedule { .. }) {
                    return Err(invalid("schedule requires occurrence admission"));
                }
                return self.admit(generation, descriptor, None, false);
            }
            Command::Retry {
                generation,
                descriptor,
            } => {
                descriptor.validate()?;
                if let Some(old) = self.generations.iter().find(|g| g.number == generation) {
                    if old.descriptor == descriptor {
                        return Ok(ApplyOutcome {
                            changed: false,
                            generation: Some(generation),
                        });
                    }
                    return Err(TransitionError::ImmutableGeneration { generation });
                }
                let current = self
                    .desired()
                    .ok_or_else(|| invalid("retry requires desired generation"))?;
                let occurrence = current.occurrence.clone();
                return self.admit(generation, descriptor, occurrence, true);
            }
            Command::AdmitOccurrence {
                generation,
                descriptor,
                occurrence,
            } => return self.admit(generation, descriptor, Some(occurrence), false),
            Command::Reopen {} => {
                changed = !self.open;
                self.open = true;
                generation = self.desired().map(|g| g.number);
            }
            Command::Close { reason } => {
                changed = self.open;
                self.open = false;
                for old in &mut self.generations {
                    if old.stage.unstarted() {
                        old.stage = Stage::Terminal {
                            reason: TerminalReason::Closed { reason },
                        };
                    }
                }
                generation = self.desired().map(|g| g.number);
            }
            Command::Prepare {
                generation: number,
                descriptor,
            } => return self.advance(number, &descriptor, false),
            Command::WaitForAdmission {
                generation: number,
                descriptor,
            } => return self.advance(number, &descriptor, true),
            Command::ClaimStart {
                generation: number,
                descriptor,
                handle,
            } => return self.claim_start(number, &descriptor, handle),
            Command::Complete {
                generation: number,
                handle,
                completion,
            } => return self.close_attempt(number, &handle, Closure::Completion { completion }),
            Command::Recover {
                generation: number,
                handle,
                observation,
            } => {
                if !recovery_closes(&handle, &observation)? {
                    let (index, attempt) = self.exact_attempt(number, &handle)?;
                    if self.generations[index].attempts[attempt].closure.is_some() {
                        return Err(TransitionError::CustodyMismatch {});
                    }
                    return Ok(ApplyOutcome {
                        changed: false,
                        generation: Some(number),
                    });
                }
                return self.close_attempt(number, &handle, Closure::Recovery { observation });
            }
        }
        Ok(ApplyOutcome {
            changed,
            generation,
        })
    }
    fn claim_start(
        &mut self,
        number: u64,
        descriptor: &WorkDescriptor,
        handle: AttemptHandle,
    ) -> Result<ApplyOutcome, TransitionError> {
        handle.validate()?;
        let index = self.current(number, descriptor)?;
        if let Some(attempt) = self.generations[index]
            .attempts
            .iter()
            .find(|a| a.handle.attempt == handle.attempt)
        {
            if attempt.handle == handle && attempt.closure.is_none() {
                return Ok(ApplyOutcome {
                    changed: false,
                    generation: Some(number),
                });
            }
            return Err(TransitionError::CustodyMismatch {});
        }
        if let Some(running) = self.running() {
            return Err(TransitionError::AlreadyRunning {
                generation: running.number,
            });
        }
        if !self.generations[index].stage.unstarted() {
            return Err(TransitionError::InvalidStage { generation: number });
        }
        let expected = self.next_attempt()?;
        if handle.attempt != expected {
            return Err(TransitionError::AttemptSequence { expected });
        }
        if expected > MAX_ATTEMPTS as u64 {
            return Err(TransitionError::Capacity {
                resource: "attempts".into(),
                limit: MAX_ATTEMPTS,
            });
        }
        self.generations[index].attempts.push(Attempt {
            handle,
            closure: None,
        });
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
    fn exact_attempt(
        &self,
        number: u64,
        handle: &AttemptHandle,
    ) -> Result<(usize, usize), TransitionError> {
        handle.validate()?;
        let index = self.index(number)?;
        let attempt = self.generations[index]
            .attempts
            .iter()
            .position(|a| &a.handle == handle)
            .ok_or(TransitionError::CustodyMismatch {})?;
        Ok((index, attempt))
    }
    fn close_attempt(
        &mut self,
        number: u64,
        handle: &AttemptHandle,
        closure: Closure,
    ) -> Result<ApplyOutcome, TransitionError> {
        let (index, attempt) = self.exact_attempt(number, handle)?;
        if let Some(old) = &self.generations[index].attempts[attempt].closure {
            if old == &closure {
                return Ok(ApplyOutcome {
                    changed: false,
                    generation: Some(number),
                });
            }
            return Err(TransitionError::CustodyMismatch {});
        }
        if self.generations[index].stage != (Stage::Running {}) {
            return Err(TransitionError::InvalidStage { generation: number });
        }
        let stage = match &closure {
            Closure::Completion { completion } => Stage::Terminal {
                reason: TerminalReason::Completed {
                    completion: *completion,
                },
            },
            Closure::Recovery { .. } if self.open && index + 1 == self.generations.len() => {
                Stage::Pending {}
            }
            Closure::Recovery { .. } => Stage::Terminal {
                reason: TerminalReason::NotRun {},
            },
        };
        self.generations[index].attempts[attempt].closure = Some(closure);
        self.generations[index].stage = stage;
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
