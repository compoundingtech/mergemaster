use mergemaster_executor::model::{
    AttemptHandle, CancellationReason, Command, Completion, CustodyObservation, EventStream,
    Occurrence, Stage, TransitionError, WorkDescriptor, WorkKey, WorkState,
};

fn key(stream: EventStream) -> WorkKey {
    WorkKey {
        repository_id: 1,
        lane: "check".into(),
        stream,
    }
}
fn pr() -> WorkState {
    WorkState::new(key(EventStream::PullRequest { number: 7 })).unwrap()
}
fn scheduled() -> WorkState {
    WorkState::new(key(EventStream::Schedule {
        name: "weekly".into(),
    }))
    .unwrap()
}
fn descriptor(head: u64) -> WorkDescriptor {
    WorkDescriptor {
        repository: "example/project".into(),
        base_ref: "refs/heads/main".into(),
        base: "a".repeat(40),
        head: format!("{head:040x}"),
        tree: "c".repeat(40),
        policy_digest: "sha256:policy".into(),
        input_digest: "sha256:inputs".into(),
        launcher_identity: "isolated-v1".into(),
    }
}
fn handle(attempt: u64) -> AttemptHandle {
    AttemptHandle {
        host: "executor.example".into(),
        boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
        unit: format!("executor-{attempt}.service"),
        invocation_id: format!("{attempt:032x}"),
        attempt,
    }
}
fn occurrence(seconds: i64) -> Occurrence {
    Occurrence {
        name: "weekly".into(),
        unix_seconds_utc: seconds,
    }
}
fn observe(generation: u64) -> Command {
    Command::Observe {
        generation,
        descriptor: descriptor(generation),
    }
}
fn admit(generation: u64, seconds: i64) -> Command {
    Command::AdmitOccurrence {
        generation,
        descriptor: descriptor(generation),
        occurrence: occurrence(seconds),
    }
}
fn start(generation: u64, attempt: u64) -> Command {
    Command::ClaimStart {
        generation,
        descriptor: descriptor(generation),
        handle: handle(attempt),
    }
}
fn complete(generation: u64, attempt: u64, completion: Completion) -> Command {
    Command::Complete {
        generation,
        handle: handle(attempt),
        completion,
    }
}
fn recover(generation: u64, attempt: u64, observation: CustodyObservation) -> Command {
    Command::Recover {
        generation,
        handle: handle(attempt),
        observation,
    }
}
fn refusal(state: &mut WorkState, command: Command) -> TransitionError {
    let before = state.clone();
    let error = state.apply(command).unwrap_err();
    assert_eq!(*state, before, "a refused command mutated state");
    error
}

#[test]
fn pr_subjects_are_independent_and_main_advances_do_not_retarget() {
    let mut first = pr();
    let mut second = WorkState::new(key(EventStream::PullRequest { number: 8 })).unwrap();
    first.apply(observe(1)).unwrap();
    second.apply(observe(10)).unwrap();
    let mut moved = descriptor(1);
    moved.base = "d".repeat(40);
    moved.policy_digest = "sha256:new-policy".into();
    assert_eq!(
        first
            .apply(Command::Observe {
                generation: 2,
                descriptor: moved.clone()
            })
            .unwrap()
            .generation,
        Some(1)
    );
    assert_eq!(first.desired().unwrap().admission.descriptor, descriptor(1));
    first
        .apply(Command::Retry {
            generation: 2,
            descriptor: moved.clone(),
        })
        .unwrap();
    assert_eq!(first.desired().unwrap().admission.descriptor, moved);
    assert_eq!(second.desired().unwrap().admission.number, 10);
    assert_ne!(first.key(), second.key());
}

#[test]
fn immutable_generation_and_strict_start_cas() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    assert!(!state.apply(observe(1)).unwrap().changed);
    assert!(matches!(
        refusal(
            &mut state,
            Command::Observe {
                generation: 1,
                descriptor: descriptor(2)
            }
        ),
        TransitionError::ImmutableGeneration { .. }
    ));
    state
        .apply(Command::Prepare {
            generation: 1,
            descriptor: descriptor(1),
        })
        .unwrap();
    state
        .apply(Command::WaitForAdmission {
            generation: 1,
            descriptor: descriptor(1),
        })
        .unwrap();
    assert_eq!(state.desired().unwrap().stage, Stage::WaitingAdmission {});
    state.apply(observe(2)).unwrap();
    assert_eq!(state.generations().len(), 1);
    assert_eq!(state.generations()[0].admission.number, 2);
    refusal(&mut state, start(1, 1));
    refusal(
        &mut state,
        Command::ClaimStart {
            generation: 2,
            descriptor: descriptor(3),
            handle: handle(1),
        },
    );
    state.apply(start(2, 1)).unwrap();
    assert!(!state.apply(start(2, 1)).unwrap().changed);
    let mut other = handle(1);
    other.invocation_id = "e".repeat(32);
    refusal(
        &mut state,
        Command::ClaimStart {
            generation: 2,
            descriptor: descriptor(2),
            handle: other,
        },
    );
    state.apply(observe(3)).unwrap();
    assert_eq!(state.generations().len(), 2);
    assert!(matches!(
        refusal(&mut state, start(3, 2)),
        TransitionError::AlreadyRunning { .. }
    ));
    state.apply(complete(2, 1, Completion::Completed)).unwrap();
    state.apply(start(3, 2)).unwrap();
    assert_eq!(state.running().unwrap().admission.number, 3);
    refusal(&mut state, observe(1));
}

#[test]
fn every_close_reason_cancels_unstarted_but_preserves_running_custody() {
    for reason in [
        CancellationReason::Closed,
        CancellationReason::Merged,
        CancellationReason::DeEnrolled,
        CancellationReason::HeadDeleted,
    ] {
        for stage in 0..3 {
            let mut state = pr();
            state.apply(observe(1)).unwrap();
            state.apply(start(1, 1)).unwrap();
            state.apply(observe(2)).unwrap();
            if stage > 0 {
                state
                    .apply(Command::Prepare {
                        generation: 2,
                        descriptor: descriptor(2),
                    })
                    .unwrap();
            }
            if stage > 1 {
                state
                    .apply(Command::WaitForAdmission {
                        generation: 2,
                        descriptor: descriptor(2),
                    })
                    .unwrap();
            }
            state.apply(Command::Close { reason }).unwrap();
            assert_eq!(state.running().unwrap().admission.number, 1);
            assert!(state.desired().is_none());
            assert_eq!(state.generations().len(), 1);
            refusal(&mut state, start(2, 2));
            refusal(&mut state, observe(3));
            state.apply(complete(1, 1, Completion::Failed)).unwrap();
            assert!(state.generations().is_empty());
            state.apply(Command::Reopen {}).unwrap();
            state
                .apply(Command::Observe {
                    generation: 3,
                    descriptor: descriptor(2),
                })
                .unwrap();
            assert_eq!(state.desired().unwrap().admission.number, 3);
            state.validate().unwrap();
        }
    }
}

#[test]
fn exact_recovery_requeues_with_incremented_attempt_without_history() {
    let h = handle(1);
    for observation in [
        CustodyObservation::Terminal { handle: h.clone() },
        CustodyObservation::Gone {
            host: h.host.clone(),
            boot_id: h.boot_id.clone(),
            unit: h.unit.clone(),
        },
        CustodyObservation::Rebooted {
            host: h.host.clone(),
            boot_id: "11111111-2222-3333-4444-555555555555".into(),
        },
    ] {
        let mut state = pr();
        state.apply(observe(1)).unwrap();
        state.apply(start(1, 1)).unwrap();
        assert!(
            !state
                .apply(recover(
                    1,
                    1,
                    CustodyObservation::Live { handle: h.clone() }
                ))
                .unwrap()
                .changed
        );
        state.apply(recover(1, 1, observation.clone())).unwrap();
        assert_eq!(state.desired().unwrap().stage, Stage::Pending {});
        assert!(state.desired().unwrap().attempt.is_none());
        refusal(&mut state, start(1, 1));
        state.apply(start(1, 2)).unwrap();
        refusal(&mut state, recover(1, 1, observation));
        assert_eq!(
            state.desired().unwrap().attempt.as_ref().unwrap().handle,
            handle(2)
        );
        refusal(&mut state, complete(1, 1, Completion::Completed));
        state.validate().unwrap();
    }
}

#[test]
fn unknown_and_mismatched_custody_never_changes_state() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    state.apply(start(1, 1)).unwrap();
    let h = handle(1);
    let mut other = h.clone();
    other.host = "other.example".into();
    for observation in [
        CustodyObservation::Unknown {},
        CustodyObservation::Live {
            handle: other.clone(),
        },
        CustodyObservation::Terminal { handle: other },
        CustodyObservation::Gone {
            host: h.host.clone(),
            boot_id: h.boot_id.clone(),
            unit: "other.service".into(),
        },
        CustodyObservation::Gone {
            host: h.host.clone(),
            boot_id: "11111111-2222-3333-4444-555555555555".into(),
            unit: h.unit.clone(),
        },
        CustodyObservation::Rebooted {
            host: "other.example".into(),
            boot_id: "11111111-2222-3333-4444-555555555555".into(),
        },
        CustodyObservation::Rebooted {
            host: h.host.clone(),
            boot_id: h.boot_id.clone(),
        },
    ] {
        refusal(&mut state, recover(1, 1, observation));
    }
    state.apply(complete(1, 1, Completion::NotRun)).unwrap();
    refusal(&mut state, complete(1, 1, Completion::NotRun));
    refusal(
        &mut state,
        recover(1, 1, CustodyObservation::Live { handle: h }),
    );
}

#[test]
fn recovery_of_old_or_closed_work_never_replaces_new_pending_work() {
    for closed in [false, true] {
        let mut state = pr();
        state.apply(observe(1)).unwrap();
        state.apply(start(1, 1)).unwrap();
        state.apply(observe(2)).unwrap();
        if closed {
            state
                .apply(Command::Close {
                    reason: CancellationReason::Closed,
                })
                .unwrap();
        }
        state
            .apply(recover(
                1,
                1,
                CustodyObservation::Terminal { handle: handle(1) },
            ))
            .unwrap();
        assert!(state.running().is_none());
        assert_eq!(state.generations().len(), usize::from(!closed));
        if closed {
            assert!(state.desired().is_none());
        } else {
            assert_eq!(state.desired().unwrap().admission.number, 2);
            assert_eq!(state.desired().unwrap().stage, Stage::Pending {});
        }
        refusal(&mut state, complete(1, 1, Completion::Completed));
    }
}

#[test]
fn schedule_watermark_coalescing_replay_and_retry() {
    let mut state = scheduled();
    state.apply(admit(1, 100)).unwrap();
    refusal(&mut state, admit(1, 100));
    refusal(
        &mut state,
        Command::AdmitOccurrence {
            generation: 9,
            descriptor: descriptor(1),
            occurrence: occurrence(100),
        },
    );
    refusal(&mut state, admit(2, 100));
    state.apply(admit(2, 200)).unwrap();
    assert_eq!(state.generations().len(), 1);
    state.apply(start(2, 1)).unwrap();
    state
        .apply(Command::AdmitOccurrence {
            generation: 3,
            descriptor: descriptor(2),
            occurrence: occurrence(300),
        })
        .unwrap();
    assert_eq!(state.generations().len(), 2);
    assert_eq!(state.running().unwrap().admission.number, 2);
    assert_eq!(state.desired().unwrap().admission.number, 3);
    state.apply(complete(2, 1, Completion::Failed)).unwrap();
    let watermark = state.last_occurrence().unwrap().clone();
    state
        .apply(Command::Retry {
            generation: 4,
            descriptor: descriptor(4),
        })
        .unwrap();
    assert_eq!(
        state.desired().unwrap().admission.occurrence,
        Some(occurrence(300))
    );
    assert_eq!(state.last_occurrence(), Some(&watermark));
    state.apply(start(4, 2)).unwrap();
    state.apply(complete(4, 2, Completion::Completed)).unwrap();
    assert!(state.generations().is_empty());
    assert!(state.desired().is_none());
    assert_eq!(state.latest().unwrap().number, 4);
    state
        .apply(Command::Retry {
            generation: 5,
            descriptor: descriptor(5),
        })
        .unwrap();
    assert_eq!(
        state.desired().unwrap().admission.occurrence,
        Some(occurrence(300))
    );
    for seconds in [100, 200, 299, 300] {
        refusal(&mut state, admit(6, seconds));
    }
    refusal(
        &mut state,
        Command::AdmitOccurrence {
            generation: 6,
            descriptor: descriptor(6),
            occurrence: Occurrence {
                name: "other".into(),
                unix_seconds_utc: 400,
            },
        },
    );
    refusal(&mut state, admit(6, -1));
    refusal(&mut state, observe(6));
    state.validate().unwrap();
}

fn assert_bounded(state: &WorkState, baseline: usize) {
    assert!(state.generations().len() <= 2);
    assert!(
        state
            .generations()
            .iter()
            .filter(|row| row.attempt.is_some())
            .count()
            <= 1
    );
    let bytes = serde_json::to_vec(state).unwrap();
    // Fixed-size descriptors and handles: allow two live rows and growing decimal
    // counters, but not accumulated closed attempts or terminal generations.
    assert!(
        bytes.len() <= baseline + 2048,
        "unbounded ledger: {} bytes",
        bytes.len()
    );
    let restored: WorkState = serde_json::from_slice(&bytes).unwrap();
    restored.validate().unwrap();
    assert_eq!(&restored, state);
    assert_eq!(restored.next_attempt(), state.next_attempt());
}

#[test]
fn ten_thousand_pushes_and_completions_keep_live_state_bounded() {
    let mut state = WorkState::new(key(EventStream::Push {
        reference: "refs/heads/main".into(),
    }))
    .unwrap();
    let baseline = serde_json::to_vec(&state).unwrap().len();
    for generation in 1..=10_000 {
        state.apply(observe(generation)).unwrap();
        assert_eq!(state.latest().unwrap().number, generation);
        assert_eq!(state.generations().len(), 1);
        assert_eq!(state.next_attempt().unwrap(), generation);
        state.apply(start(generation, generation)).unwrap();
        assert_bounded(&state, baseline);
        state
            .apply(complete(generation, generation, Completion::Completed))
            .unwrap();
        assert!(state.generations().is_empty());
        assert!(state.desired().is_none());
        assert_eq!(state.next_attempt().unwrap(), generation + 1);
        assert_bounded(&state, baseline);
    }
    refusal(&mut state, observe(1));
    refusal(&mut state, start(1, 10_001));
    refusal(&mut state, complete(1, 1, Completion::Completed));
    let before = state.clone();
    let moved = descriptor(10_000);
    assert!(
        !state
            .apply(Command::Observe {
                generation: 10_001,
                descriptor: moved
            })
            .unwrap()
            .changed
    );
    assert_eq!(state, before);
    state
        .apply(Command::Retry {
            generation: 10_001,
            descriptor: descriptor(10_000),
        })
        .unwrap();
    assert_eq!(state.desired().unwrap().admission.number, 10_001);
}

#[test]
fn ten_thousand_occurrences_complete_without_replay_or_history_growth() {
    let mut state = scheduled();
    let baseline = serde_json::to_vec(&state).unwrap().len();
    for generation in 1..=10_000 {
        let seconds = i64::try_from(generation).unwrap() * 60;
        state.apply(admit(generation, seconds)).unwrap();
        assert_eq!(state.generations().len(), 1);
        assert_eq!(state.last_occurrence().unwrap().generation, generation);
        assert_eq!(
            state.last_occurrence().unwrap().occurrence,
            occurrence(seconds)
        );
        state.apply(start(generation, generation)).unwrap();
        assert_bounded(&state, baseline);
        state
            .apply(complete(generation, generation, Completion::Completed))
            .unwrap();
        assert!(state.generations().is_empty());
        assert_eq!(state.next_attempt().unwrap(), generation + 1);
        refusal(&mut state, admit(generation, seconds));
        refusal(&mut state, admit(generation + 1, seconds - 1));
        assert_bounded(&state, baseline);
    }
    refusal(&mut state, admit(10_001, 60));
    state.apply(admit(10_001, 600_060)).unwrap();
    assert_eq!(state.desired().unwrap().admission.number, 10_001);
}

#[test]
fn ten_thousand_recoveries_keep_only_active_custody_and_persist_counter() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    let baseline = serde_json::to_vec(&state).unwrap().len();
    for attempt in 1..=10_000 {
        assert_eq!(state.next_attempt().unwrap(), attempt);
        state.apply(start(1, attempt)).unwrap();
        assert_bounded(&state, baseline);
        let h = handle(attempt);
        let observation = match attempt % 3 {
            0 => CustodyObservation::Terminal { handle: h },
            1 => CustodyObservation::Gone {
                host: h.host,
                boot_id: h.boot_id,
                unit: h.unit,
            },
            _ => CustodyObservation::Rebooted {
                host: h.host,
                boot_id: "11111111-2222-3333-4444-555555555555".into(),
            },
        };
        state.apply(recover(1, attempt, observation)).unwrap();
        assert_eq!(state.generations().len(), 1);
        assert!(state.desired().unwrap().attempt.is_none());
        assert_eq!(state.desired().unwrap().stage, Stage::Pending {});
        assert_eq!(state.next_attempt().unwrap(), attempt + 1);
        assert_bounded(&state, baseline);
        // Actually continue from decoded state, not just a serialization check.
        state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    }
    state.apply(start(1, 10_001)).unwrap();
    refusal(
        &mut state,
        recover(1, 1, CustodyObservation::Terminal { handle: handle(1) }),
    );
    assert_eq!(
        state.running().unwrap().attempt.as_ref().unwrap().handle,
        handle(10_001)
    );
}

#[test]
fn ten_thousand_pending_supersessions_preserve_running_custody() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    state.apply(start(1, 1)).unwrap();
    let baseline = serde_json::to_vec(&state).unwrap().len();
    for generation in 2..=10_001 {
        state.apply(observe(generation)).unwrap();
        assert_eq!(state.generations().len(), 2);
        assert_eq!(state.running().unwrap().admission.number, 1);
        assert_eq!(state.desired().unwrap().admission.number, generation);
        assert_eq!(state.next_attempt().unwrap(), 2);
        assert_bounded(&state, baseline);
    }
    state.apply(complete(1, 1, Completion::Completed)).unwrap();
    state.apply(start(10_001, 2)).unwrap();
}

#[test]
fn malformed_unknown_and_incompatible_state_is_rejected() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    state.apply(start(1, 1)).unwrap();
    let original = serde_json::to_value(&state).unwrap();
    for (pointer, replacement) in [
        ("/version", serde_json::json!(999)),
        ("/key/repository_id", serde_json::json!(0)),
        (
            "/generations/0/admission/descriptor/head",
            serde_json::json!("abcdef"),
        ),
        (
            "/generations/0/attempt/handle/attempt",
            serde_json::json!(9),
        ),
        (
            "/generations/0/stage",
            serde_json::json!({"kind":"pending"}),
        ),
        ("/attempt_counter", serde_json::json!(0)),
    ] {
        let mut value = original.clone();
        *value.pointer_mut(pointer).unwrap() = replacement;
        let mut decoded: WorkState = serde_json::from_value(value).unwrap();
        assert!(decoded.validate().is_err(), "{pointer}");
        refusal(&mut decoded, Command::Reopen {});
    }
    let mut closed = original.clone();
    *closed.pointer_mut("/open").unwrap() = serde_json::json!(false);
    assert!(
        serde_json::from_value::<WorkState>(closed.clone())
            .unwrap()
            .validate()
            .is_err()
    );
    *closed.pointer_mut("/coalescing").unwrap() = serde_json::json!(false);
    serde_json::from_value::<WorkState>(closed)
        .unwrap()
        .validate()
        .unwrap();
    let mut unknown = original;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("authority".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<WorkState>(unknown).is_err());
    assert!(WorkState::new(key(EventStream::PullRequest { number: 0 })).is_err());
    for value in ["a".repeat(39), "A".repeat(40), "g".repeat(40)] {
        let mut bad = descriptor(1);
        bad.base = value;
        refusal(
            &mut state,
            Command::Observe {
                generation: 2,
                descriptor: bad,
            },
        );
    }
}

#[test]
fn attempt_counter_overflow_refuses_without_mutation() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    let mut value = serde_json::to_value(&state).unwrap();
    *value.pointer_mut("/attempt_counter").unwrap() = serde_json::json!(u64::MAX);
    let mut exhausted: WorkState = serde_json::from_value(value).unwrap();
    assert!(exhausted.next_attempt().is_err());
    refusal(&mut exhausted, start(1, u64::MAX));
}

// The independent oracle keeps ALL ticket statuses and occurrence timestamps.
// Projecting its unbounded history onto live tickets tests pruning without
// copying the production representation's bounded rows or watermark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Pending,
    Preparing,
    Waiting,
    Running,
    Retired,
}
#[derive(Clone, Debug)]
struct Oracle {
    scheduled: bool,
    open: bool,
    jobs: Vec<Status>,
    times: Vec<i64>,
    heads: Vec<u64>,
    owner: Option<(usize, u64)>,
    attempts: u64,
}
impl Oracle {
    fn new(scheduled: bool) -> Self {
        Self {
            scheduled,
            open: true,
            jobs: Vec::new(),
            times: Vec::new(),
            heads: Vec::new(),
            owner: None,
            attempts: 0,
        }
    }
    fn step(&mut self, event: usize) -> bool {
        let last = self.jobs.len().checked_sub(1);
        match event {
            0 | 18 => {
                if !self.open || (event == 18 && (!self.scheduled || last.is_none())) {
                    return false;
                }
                self.heads.push(if event == 18 {
                    *self.heads.last().unwrap()
                } else {
                    u64::try_from(self.jobs.len()).unwrap() + 1
                });
                for status in &mut self.jobs {
                    if matches!(
                        status,
                        Status::Pending | Status::Preparing | Status::Waiting
                    ) {
                        *status = Status::Retired;
                    }
                }
                self.jobs.push(Status::Pending);
                if self.scheduled {
                    self.times
                        .push(i64::try_from(self.jobs.len()).unwrap() * 100);
                }
            }
            1..=3 => {
                let Some(i) = last else { return false };
                if !self.open {
                    return false;
                }
                let status = self.jobs[i];
                match event {
                    1 if matches!(status, Status::Pending | Status::Preparing) => {
                        self.jobs[i] = Status::Preparing;
                    }
                    2 if matches!(
                        status,
                        Status::Pending | Status::Preparing | Status::Waiting
                    ) =>
                    {
                        self.jobs[i] = Status::Waiting;
                    }
                    3 if self.owner.is_none()
                        && matches!(
                            status,
                            Status::Pending | Status::Preparing | Status::Waiting
                        ) =>
                    {
                        self.attempts += 1;
                        self.owner = Some((i, self.attempts));
                        self.jobs[i] = Status::Running;
                    }
                    _ => return false,
                }
            }
            4 => {
                self.open = false;
                for status in &mut self.jobs {
                    if *status != Status::Running {
                        *status = Status::Retired;
                    }
                }
            }
            5 => self.open = true,
            6 | 7 | 15 | 16 => {
                let Some((i, _)) = self.owner.take() else {
                    return false;
                };
                self.jobs[i] = if event != 6 && self.open && Some(i) == last {
                    Status::Pending
                } else {
                    Status::Retired
                };
            }
            17 => return self.owner.is_some(),
            // Replayed/older admissions and mismatched/unknown custody refuse.
            _ => return false,
        }
        true
    }
    fn command(&self, event: usize) -> Command {
        let generation = u64::try_from(self.jobs.len()).unwrap();
        let (owned, attempt) = self
            .owner
            .map_or((0, 1), |(i, a)| (u64::try_from(i).unwrap() + 1, a));
        let h = handle(attempt);
        match event {
            0 if self.scheduled => {
                admit(generation + 1, i64::try_from(generation + 1).unwrap() * 100)
            }
            0 => observe(generation + 1),
            1 => Command::Prepare {
                generation,
                descriptor: descriptor(self.heads.last().copied().unwrap_or(0)),
            },
            2 => Command::WaitForAdmission {
                generation,
                descriptor: descriptor(self.heads.last().copied().unwrap_or(0)),
            },
            3 => Command::ClaimStart {
                generation,
                descriptor: descriptor(self.heads.last().copied().unwrap_or(0)),
                handle: handle(self.attempts + 1),
            },
            4 => Command::Close {
                reason: CancellationReason::Closed,
            },
            5 => Command::Reopen {},
            6 => complete(owned, attempt, Completion::Completed),
            8 if self.scheduled => admit(generation, self.times.last().copied().unwrap_or(100)),
            9 if self.scheduled => admit(
                if self.times.is_empty() {
                    0
                } else {
                    generation + 1
                },
                self.times.last().copied().unwrap_or(100) - 1,
            ),
            18 if self.scheduled && !self.heads.is_empty() => Command::AdmitOccurrence {
                generation: generation + 1,
                descriptor: descriptor(*self.heads.last().unwrap()),
                occurrence: occurrence(i64::try_from(generation + 1).unwrap() * 100),
            },
            8 | 9 | 18 => observe(0),
            _ => {
                let mut other = h.clone();
                other.invocation_id = "e".repeat(32);
                let observation = match event {
                    7 => CustodyObservation::Terminal { handle: h },
                    10 => CustodyObservation::Live { handle: other },
                    11 => CustodyObservation::Terminal { handle: other },
                    12 => CustodyObservation::Unknown {},
                    13 => CustodyObservation::Gone {
                        host: h.host,
                        boot_id: h.boot_id,
                        unit: "other.service".into(),
                    },
                    14 => CustodyObservation::Rebooted {
                        host: h.host,
                        boot_id: h.boot_id,
                    },
                    15 => CustodyObservation::Gone {
                        host: h.host,
                        boot_id: h.boot_id,
                        unit: h.unit,
                    },
                    16 => CustodyObservation::Rebooted {
                        host: h.host,
                        boot_id: "11111111-2222-3333-4444-555555555555".into(),
                    },
                    _ => CustodyObservation::Live { handle: h },
                };
                recover(owned, attempt, observation)
            }
        }
    }
    fn compare(&self, state: &WorkState) {
        assert_eq!(state.is_open(), self.open);
        assert_eq!(state.next_attempt().unwrap(), self.attempts + 1);
        let live: Vec<_> = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, status)| **status != Status::Retired)
            .collect();
        assert_eq!(state.generations().len(), live.len());
        for ((i, status), row) in live.into_iter().zip(state.generations()) {
            let number = u64::try_from(i).unwrap() + 1;
            assert_eq!(row.admission.number, number);
            assert_eq!(row.admission.descriptor, descriptor(self.heads[i]));
            assert_eq!(
                row.admission.occurrence,
                self.scheduled
                    .then(|| occurrence(i64::try_from(number).unwrap() * 100))
            );
            let expected = match status {
                Status::Pending => Stage::Pending {},
                Status::Preparing => Stage::Preparing {},
                Status::Waiting => Stage::WaitingAdmission {},
                Status::Running => Stage::Running {},
                Status::Retired => unreachable!(),
            };
            assert_eq!(row.stage, expected);
            assert_eq!(
                row.attempt.as_ref().map(|attempt| attempt.handle.clone()),
                self.owner
                    .filter(|(owner, _)| *owner == i)
                    .map(|(_, attempt)| handle(attempt))
            );
        }
        assert_eq!(
            state.running().map(|row| row.admission.number),
            self.owner.map(|(i, _)| u64::try_from(i).unwrap() + 1)
        );
        assert_eq!(
            state.latest().map(|row| row.number),
            (!self.jobs.is_empty()).then(|| u64::try_from(self.jobs.len()).unwrap())
        );
        assert_eq!(
            state.desired().map(|row| row.admission.number),
            self.jobs
                .last()
                .filter(|status| self.open && **status != Status::Retired)
                .map(|_| u64::try_from(self.jobs.len()).unwrap())
        );
        assert_eq!(
            state
                .last_occurrence()
                .map(|row| row.occurrence.unix_seconds_utc),
            self.times.iter().copied().max()
        );
        assert_eq!(
            state.last_occurrence().map(|row| row.generation),
            self.times
                .last()
                .map(|_| u64::try_from(self.jobs.len()).unwrap())
        );
        state.validate().unwrap();
    }
}
fn explore(state: &WorkState, oracle: &Oracle, depth: usize, transitions: &mut usize) {
    if depth == 0 {
        return;
    }
    for event in 0..19 {
        let mut actual = state.clone();
        let mut expected = oracle.clone();
        let command = oracle.command(event);
        let accepted = expected.step(event);
        let result = actual.apply(command.clone());
        assert_eq!(
            result.is_ok(),
            accepted,
            "oracle disagreement: {oracle:?}, {command:?}, {result:?}"
        );
        if !accepted {
            assert_eq!(actual, *state);
            expected = oracle.clone();
        }
        expected.compare(&actual);
        *transitions += 1;
        explore(&actual, &expected, depth - 1, transitions);
    }
}

#[test]
fn independent_pr_and_schedule_oracle_covers_275120_transitions() {
    let mut transitions = 0;
    explore(&pr(), &Oracle::new(false), 4, &mut transitions);
    explore(&scheduled(), &Oracle::new(true), 4, &mut transitions);
    assert_eq!(transitions, 275_120);
}

#[test]
fn push_order_uses_generation_not_commit_hash_or_timestamp() {
    let mut state = WorkState::new(key(EventStream::Push {
        reference: "refs/heads/main".into(),
    }))
    .unwrap();
    state
        .apply(Command::Observe {
            generation: 10,
            descriptor: descriptor(900),
        })
        .unwrap();
    assert!(
        !state
            .apply(Command::Observe {
                generation: 11,
                descriptor: descriptor(900)
            })
            .unwrap()
            .changed
    );
    refusal(
        &mut state,
        Command::Observe {
            generation: 9,
            descriptor: descriptor(901),
        },
    );
    state
        .apply(Command::Observe {
            generation: 11,
            descriptor: descriptor(1),
        })
        .unwrap();
    assert_eq!(
        state.desired().unwrap().admission.descriptor.head,
        descriptor(1).head
    );
    assert_eq!(state.generations().len(), 1);
    assert_eq!(state.generations()[0].admission.number, 11);
}

#[test]
fn pruned_retry_and_old_occurrence_replays_refuse() {
    let mut state = scheduled();
    state.apply(admit(1, 100)).unwrap();
    let retry = Command::Retry {
        generation: 2,
        descriptor: descriptor(2),
    };
    state.apply(retry.clone()).unwrap();
    state.apply(admit(3, 200)).unwrap();
    refusal(&mut state, retry);
    refusal(&mut state, admit(1, 100));
    assert_eq!(state.generations().len(), 1);
    assert_eq!(state.desired().unwrap().admission.number, 3);
}

fn strict<T: serde::de::DeserializeOwned + serde::Serialize>(value: &T) {
    let mut encoded = serde_json::to_value(value).unwrap();
    assert!(serde_json::from_value::<T>(encoded.clone()).is_ok());
    encoded
        .as_object_mut()
        .unwrap()
        .insert("unknown".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<T>(encoded).is_err());
}

#[test]
fn every_tagged_shape_rejects_unknown_fields() {
    for stream in [
        EventStream::PullRequest { number: 7 },
        EventStream::Push {
            reference: "refs/heads/main".into(),
        },
        EventStream::Schedule {
            name: "weekly".into(),
        },
    ] {
        strict(&stream);
    }
    for command in [
        observe(1),
        Command::Retry {
            generation: 2,
            descriptor: descriptor(2),
        },
        admit(1, 100),
        Command::Reopen {},
        Command::Close {
            reason: CancellationReason::Closed,
        },
        Command::Prepare {
            generation: 1,
            descriptor: descriptor(1),
        },
        Command::WaitForAdmission {
            generation: 1,
            descriptor: descriptor(1),
        },
        start(1, 1),
        complete(1, 1, Completion::Completed),
        recover(1, 1, CustodyObservation::Unknown {}),
    ] {
        strict(&command);
    }
    for stage in [
        Stage::Pending {},
        Stage::Preparing {},
        Stage::WaitingAdmission {},
        Stage::Running {},
    ] {
        strict(&stage);
    }
    let h = handle(1);
    for observation in [
        CustodyObservation::Live { handle: h.clone() },
        CustodyObservation::Terminal { handle: h.clone() },
        CustodyObservation::Gone {
            host: h.host.clone(),
            boot_id: h.boot_id.clone(),
            unit: h.unit.clone(),
        },
        CustodyObservation::Rebooted {
            host: h.host,
            boot_id: h.boot_id,
        },
        CustodyObservation::Unknown {},
    ] {
        strict(&observation);
    }
    let mut state = scheduled();
    state.apply(admit(1, 100)).unwrap();
    state.apply(start(1, 1)).unwrap();
    strict(&state);
    strict(state.key());
    strict(state.latest().unwrap());
    strict(state.last_occurrence().unwrap());
    let row = state.running().unwrap();
    strict(row);
    strict(&row.admission.descriptor);
    strict(row.admission.occurrence.as_ref().unwrap());
    strict(row.attempt.as_ref().unwrap());
    strict(&row.attempt.as_ref().unwrap().handle);
    for error in [
        TransitionError::InvalidField {
            field: "head".into(),
        },
        TransitionError::IncompatibleVersion { version: 999 },
        TransitionError::CorruptState {
            invariant: "binding".into(),
        },
        TransitionError::Closed {},
        TransitionError::StaleGeneration {
            requested: 1,
            current: Some(2),
        },
        TransitionError::ImmutableGeneration { generation: 1 },
        TransitionError::OccurrenceRetarget { generation: 1 },
        TransitionError::OccurrenceReplay { generation: 1 },
        TransitionError::InvalidStage { generation: 1 },
        TransitionError::AlreadyRunning { generation: 1 },
        TransitionError::CustodyMismatch {},
        TransitionError::UnknownCustody {},
        TransitionError::AttemptSequence { expected: 2 },
    ] {
        strict(&error);
    }
}
