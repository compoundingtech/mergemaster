use mergemaster_executor::model::{
    AttemptHandle, CancellationReason, Closure, Command, Completion, CustodyObservation,
    EventStream, MAX_ATTEMPTS, MAX_GENERATIONS, MAX_OCCURRENCES, Occurrence, Stage, TerminalReason,
    TransitionError, WorkDescriptor, WorkKey, WorkState,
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
fn observe(generation: u64) -> Command {
    Command::Observe {
        generation,
        descriptor: descriptor(generation),
    }
}
fn start(generation: u64, attempt: u64) -> Command {
    Command::ClaimStart {
        generation,
        descriptor: descriptor(generation),
        handle: handle(attempt),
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
    assert_eq!(first.desired().unwrap().descriptor, descriptor(1));
    first
        .apply(Command::Retry {
            generation: 2,
            descriptor: moved.clone(),
        })
        .unwrap();
    assert_eq!(first.desired().unwrap().descriptor, moved);
    assert_eq!(second.desired().unwrap().number, 10);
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
    assert_eq!(
        state.generations()[0].stage,
        Stage::Terminal {
            reason: TerminalReason::Superseded {}
        }
    );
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
    assert!(matches!(
        refusal(&mut state, start(3, 2)),
        TransitionError::AlreadyRunning { .. }
    ));
    state
        .apply(Command::Complete {
            generation: 2,
            handle: handle(1),
            completion: Completion::Completed,
        })
        .unwrap();
    state.apply(start(3, 2)).unwrap();
    assert_eq!(state.running().unwrap().number, 3);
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
            assert_eq!(state.running().unwrap().number, 1);
            assert_eq!(
                state.desired().unwrap().stage,
                Stage::Terminal {
                    reason: TerminalReason::Closed { reason }
                }
            );
            refusal(&mut state, start(2, 2));
            refusal(&mut state, observe(3));
            state
                .apply(Command::Complete {
                    generation: 1,
                    handle: handle(1),
                    completion: Completion::Failed,
                })
                .unwrap();
            state.apply(Command::Reopen {}).unwrap();
            state
                .apply(Command::Observe {
                    generation: 3,
                    descriptor: descriptor(2),
                })
                .unwrap();
            assert_eq!(state.desired().unwrap().number, 3);
            state.validate().unwrap();
        }
    }
}

#[test]
fn exact_recovery_requeues_with_incremented_attempt_and_retains_closures() {
    let h = handle(1);
    let observations = [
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
    ];
    for observation in observations {
        let mut state = pr();
        state.apply(observe(1)).unwrap();
        state.apply(start(1, 1)).unwrap();
        let live = Command::Recover {
            generation: 1,
            handle: h.clone(),
            observation: CustodyObservation::Live { handle: h.clone() },
        };
        assert!(!state.apply(live).unwrap().changed);
        let close = Command::Recover {
            generation: 1,
            handle: h.clone(),
            observation: observation.clone(),
        };
        state.apply(close.clone()).unwrap();
        assert_eq!(state.desired().unwrap().stage, Stage::Pending {});
        assert!(!state.apply(close.clone()).unwrap().changed);
        refusal(&mut state, start(1, 1));
        state.apply(start(1, 2)).unwrap();
        assert!(!state.apply(close).unwrap().changed);
        assert_eq!(
            state.desired().unwrap().attempts[0].closure,
            Some(Closure::Recovery { observation })
        );
        assert_eq!(state.desired().unwrap().attempts[1].closure, None);
        refusal(
            &mut state,
            Command::Complete {
                generation: 1,
                handle: h.clone(),
                completion: Completion::Completed,
            },
        );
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
        CustodyObservation::Rebooted {
            host: "other.example".into(),
            boot_id: "11111111-2222-3333-4444-555555555555".into(),
        },
        CustodyObservation::Rebooted {
            host: h.host.clone(),
            boot_id: h.boot_id.clone(),
        },
    ] {
        refusal(
            &mut state,
            Command::Recover {
                generation: 1,
                handle: h.clone(),
                observation,
            },
        );
    }
    let complete = Command::Complete {
        generation: 1,
        handle: h.clone(),
        completion: Completion::NotRun,
    };
    state.apply(complete.clone()).unwrap();
    assert!(!state.apply(complete).unwrap().changed);
    refusal(
        &mut state,
        Command::Recover {
            generation: 1,
            handle: h.clone(),
            observation: CustodyObservation::Live { handle: h },
        },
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
            .apply(Command::Recover {
                generation: 1,
                handle: handle(1),
                observation: CustodyObservation::Terminal { handle: handle(1) },
            })
            .unwrap();
        assert_eq!(
            state.generations()[0].stage,
            Stage::Terminal {
                reason: TerminalReason::NotRun {}
            }
        );
        assert_eq!(state.desired().unwrap().number, 2);
        assert_eq!(
            state.desired().unwrap().stage,
            if closed {
                Stage::Terminal {
                    reason: TerminalReason::Closed {
                        reason: CancellationReason::Closed,
                    },
                }
            } else {
                Stage::Pending {}
            }
        );
    }
}

fn scheduled() -> WorkState {
    WorkState::new(key(EventStream::Schedule {
        name: "weekly".into(),
    }))
    .unwrap()
}
fn occurrence(seconds: i64) -> Occurrence {
    Occurrence {
        name: "weekly".into(),
        unix_seconds_utc: seconds,
    }
}
fn admit(generation: u64, seconds: i64) -> Command {
    Command::AdmitOccurrence {
        generation,
        descriptor: descriptor(generation),
        occurrence: occurrence(seconds),
    }
}
#[test]
fn schedule_atomic_dedupe_retarget_coalescing_and_retry() {
    let mut state = scheduled();
    state.apply(admit(1, 100)).unwrap();
    let duplicate = Command::AdmitOccurrence {
        generation: 9,
        descriptor: descriptor(1),
        occurrence: occurrence(100),
    };
    assert_eq!(state.apply(duplicate).unwrap().generation, Some(1));
    assert!(matches!(
        refusal(&mut state, admit(2, 100)),
        TransitionError::OccurrenceRetarget { .. }
    ));
    state.apply(admit(2, 200)).unwrap();
    assert_eq!(
        state.generations()[0].stage,
        Stage::Terminal {
            reason: TerminalReason::Superseded {}
        }
    );
    state.apply(start(2, 1)).unwrap();
    state
        .apply(Command::Recover {
            generation: 2,
            handle: handle(1),
            observation: CustodyObservation::Terminal { handle: handle(1) },
        })
        .unwrap();
    state.apply(start(2, 2)).unwrap();
    state
        .apply(Command::Complete {
            generation: 2,
            handle: handle(2),
            completion: Completion::Failed,
        })
        .unwrap();
    state
        .apply(Command::Retry {
            generation: 3,
            descriptor: descriptor(3),
        })
        .unwrap();
    assert_eq!(state.desired().unwrap().occurrence, Some(occurrence(200)));
    assert_eq!(state.occurrences().len(), 2);
    state.apply(start(3, 3)).unwrap();
    refusal(
        &mut state,
        Command::AdmitOccurrence {
            generation: 4,
            descriptor: descriptor(4),
            occurrence: Occurrence {
                name: "other".into(),
                unix_seconds_utc: 300,
            },
        },
    );
    refusal(&mut state, admit(4, -1));
    refusal(&mut state, observe(4));
    state.validate().unwrap();
}

#[test]
fn visible_capacity_refusals_preserve_all_audit_records() {
    let mut state = scheduled();
    assert_eq!(MAX_GENERATIONS, MAX_OCCURRENCES);
    for n in 1..=u64::try_from(MAX_OCCURRENCES).unwrap() {
        state.apply(admit(n, i64::try_from(n).unwrap())).unwrap();
    }
    assert!(matches!(
        refusal(&mut state, admit(129, 129)),
        TransitionError::Capacity { .. }
    ));
    assert_eq!(state.occurrences().len(), MAX_OCCURRENCES);
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    for attempt in 1..=u64::try_from(MAX_ATTEMPTS).unwrap() {
        state.apply(start(1, attempt)).unwrap();
        state
            .apply(Command::Recover {
                generation: 1,
                handle: handle(attempt),
                observation: CustodyObservation::Terminal {
                    handle: handle(attempt),
                },
            })
            .unwrap();
    }
    assert!(matches!(
        refusal(&mut state, start(1, 257)),
        TransitionError::Capacity { .. }
    ));
}

#[test]
fn malformed_unknown_and_incompatible_state_is_rejected() {
    let mut state = pr();
    state.apply(observe(1)).unwrap();
    state.apply(start(1, 1)).unwrap();
    let original = serde_json::to_value(&state).unwrap();
    for (pointer, value) in [
        ("/version", serde_json::json!(999)),
        ("/key/repository_id", serde_json::json!(0)),
        (
            "/generations/0/descriptor/head",
            serde_json::json!("abcdef"),
        ),
        (
            "/generations/0/attempts/0/handle/attempt",
            serde_json::json!(9),
        ),
        (
            "/generations/0/stage",
            serde_json::json!({"kind":"pending"}),
        ),
        ("/open", serde_json::json!(false)),
    ] {
        let mut value_before = original.clone();
        *value_before.pointer_mut(pointer).unwrap() = value;
        // A closed key may legitimately retain its running attempt.
        if pointer == "/open" {
            serde_json::from_value::<WorkState>(value_before)
                .unwrap()
                .validate()
                .unwrap();
            continue;
        }
        let mut decoded: WorkState = serde_json::from_value(value_before).unwrap();
        assert!(decoded.validate().is_err());
        refusal(&mut decoded, Command::Reopen {});
    }
    let mut unknown = original;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("authority".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<WorkState>(unknown).is_err());
    assert!(serde_json::from_str::<Command>(r#"{"kind":"reopen","unknown":1}"#).is_err());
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

// Independent small-state oracle: no production transition helpers or persistence
// are used to decide acceptance. Enumerate every sequence of four operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Pending,
    Preparing,
    Waiting,
    Running,
    Done,
    Superseded,
    Closed,
}
#[derive(Clone, Debug)]
struct Oracle {
    open: bool,
    jobs: Vec<Status>,
    running: Option<usize>,
    attempts: u64,
}
impl Oracle {
    fn new() -> Self {
        Self {
            open: true,
            jobs: Vec::new(),
            running: None,
            attempts: 0,
        }
    }
    fn step(&mut self, event: usize) -> bool {
        let last = self.jobs.len().checked_sub(1);
        match event {
            0 => {
                if !self.open {
                    return false;
                }
                if let Some(i) = last {
                    if matches!(
                        self.jobs[i],
                        Status::Pending | Status::Preparing | Status::Waiting
                    ) {
                        self.jobs[i] = Status::Superseded;
                    }
                }
                self.jobs.push(Status::Pending);
            }
            1 | 2 => {
                let Some(i) = last else {
                    return false;
                };
                if !self.open {
                    return false;
                }
                let target = if event == 1 {
                    Status::Preparing
                } else {
                    Status::Waiting
                };
                if self.jobs[i] != target
                    && !matches!(self.jobs[i], Status::Pending | Status::Preparing)
                {
                    return false;
                }
                self.jobs[i] = target;
            }
            3 => {
                let Some(i) = last else {
                    return false;
                };
                if !self.open
                    || self.running.is_some()
                    || !matches!(
                        self.jobs[i],
                        Status::Pending | Status::Preparing | Status::Waiting
                    )
                {
                    return false;
                }
                self.jobs[i] = Status::Running;
                self.running = Some(i);
                self.attempts += 1;
            }
            4 => {
                self.open = false;
                for status in &mut self.jobs {
                    if matches!(
                        status,
                        Status::Pending | Status::Preparing | Status::Waiting
                    ) {
                        *status = Status::Closed;
                    }
                }
            }
            5 => self.open = true,
            6 | 7 => {
                let Some(i) = self.running.take() else {
                    return false;
                };
                self.jobs[i] = if event == 7 && self.open && Some(i) == last {
                    Status::Pending
                } else {
                    Status::Done
                };
            }
            _ => return false,
        }
        true
    }
    fn command(&self, event: usize) -> Command {
        let generation = u64::try_from(self.jobs.len()).unwrap();
        match event {
            0 => observe(generation + 1),
            1 => Command::Prepare {
                generation,
                descriptor: descriptor(generation),
            },
            2 => Command::WaitForAdmission {
                generation,
                descriptor: descriptor(generation),
            },
            3 => start(generation, self.attempts + 1),
            4 => Command::Close {
                reason: CancellationReason::Closed,
            },
            5 => Command::Reopen {},
            6 => Command::Complete {
                generation: self.running.map_or(0, |i| u64::try_from(i).unwrap() + 1),
                handle: handle(self.attempts.max(1)),
                completion: Completion::Completed,
            },
            _ => Command::Recover {
                generation: self.running.map_or(0, |i| u64::try_from(i).unwrap() + 1),
                handle: handle(self.attempts.max(1)),
                observation: CustodyObservation::Terminal {
                    handle: handle(self.attempts.max(1)),
                },
            },
        }
    }
    fn compare(&self, state: &WorkState) {
        assert_eq!(self.open, state.is_open());
        assert_eq!(self.jobs.len(), state.generations().len());
        assert_eq!(self.attempts + 1, state.next_attempt().unwrap());
        for (expected, generation) in self.jobs.iter().zip(state.generations()) {
            let actual = match &generation.stage {
                Stage::Pending {} => Status::Pending,
                Stage::Preparing {} => Status::Preparing,
                Stage::WaitingAdmission {} => Status::Waiting,
                Stage::Running {} => Status::Running,
                Stage::Terminal {
                    reason: TerminalReason::Superseded {},
                } => Status::Superseded,
                Stage::Terminal {
                    reason: TerminalReason::Closed { .. },
                } => Status::Closed,
                Stage::Terminal { .. } => Status::Done,
            };
            assert_eq!(*expected, actual);
        }
        state.validate().unwrap();
    }
}
fn explore(state: &WorkState, oracle: &Oracle, depth: usize, transitions: &mut usize) {
    if depth == 0 {
        return;
    }
    for event in 0..8 {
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
fn independent_bounded_oracle_exceeds_1554_transitions() {
    let mut transitions = 0;
    explore(&pr(), &Oracle::new(), 4, &mut transitions);
    assert_eq!(transitions, 4680);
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
    assert_eq!(state.desired().unwrap().descriptor.head, descriptor(1).head);
    assert_eq!(
        state.generations()[0].stage,
        Stage::Terminal {
            reason: TerminalReason::Superseded {}
        }
    );
}

#[test]
fn schedule_retry_replay_remains_idempotent_after_later_occurrences() {
    let mut state = scheduled();
    state.apply(admit(1, 100)).unwrap();
    let retry = Command::Retry {
        generation: 2,
        descriptor: descriptor(2),
    };
    state.apply(retry.clone()).unwrap();
    state.apply(admit(3, 200)).unwrap();
    let before = state.clone();
    assert!(!state.apply(retry).unwrap().changed);
    assert_eq!(state, before);
    assert_eq!(state.generations()[1].occurrence, Some(occurrence(100)));
}

#[test]
fn generation_capacity_does_not_silently_evict_terminal_history() {
    let mut state = pr();
    for n in 1..=u64::try_from(MAX_GENERATIONS).unwrap() {
        state.apply(observe(n)).unwrap();
    }
    assert_eq!(
        refusal(&mut state, observe(129)),
        TransitionError::Capacity {
            resource: "generations".into(),
            limit: MAX_GENERATIONS
        }
    );
    assert_eq!(state.generations().len(), MAX_GENERATIONS);
    assert!(!state.apply(observe(1)).unwrap().changed);
}

#[test]
fn every_empty_tagged_variant_rejects_unknown_fields() {
    fn strict<T: serde::de::DeserializeOwned>(kind: &str) {
        let mut value = serde_json::json!({"kind": kind});
        assert!(serde_json::from_value::<T>(value.clone()).is_ok());
        value
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<T>(value).is_err());
    }
    strict::<Command>("reopen");
    for kind in ["pending", "preparing", "waiting_admission", "running"] {
        strict::<Stage>(kind);
    }
    for kind in ["superseded", "not_run"] {
        strict::<TerminalReason>(kind);
    }
    strict::<CustodyObservation>("unknown");
    for kind in ["closed", "custody_mismatch", "unknown_custody"] {
        strict::<TransitionError>(kind);
    }
}
