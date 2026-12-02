use ascension_watchdog::{
    ComponentObservation, ComponentState, DesiredMode, ReconcileAction, SupervisorPolicy,
    WatchdogConfig,
};

fn running_observation() -> ComponentObservation {
    ComponentObservation {
        component_id: "gateway".to_owned(),
        state: ComponentState::Running,
        observed_at_ms: 1_000,
        heartbeat_age_ms: Some(0),
        progress_age_ms: None,
        consecutive_misses: 0,
        restart_attempts: 0,
    }
}

#[test]
fn running_health_respects_heartbeat_and_miss_boundaries() {
    use ComponentState::{Running, Suspect};
    use ReconcileAction::{MarkSuspect, Noop};

    let policy = SupervisorPolicy::from_config(&WatchdogConfig {
        probe_interval_ms: 2_000,
        suspect_threshold: 3,
        ..WatchdogConfig::default()
    });
    for (heartbeat_age_ms, progress_age_ms, consecutive_misses, action, state) in [
        (Some(0), None, 0, Noop, Running),
        (Some(6_000), Some(120_000), 2, Noop, Running),
        (None, Some(0), 0, MarkSuspect, Suspect),
        (Some(6_001), None, 0, MarkSuspect, Suspect),
        (Some(u64::MAX), Some(u64::MAX), 0, MarkSuspect, Suspect),
        (Some(0), None, 3, MarkSuspect, Suspect),
    ] {
        let observation = ComponentObservation {
            heartbeat_age_ms,
            progress_age_ms,
            consecutive_misses,
            ..running_observation()
        };
        let result = policy.decide(DesiredMode::Running, true, &observation, 1_000, 0, None);
        assert_eq!(
            (result.action, result.resulting_state),
            (action, state),
            "heartbeat age {heartbeat_age_ms:?}, misses {consecutive_misses}"
        );
    }
}

#[test]
fn stop_and_quarantine_precede_a_fresh_heartbeat() {
    let policy = SupervisorPolicy::from_config(&WatchdogConfig::default());
    let stopped = policy.decide(
        DesiredMode::Stopped,
        true,
        &running_observation(),
        1_000,
        0,
        None,
    );
    assert_eq!(stopped.action, ReconcileAction::Stop);
    assert_eq!(stopped.resulting_state, ComponentState::Stopped);

    let observation = ComponentObservation {
        state: ComponentState::Quarantined,
        ..running_observation()
    };
    let quarantined = policy.decide(DesiredMode::Running, true, &observation, 1_000, 0, None);
    assert_eq!(quarantined.action, ReconcileAction::Quarantine);
    assert_eq!(quarantined.resulting_state, ComponentState::Quarantined);
}

#[cfg(target_os = "linux")]
#[test]
fn real_reconciler_retains_suspect_child_without_claiming_progress()
-> Result<(), Box<dyn std::error::Error>> {
    use ascension_watchdog::{ComponentConfig, Store, Supervisor};
    let directory = tempfile::tempdir()?;
    let config = WatchdogConfig {
        database: directory.path().join("state.sqlite"),
        desired_mode: DesiredMode::Running,
        allow_synthetic_children: true,
        components: vec![ComponentConfig {
            id: "synthetic".to_owned(),
            executable: "/bin/sleep".into(),
            args: vec!["30".to_owned()],
            cwd: None,
            environment: std::collections::BTreeMap::new(),
            executable_sha256: None,
            restart: true,
        }],
        ..WatchdogConfig::default()
    };
    let mut supervisor = Supervisor::initialize(config.clone())?;
    assert_eq!(supervisor.reconcile_once(1_000)?.started, ["synthetic"]);
    let pid = supervisor
        .child_identity("synthetic")
        .ok_or("missing exact child")?
        .pid;
    for now in [1_001, 1_002] {
        let report = supervisor.reconcile_once(now)?;
        assert!(report.started.is_empty());
        assert_eq!(report.decisions[0].resulting_state, ComponentState::Suspect);
        assert_eq!(
            supervisor
                .child_identity("synthetic")
                .ok_or("owned child was discarded")?
                .pid,
            pid,
        );
        let record = Store::open_read_only(&config.database, &config)?
            .component("synthetic")?
            .ok_or("missing component")?;
        assert_eq!(record.state, ComponentState::Suspect);
    }
    Ok(())
}
