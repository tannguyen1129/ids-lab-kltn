PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS experiment_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL UNIQUE,

    scenario TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    pcap_file TEXT,
    pcap_size_bytes INTEGER,
    packet_count INTEGER,

    expected_binary INTEGER,
    expected_label TEXT,
    expected_threshold TEXT,
    expected_playbook TEXT,
    note TEXT,
    affected_asset TEXT,

    predicted_binary TEXT,
    predicted_label TEXT,
    binary_confidence REAL,
    multiclass_confidence REAL,

    threshold_level TEXT,
    decision TEXT,
    playbook_id TEXT,
    action_result TEXT,

    processing_stage TEXT DEFAULT 'uploaded',
    progress_pct REAL DEFAULT 0,
    output_paths TEXT,
    error_message TEXT,

    t_capture_start TEXT,
    t_attack_start TEXT,
    t_attack_end TEXT,
    t_capture_stop TEXT,
    t_scp_end TEXT,
    t_worker_pickup TEXT,
    t_feature_done TEXT,
    t_inference_done TEXT,
    t_review_done TEXT,
    t_respond_done TEXT,

    detection_latency_sec REAL,
    review_latency_sec REAL,
    respond_latency_sec REAL,
    end_to_end_latency_sec REAL,

    review_status TEXT,
    respond_status TEXT,
    run_status TEXT DEFAULT 'uploaded',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_experiment_runs_run_id ON experiment_runs(run_id);
CREATE INDEX IF NOT EXISTS idx_experiment_runs_status ON experiment_runs(run_status);
CREATE INDEX IF NOT EXISTS idx_experiment_runs_stage ON experiment_runs(processing_stage);
CREATE INDEX IF NOT EXISTS idx_experiment_runs_threshold ON experiment_runs(threshold_level);
CREATE INDEX IF NOT EXISTS idx_experiment_runs_created ON experiment_runs(created_at DESC);
