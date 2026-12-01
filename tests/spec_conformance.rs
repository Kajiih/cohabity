//! Black-box v1.0 contract conformance and adversarial test suite for the `cohabity` CLI.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;

use serde_json::{Value as JsonValue, json};

use self::support::{
    BACKUP_SUFFIX, CMD_APPLY, CMD_CHECK, CMD_RESET, CMD_STATUS, FLAG_ALL, FLAG_DRY_RUN,
    FLAG_FORMAT, FORMAT_JSON, FileIdentity, Harness, NIX_PREFIX, REASON_PARSE_ERROR, dir_mode,
    file_identity, has_temp_prefix, overwrite_desired, read_json, run_parallel_applies,
    set_past_mtime, setup_ab_pair, write_manifest_at,
};

#[test]
fn cuj1_cold_creation_sets_exact_mode_and_skips_optional_missing() {
    let harness = Harness::new();
    let app_desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    let opt_desired = harness.write_desired("opt.json", "{\"enabled\":true}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [
            {
                "relPath": ".config/app.json",
                "stateKey": "app",
                "mode": "0600",
                "createIfMissing": true,
                "desiredSourcePath": app_desired,
            },
            {
                "relPath": ".config/opt.json",
                "stateKey": "opt",
                "mode": "0600",
                "createIfMissing": false,
                "desiredSourcePath": opt_desired,
            }
        ]
    }));

    let outcome = harness.run(&[CMD_APPLY]);

    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        file_identity(&harness.home_path(".config/app.json")).mode,
        0o600
    );
    assert_eq!(dir_mode(&harness.home_path(".config")), 0o700);
    assert!(!harness.home_path(".config/opt.json").exists());
}

#[test]
fn cuj1_repeat_apply_preserves_inode_and_mtime_zero_write() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": ".config/app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let target = harness.home_path(".config/app.json");
    let before = set_past_mtime(&target);

    let repeat = harness.run(&[CMD_APPLY]);
    let after = file_identity(&target);

    assert_eq!(repeat.exit_code, 0);
    assert_eq!(after.ino, before.ino);
    assert_eq!(after.mtime, before.mtime);
}

#[test]
fn cuj2_partial_subtree_halts_on_guarded_drift_and_hides_siblings() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "karabiner.json",
        "{\"userSettings\":{\"theme\":\"nord\"},\"profiles\":[{\"name\":\"Default\"}]}\n",
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": ".config/karabiner.json",
            "stateKey": "karabiner",
            "guardedPaths": ["/userSettings", "/profiles"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        ".config/karabiner.json",
        concat!(
            "{\n",
            "  \"auth\": { \"token\": \"secret-sibling\" },\n",
            "  \"userSettings\": { \"theme\": \"dark\" },\n",
            "  \"profiles\": [{ \"name\": \"Old\" }]\n",
            "}\n"
        ),
    );

    let outcome = harness.run(&[CMD_APPLY]);
    let live: JsonValue = read_json(&harness.home_path(".config/karabiner.json"));

    assert_eq!(outcome.exit_code, 1);
    assert!(outcome.stdout.contains("/userSettings/theme"));
    assert!(!outcome.stdout.contains("secret-sibling"));
    assert_eq!(live["auth"]["token"], "secret-sibling");
}

#[test]
fn cuj2_partial_subtree_and_wildcard_holes_survive_reset_and_update() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "karabiner.json",
        "{\"userSettings\":{\"theme\":\"nord\"},\"profiles\":[{\"name\":\"Default\",\"selected\":false,\"devices\":[]}]}\n",
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": ".config/karabiner.json",
            "stateKey": "karabiner",
            "guardedPaths": ["/userSettings", "/profiles"],
            "runtimePaths": ["/profiles/*/selected", "/profiles/*/devices"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        ".config/karabiner.json",
        "{\"auth\":{\"token\":\"keep-me\"},\"userSettings\":{\"theme\":\"dark\"},\"profiles\":[{\"name\":\"Old\",\"selected\":true,\"devices\":[\"kb-1\"]}]}\n",
    );
    harness.must_run(&[CMD_RESET, ".config/karabiner.json"]);
    overwrite_desired(
        &desired,
        "{\"userSettings\":{\"theme\":\"gruvbox\"},\"profiles\":[{\"name\":\"Work\",\"selected\":false,\"devices\":[]}]}\n",
    );

    let updated = harness.run(&[CMD_APPLY]);
    let live: JsonValue = read_json(&harness.home_path(".config/karabiner.json"));

    assert_eq!(updated.exit_code, 0);
    assert_eq!(live["auth"]["token"], "keep-me");
    assert_eq!(live["profiles"][0]["selected"], true);
    assert_eq!(live["userSettings"]["theme"], "gruvbox");
}

#[test]
fn cuj3_drift_preflight_halt_leaves_other_pending_targets_untouched() {
    let harness = setup_ab_pair(
        "a.json",
        "{\"a\":1}\n",
        "b.json",
        "{\"b\":1}\n",
        Some("custom-mux reset"),
    );
    harness.write_home_file("b.json", "{\"b\":99}\n");

    let check_outcome = harness.run(&[CMD_CHECK]);
    let apply_outcome = harness.run(&[CMD_APPLY]);

    assert_eq!(check_outcome.exit_code, 1);
    assert_eq!(apply_outcome.exit_code, 1);
    assert!(
        check_outcome
            .stdout
            .contains("Run `custom-mux reset b.json`")
    );
    assert!(!harness.home_path("a.json").exists());
}

#[test]
fn cuj3_explicit_reset_writes_0600_backup_and_clean_repeat_leaves_backup_untouched() {
    let harness = Harness::new();
    let desired = harness.write_desired("b.json", "{\"b\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "b.json", "stateKey": "b", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("b.json", "{\"b\":99}\n");
    harness.must_run(&[CMD_RESET, "b.json"]);
    let backup = harness.home_path(&format!("b.json{BACKUP_SUFFIX}"));
    let backup_before = set_past_mtime(&backup);

    let repeat_reset = harness.run(&[CMD_RESET, "b.json"]);
    let backup_after = file_identity(&backup);

    assert_eq!(repeat_reset.exit_code, 0);
    assert_eq!(backup_after.mode, 0o600);
    assert_eq!(fs::read_to_string(&backup).unwrap(), "{\"b\":99}\n");
    assert_eq!(backup_after, backup_before);
}

#[test]
fn cuj4_retire_store_symlink_converges_cleanly_without_backup() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "retireSymlinkPrefixes": [NIX_PREFIX],
        "files": [{ "relPath": ".config/app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    harness.symlink_home_file(".config/app.json", "/nix/store/0000-app/app.json");

    let status_outcome = harness.run(&[CMD_STATUS]);
    let apply_outcome = harness.run(&[CMD_APPLY]);
    let meta = fs::symlink_metadata(harness.home_path(".config/app.json")).unwrap();
    let backup_exists = harness
        .home_path(&format!(".config/app.json{BACKUP_SUFFIX}"))
        .exists();

    assert_eq!(status_outcome.exit_code, 0);
    assert_eq!(apply_outcome.exit_code, 0);
    assert!(meta.file_type().is_file());
    assert!(!backup_exists);
}

#[test]
fn cuj4_status_reports_pending_retire_symlink() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "retireSymlinkPrefixes": [NIX_PREFIX],
        "files": [{ "relPath": ".config/app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    harness.symlink_home_file(".config/app.json", "/nix/store/0000-app/app.json");

    let status_outcome = harness.run(&[CMD_STATUS]);

    assert_eq!(status_outcome.exit_code, 0);
    assert!(status_outcome.stdout.contains("pending (retire-symlink)"));
}

#[test]
fn cuj4_disallowed_dotdot_and_escaping_symlinks_fail_exit_2() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "retireSymlinkPrefixes": [NIX_PREFIX],
        "files": [{ "relPath": "sub/app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));

    harness.symlink_home_file("sub/app.json", "/other/store/app.json");
    let non_matching = harness.run(&[CMD_CHECK]);

    harness.remove_home_entry("sub/app.json");
    harness.symlink_home_file("sub/app.json", "/nix/store/0000-app/../etc/passwd");
    let dotdot_leaf = harness.run(&[CMD_CHECK]);

    let outside = harness.root_path("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("app.json"), "{}\n").unwrap();
    harness.remove_home_entry("sub/app.json");
    fs::remove_dir(harness.home_path("sub")).unwrap();
    symlink(&outside, harness.home_path("sub")).unwrap();
    let escaping_parent = harness.run(&[CMD_CHECK]);

    assert_eq!(non_matching.exit_code, 2);
    assert_eq!(dotdot_leaf.exit_code, 2);
    assert_eq!(escaping_parent.exit_code, 2);
}

#[test]
fn cuj5_state_key_rename_migrates_baseline_without_rewriting_target() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"k\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "app.json", "stateKey": "old_key", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let target = harness.home_path("app.json");
    let before = set_past_mtime(&target);
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "app.json", "stateKey": "new_key", "desiredSourcePath": desired }]
    }));

    let migrated = harness.run(&[CMD_APPLY]);

    assert_eq!(migrated.exit_code, 0);
    assert_eq!(file_identity(&target), before);
    assert!(!harness.state_path("baselines/old_key.json").exists());
    assert!(harness.state_path("baselines/new_key.json").exists());
}

#[test]
fn cuj5_drifted_whole_file_orphan_halts_preflight_leaving_clean_orphan_intact() {
    let harness = setup_ab_pair(
        "clean.json",
        "{\"c\":1}\n",
        "drift.json",
        "{\"d\":1}\n",
        None,
    );
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({ "version": 1, "files": [] }));
    harness.write_home_file("drift.json", "{\"d\":2}\n");

    let halted = harness.run(&[CMD_APPLY]);

    assert_eq!(halted.exit_code, 1);
    assert!(harness.home_path("clean.json").exists());
    assert!(harness.home_path("drift.json").exists());
}

#[test]
fn cuj5_targeted_orphan_reset_backs_up_drift_and_apply_removes_clean_orphan() {
    let harness = setup_ab_pair(
        "clean.json",
        "{\"c\":1}\n",
        "drift.json",
        "{\"d\":1}\n",
        None,
    );
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({ "version": 1, "files": [] }));
    harness.write_home_file("drift.json", "{\"d\":2}\n");
    harness.must_run(&[CMD_RESET, "drift.json"]);

    let apply_clean = harness.run(&[CMD_APPLY]);
    let backup = harness.home_path(&format!("drift.json{BACKUP_SUFFIX}"));
    let clean_backup = harness.home_path(&format!("clean.json{BACKUP_SUFFIX}"));

    assert_eq!(apply_clean.exit_code, 0);
    assert!(!harness.home_path("clean.json").exists());
    assert!(!clean_backup.exists());
    assert_eq!(file_identity(&backup).mode, 0o600);
}

#[test]
fn cuj5_partial_file_orphan_drops_baseline_only_keeping_live_file() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"userSettings\":{\"a\":1}}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/userSettings"],
            "desiredSourcePath": desired
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", "{\"userSettings\":{\"a\":999}}\n");
    harness.write_manifest(&json!({ "version": 1, "files": [] }));

    let outcome = harness.run(&[CMD_APPLY]);

    assert_eq!(outcome.exit_code, 0);
    assert!(harness.home_path("cfg.json").exists());
    assert!(!harness.state_path("baselines/cfg.json").exists());
}

#[test]
fn cuj5_absent_or_symlink_whole_file_orphan_exits_zero_and_drops_baseline() {
    let harness = Harness::new();
    let desired = harness.write_desired("old.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "old.json", "stateKey": "old", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.remove_home_entry("old.json");
    harness.symlink_home_file("old.json", "/nix/store/new-tier1/old.json");
    harness.write_manifest(&json!({ "version": 1, "files": [] }));

    let check_outcome = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let apply_outcome = harness.run(&[CMD_APPLY]);
    let report: JsonValue = serde_json::from_str(&check_outcome.stdout).unwrap();

    assert_eq!(check_outcome.exit_code, 0);
    assert_eq!(apply_outcome.exit_code, 0);
    assert_eq!(report["orphans"][0]["status"], "absent_or_symlink");
    assert!(!harness.state_path("baselines/old.json").exists());
}

#[test]
fn optic_wildcard_ignores_literal_star_object_key() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "star.json",
        concat!(
            "{\"profiles\":[{\"name\":\"default\",\"selected\":false}],",
            "\"literalMap\":{\"*\":{\"selected\":false}}}\n"
        ),
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "star.json",
            "stateKey": "star",
            "guardedPaths": [""],
            "runtimePaths": ["/profiles/*/selected"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        "star.json",
        concat!(
            "{\"profiles\":[{\"name\":\"default\",\"selected\":true}],",
            "\"literalMap\":{\"*\":{\"selected\":true}}}\n"
        ),
    );

    let outcome = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let report: JsonValue = serde_json::from_str(&outcome.stdout).unwrap();

    assert_eq!(outcome.exit_code, 1);
    assert_eq!(report["files"][0]["diffs"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["files"][0]["diffs"][0]["pointer"],
        "/literalMap/*/selected"
    );
}

#[test]
fn optic_domain_narrowing_converges_cleanly() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"a\":1,\"b\":2}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", "{\"a\":1,\"b\":99}\n");
    overwrite_desired(&desired, "{\"a\":3,\"b\":2}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a"], "desiredSourcePath": desired }]
    }));

    let narrowed = harness.run(&[CMD_APPLY]);
    let live: JsonValue = read_json(&harness.home_path("cfg.json"));

    assert_eq!(narrowed.exit_code, 0);
    assert_eq!(live["a"], json!(3));
    assert_eq!(live["b"], json!(99));
}

#[test]
fn optic_domain_widening_halts_when_newly_claimed_key_differs() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"a\":1,\"b\":2}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a"], "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", "{\"a\":1,\"b\":99}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a", "/b"], "desiredSourcePath": desired }]
    }));

    let widened = harness.run(&[CMD_APPLY]);
    let live: JsonValue = read_json(&harness.home_path("cfg.json"));

    assert_eq!(widened.exit_code, 1);
    assert_eq!(live["b"], json!(99));
}

#[test]
fn optic_protojson_aliasing_converges_cleanly_with_zero_writes() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "proto.json",
        "{\"userSettings\":{\"autoCompact\":false},\"siblingKeep\":1}\n",
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "proto.json",
            "stateKey": "proto",
            "aliasMode": "protojson",
            "mode": "0600",
            "guardedPaths": ["/userSettings"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        "proto.json",
        "{\"userSettings\":{\"auto_compact\":false},\"siblingKeep\":999}\n",
    );
    let target = harness.home_path("proto.json");
    fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
    let before = set_past_mtime(&target);

    let clean = harness.run(&[CMD_APPLY]);

    assert_eq!(clean.exit_code, 0);
    assert_eq!(file_identity(&target), before);
}

#[test]
fn optic_protojson_ambiguous_alias_halts_and_resets_preserving_siblings() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "proto.json",
        "{\"userSettings\":{\"autoCompact\":false},\"siblingKeep\":1}\n",
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "proto.json",
            "stateKey": "proto",
            "aliasMode": "protojson",
            "guardedPaths": ["/userSettings"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        "proto.json",
        "{\"userSettings\":{\"autoCompact\":false,\"auto_compact\":true},\"siblingKeep\":999}\n",
    );

    let ambiguous = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    harness.must_run(&[CMD_RESET, "proto.json"]);
    let post_check = harness.run(&[CMD_CHECK]);
    let parsed_ambiguous: JsonValue = serde_json::from_str(&ambiguous.stdout).unwrap();
    let live = read_json(&harness.home_path("proto.json"));

    assert_eq!(ambiguous.exit_code, 1);
    assert_eq!(parsed_ambiguous["files"][0]["reason"], "ambiguous_alias");
    assert_eq!(post_check.exit_code, 0);
    assert_eq!(
        live,
        json!({"userSettings":{"autoCompact":false},"siblingKeep":999})
    );
}

#[test]
fn optic_protojson_ambiguous_alias_reset_writes_0600_backup() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "proto.json",
        "{\"userSettings\":{\"autoCompact\":false},\"siblingKeep\":1}\n",
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "proto.json",
            "stateKey": "proto",
            "aliasMode": "protojson",
            "guardedPaths": ["/userSettings"],
            "desiredSourcePath": desired,
        }]
    }));
    let live_raw =
        "{\"userSettings\":{\"autoCompact\":false,\"auto_compact\":true},\"siblingKeep\":999}\n";
    harness.write_home_file("proto.json", live_raw);

    let reset_outcome = harness.run(&[CMD_RESET, "proto.json"]);
    let backup = harness.home_path(&format!("proto.json{BACKUP_SUFFIX}"));

    assert_eq!(reset_outcome.exit_code, 0);
    assert_eq!(file_identity(&backup).mode, 0o600);
    assert_eq!(fs::read_to_string(&backup).unwrap(), live_raw);
}

#[test]
fn optic_protojson_snake_runtime_seed_converges_without_duplicate_keys() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "runtime_proto.json",
        "{\"userSettings\":{\"autoCompact\":false,\"runtimeOpt\":\"default\"}}\n",
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "runtime_proto.json",
            "stateKey": "runtime_proto",
            "aliasMode": "protojson",
            "guardedPaths": ["/userSettings"],
            "runtimePaths": ["/userSettings/runtimeOpt"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        "runtime_proto.json",
        "{\"userSettings\":{\"auto_compact\":false,\"runtime_opt\":\"keep-live\"}}\n",
    );
    harness.must_run(&[CMD_APPLY]);
    overwrite_desired(
        &desired,
        "{\"userSettings\":{\"autoCompact\":true,\"runtimeOpt\":\"default\"}}\n",
    );

    let updated = harness.run(&[CMD_APPLY]);
    let live = read_json(&harness.home_path("runtime_proto.json"));

    assert_eq!(updated.exit_code, 0);
    assert_eq!(live["userSettings"]["autoCompact"], json!(true));
    assert_eq!(live["userSettings"]["runtimeOpt"], json!("keep-live"));
    assert!(live["userSettings"].get("runtime_opt").is_none());
}

#[test]
fn format_json_strict_rejects_comments_and_nan() {
    let harness = Harness::new();
    let desired = harness.write_desired("strict.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "strict.json", "stateKey": "strict", "format": "json", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("strict.json", "// comment\n{\"a\":1}\n");
    let comment_outcome = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);

    overwrite_desired(&desired, "{\"a\":NaN}\n");
    let nan_desired = harness.run(&[CMD_CHECK]);
    let report: JsonValue = serde_json::from_str(&comment_outcome.stdout).unwrap();

    assert_eq!(comment_outcome.exit_code, 1);
    assert_eq!(nan_desired.exit_code, 2);
    assert_eq!(report["files"][0]["reason"], "parse_error");
}

#[test]
fn format_jsonc_accepts_comments_and_trailing_commas_rejects_malformed() {
    let harness = Harness::new();
    let desired = harness.write_desired("settings.jsonc", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "settings.jsonc", "stateKey": "jsonc", "format": "jsonc", "desiredSourcePath": desired }]
    }));
    harness.write_home_file(
        "settings.jsonc",
        "\u{FEFF}// header\n{ \"a\": 1, /* inline */ }\n",
    );
    let clean = harness.run(&[CMD_APPLY]);
    harness.write_home_file("settings.jsonc", "{\"a\":[1,,2]}");
    let empty_slot = harness.run(&[CMD_CHECK]);
    harness.write_home_file("settings.jsonc", "{ unquoted: 1 }");
    let unquoted = harness.run(&[CMD_CHECK]);
    harness.write_home_file("settings.jsonc", "{\"a\":1} /* unclosed");
    let unclosed = harness.run(&[CMD_CHECK]);

    assert_eq!(clean.exit_code, 0);
    assert_eq!(empty_slot.exit_code, 1);
    assert_eq!(unquoted.exit_code, 1);
    assert_eq!(unclosed.exit_code, 1);
}

#[test]
fn format_toml_preserves_native_temporals_across_reset() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "app.toml",
        concat!("created = 2026-11-30\n", "label = \"2026-11-30\"\n"),
    );
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "app.toml", "stateKey": "toml", "format": "toml", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file(
        "app.toml",
        concat!("created = \"2026-11-30\"\n", "label = \"2026-11-30\"\n"),
    );

    let drift_check = harness.run(&[CMD_CHECK]);
    let reset_outcome = harness.run(&[CMD_RESET, "app.toml"]);
    let restored = fs::read_to_string(harness.home_path("app.toml")).unwrap();

    assert_eq!(drift_check.exit_code, 1);
    assert_eq!(reset_outcome.exit_code, 0);
    assert!(restored.contains("created = 2026-11-30"));
    assert!(restored.contains("label = \"2026-11-30\""));
}

#[test]
fn format_toml_rejects_null_desired_values_exit_2() {
    let harness = Harness::new();
    let json_desired = harness.write_desired("bad.json", "{\"k\":null}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "bad.toml", "stateKey": "bad", "format": "toml", "desiredSourcePath": json_desired }]
    }));

    let null_desired = harness.run(&[CMD_CHECK]);

    assert_eq!(null_desired.exit_code, 2);
}

#[test]
fn format_yaml_1_2_preserves_yes_on_strings_and_rejects_hazards() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.yaml", concat!("answer: \"yes\"\n", "flag: true\n"));
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "app.yaml", "stateKey": "yaml", "format": "yaml", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("app.yaml", concat!("answer: yes\n", "flag: true\n"));
    let clean_yes = harness.run(&[CMD_CHECK]);
    harness.write_home_file("app.yaml", "1: numeric-key\n");
    let non_string_key = harness.run(&[CMD_CHECK]);
    harness.write_home_file("app.yaml", concat!("a: 1\n", "a: 2\n"));
    let dup_key = harness.run(&[CMD_CHECK]);
    overwrite_desired(&desired, concat!("a: 1\n", "a: 2\n"));
    let bad_desired = harness.run(&[CMD_CHECK]);

    assert_eq!(clean_yes.exit_code, 0);
    assert_eq!(non_string_key.exit_code, 1);
    assert_eq!(dup_key.exit_code, 1);
    assert_eq!(bad_desired.exit_code, 2);
}

#[test]
fn format_strict_json_parse_error_omits_secret_token() {
    let harness = Harness::new();
    let secret = "jsonStrictSecretNeverEcho321";
    let desired = harness.write_desired("strict.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "strict.json", "stateKey": "strict", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("strict.json", &format!("{{ unquotedKey: \"{secret}\" }}"));

    let check_json = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let report: JsonValue = serde_json::from_str(&check_json.stdout).unwrap();

    assert_eq!(check_json.exit_code, 1);
    assert_eq!(report["files"][0]["reason"], REASON_PARSE_ERROR);
    assert!(!check_json.contains_text(secret));
}

#[test]
fn format_jsonc_and_yaml_emit_parse_error_envelopes_without_secret_echo() {
    let harness = Harness::new();
    let secret = "parseSecretTokenNeverEcho987";
    let desired_jsonc = harness.write_desired("p.jsonc", "{\"a\":1}\n");
    let desired_yaml = harness.write_desired("p.yaml", "k: 1\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [
            { "relPath": "p.jsonc", "stateKey": "pj", "format": "jsonc", "desiredSourcePath": desired_jsonc },
            { "relPath": "p.yaml", "stateKey": "py", "format": "yaml", "desiredSourcePath": desired_yaml }
        ]
    }));
    harness.write_home_file("p.jsonc", &format!("{{ unquoted: \"{secret}\" }}"));
    harness.write_home_file("p.yaml", &format!("!secret \"{secret}\""));

    let check_json = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let report: JsonValue = serde_json::from_str(&check_json.stdout).unwrap();

    assert_eq!(check_json.exit_code, 1);
    assert_eq!(report["files"][0]["reason"], REASON_PARSE_ERROR);
    assert_eq!(report["files"][1]["reason"], REASON_PARSE_ERROR);
    assert!(!check_json.contains_text(secret));
}

#[test]
fn format_yaml_rejects_alias_bomb_without_secret_echo() {
    let harness = Harness::new();
    let secret = "yamlBombSecretTokenNeverEcho777";
    let desired_yaml = harness.write_desired("bomb.yaml", "k: 1\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [
            { "relPath": "bomb.yaml", "stateKey": "bomb", "format": "yaml", "desiredSourcePath": desired_yaml }
        ]
    }));
    let alias_bomb = format!(
        concat!(
            "seed: &a [\"{secret}\", \"x\"]\n",
            "l1: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n",
            "l2: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n",
            "l3: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n",
            "l4: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n",
            "l5: [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n"
        ),
        secret = secret
    );
    harness.write_home_file("bomb.yaml", &alias_bomb);
    let live_bomb = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let live_report: JsonValue = serde_json::from_str(&live_bomb.stdout).unwrap();

    overwrite_desired(&desired_yaml, &alias_bomb);
    let desired_bomb = harness.run(&[CMD_CHECK]);

    assert_eq!(live_bomb.exit_code, 1);
    assert_eq!(live_report["files"][0]["reason"], REASON_PARSE_ERROR);
    assert!(!live_bomb.contains_text(secret));
    assert_eq!(desired_bomb.exit_code, 2);
}

#[test]
fn format_toml_checks_zero_byte_target_and_emits_parse_error_without_secret_echo() {
    let harness = Harness::new();
    let secret = "tomlParseSecretNeverEcho654";
    let desired_toml = harness.write_desired("p.toml", "k = 1\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [
            { "relPath": "p.toml", "stateKey": "pt", "format": "toml", "desiredSourcePath": desired_toml }
        ]
    }));
    harness.write_home_file("p.toml", "");
    let empty_check = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    harness.write_home_file("p.toml", &format!("k = \"{secret}\" [broken"));
    let malformed_check = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let malformed_report: JsonValue = serde_json::from_str(&malformed_check.stdout).unwrap();

    assert_eq!(empty_check.exit_code, 1);
    assert_eq!(malformed_check.exit_code, 1);
    assert_eq!(malformed_report["files"][0]["reason"], REASON_PARSE_ERROR);
    assert!(!malformed_check.contains_text(secret));
}

#[test]
fn security_symlinked_state_dir_and_state_dir_target_overlap_rejected() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));

    let real_state = harness.root_path("real_state");
    fs::create_dir(&real_state).unwrap();
    let symlink_state = harness.home_path("linked_state");
    symlink(&real_state, &symlink_state).unwrap();
    let symlink_state_outcome = harness.run_with_state_dir(&symlink_state, &[CMD_APPLY]);

    harness.write_manifest(&json!({
        "version": 1,
        "stateDir": ".local/state/cohabity",
        "files": [{ "relPath": ".local/state/cohabity/baselines/app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    let overlap_outcome = harness.run_without_default_state(&[CMD_CHECK]);

    assert_eq!(symlink_state_outcome.exit_code, 2);
    assert_eq!(overlap_outcome.exit_code, 2);
}

#[test]
fn security_fifo_target_rejected_nonblocking_exit_2() {
    let harness = Harness::new();
    let desired = harness.write_desired("pipe.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "pipe.json", "stateKey": "pipe", "desiredSourcePath": desired }]
    }));
    let fifo = harness.home_path("pipe.json");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();

    let outcome = harness.run(&[CMD_CHECK]);

    assert!(status.success());
    assert_eq!(outcome.exit_code, 2);
}

#[test]
fn security_parent_dir_modes_create_private_or_shared_and_preserve_existing() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{}\n");
    let pre_parent = harness.home_path("pre");
    fs::create_dir(&pre_parent).unwrap();
    fs::set_permissions(&pre_parent, Permissions::from_mode(0o751)).unwrap();
    harness.write_manifest(&json!({
        "version": 1,
        "files": [
            { "relPath": "pre/priv/a.json", "stateKey": "a", "mode": "0600", "desiredSourcePath": desired },
            { "relPath": "shared/b.json", "stateKey": "b", "mode": "0644", "desiredSourcePath": desired }
        ]
    }));

    let outcome = harness.run(&[CMD_APPLY]);

    assert_eq!(outcome.exit_code, 0);
    assert_eq!(dir_mode(&pre_parent), 0o751);
    assert_eq!(dir_mode(&harness.home_path("pre/priv")), 0o700);
    assert_eq!(dir_mode(&harness.home_path("shared")), 0o755);
}

#[test]
fn security_read_only_and_zero_file_modes_rejected_exit_2() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "ro.json", "stateKey": "ro", "mode": "0400", "desiredSourcePath": desired }]
    }));
    let read_only_mode = harness.run(&[CMD_CHECK]);

    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "zero.json", "stateKey": "z", "mode": "0000", "desiredSourcePath": desired }]
    }));
    let zero_mode = harness.run(&[CMD_CHECK]);

    assert_eq!(read_only_mode.exit_code, 2);
    assert_eq!(zero_mode.exit_code, 2);
}

#[test]
fn security_read_only_commands_and_invalid_reset_create_zero_state_files() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    let fresh_state = harness.home_path(".local/state/cohabity");

    let status_exit = harness
        .run_with_state_dir(&fresh_state, &[CMD_STATUS])
        .exit_code;
    let apply_dry_exit = harness
        .run_with_state_dir(&fresh_state, &[CMD_APPLY, FLAG_DRY_RUN])
        .exit_code;
    let reset_dry_exit = harness
        .run_with_state_dir(&fresh_state, &[CMD_RESET, FLAG_DRY_RUN, FLAG_ALL])
        .exit_code;

    assert_eq!(status_exit, 0);
    assert_eq!(apply_dry_exit, 0);
    assert_eq!(reset_dry_exit, 0);
    assert!(!harness.home_path(".local").exists());
}

#[test]
fn security_zero_state_check_and_invalid_targeted_reset_create_zero_state_files() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    let fresh_state = harness.home_path(".local/state/cohabity");

    let check_exit = harness
        .run_with_state_dir(&fresh_state, &[CMD_CHECK])
        .exit_code;
    let bad_reset_exit = harness
        .run_with_state_dir(&fresh_state, &[CMD_RESET, "unknown.json"])
        .exit_code;

    assert_eq!(check_exit, 0);
    assert_eq!(bad_reset_exit, 2);
    assert!(!harness.home_path(".local").exists());
}

#[test]
fn security_state_dir_precedence_and_relative_manifest_state_dir_resolves_under_home() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"k\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    let xdg_state = harness.root_path("xdg_state");

    let default_run =
        harness.run_without_manifest_or_state(&[], &[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON]);
    let xdg_run = harness.run_without_manifest_or_state(
        &[("XDG_STATE_HOME", xdg_state.to_str().unwrap())],
        &[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON],
    );
    harness.write_manifest(&json!({
        "version": 1,
        "stateDir": ".drift_state",
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    let rel_manifest_run = harness.run_without_manifest_or_state(
        &[("XDG_STATE_HOME", xdg_state.to_str().unwrap())],
        &[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON],
    );
    let cli_override = harness.run_with_state_dir(
        &harness.root_path("cli_state"),
        &[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON],
    );

    let default_json: JsonValue = serde_json::from_str(&default_run.stdout).unwrap();
    let xdg_json: JsonValue = serde_json::from_str(&xdg_run.stdout).unwrap();
    let rel_json: JsonValue = serde_json::from_str(&rel_manifest_run.stdout).unwrap();
    let cli_json: JsonValue = serde_json::from_str(&cli_override.stdout).unwrap();

    assert_eq!(
        default_json["state_dir"],
        json!(harness.home_path(".local/state/cohabity").to_str().unwrap())
    );
    assert_eq!(
        xdg_json["state_dir"],
        json!(xdg_state.join("cohabity").to_str().unwrap())
    );
    assert_eq!(
        rel_json["state_dir"],
        json!(harness.home_path(".drift_state").to_str().unwrap())
    );
    assert_eq!(
        cli_json["state_dir"],
        json!(harness.root_path("cli_state").to_str().unwrap())
    );
}

#[test]
fn security_relative_state_dir_cli_flag_resolves_under_home_and_rejects_escape() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"k\":1}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "desiredSourcePath": desired }]
    }));

    let relative_ok = harness.run_with_state_dir(
        Path::new("custom/state"),
        &[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON],
    );
    let escaping = harness.run_with_state_dir(Path::new("../escape"), &[CMD_APPLY]);
    let report: JsonValue = serde_json::from_str(&relative_ok.stdout).unwrap();

    assert_eq!(relative_ok.exit_code, 0);
    assert_eq!(
        report["state_dir"],
        json!(harness.home_path("custom/state").to_str().unwrap())
    );
    assert!(
        harness
            .home_path("custom/state/baselines/cfg.json")
            .exists()
    );
    assert_eq!(escaping.exit_code, 2);
}

#[test]
fn security_zero_byte_active_target_and_zero_byte_orphan_produce_zero_byte_0600_backups() {
    let harness = setup_ab_pair("a.json", "{\"a\":1}\n", "b.json", "{\"b\":1}\n", None);
    let desired_a = harness.desired_path("a.json");
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired_a }]
    }));
    harness.write_home_file("a.json", "");
    harness.write_home_file("b.json", "");
    harness.must_run(&[CMD_RESET, FLAG_ALL]);

    let a_backup = harness.home_path(&format!("a.json{BACKUP_SUFFIX}"));
    let b_backup = harness.home_path(&format!("b.json{BACKUP_SUFFIX}"));

    assert_eq!(fs::read(&a_backup).unwrap(), Vec::<u8>::new());
    assert_eq!(fs::read(&b_backup).unwrap(), Vec::<u8>::new());
    assert_eq!(file_identity(&a_backup).mode, 0o600);
    assert_eq!(file_identity(&b_backup).mode, 0o600);
}

#[test]
fn security_zero_secret_leakage_across_plain_json_and_baselines() {
    let harness = Harness::new();
    let secret = "top-secret-oauth-token-never-leak";
    let desired = harness.write_desired("agent.json", "{\"userSettings\":{\"theme\":\"dark\"}}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{
            "relPath": "agent.json",
            "stateKey": "agent",
            "guardedPaths": ["/userSettings"],
            "runtimePaths": ["/userSettings/localSecret"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file(
        "agent.json",
        &format!("{{\"auth\":{{\"token\":\"{secret}\"}},\"userSettings\":{{\"theme\":\"broken\",\"localSecret\":\"{secret}\"}}}}\n"),
    );

    let plain_drift = harness.run(&[CMD_CHECK]);
    let json_drift = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let baseline_text = fs::read_to_string(harness.state_path("baselines/agent.json")).unwrap();

    assert_eq!(plain_drift.exit_code, 1);
    assert!(!plain_drift.contains_text(secret));
    assert!(!json_drift.contains_text(secret));
    assert!(!baseline_text.contains(secret));
}

#[test]
fn security_manifest_discovery_uses_home_and_xdg_config_fallbacks() {
    let harness = Harness::new();
    let desired = harness.write_desired("xdg.json", "{\"from\":\"xdg\"}\n");
    let home_manifest = harness.home_path(".config/cohabity/manifest.json");
    let xdg_manifest = harness.root_path("xdg_config/cohabity/manifest.json");
    write_manifest_at(&home_manifest, "from_home.json", &desired);
    write_manifest_at(&xdg_manifest, "from_xdg.json", &desired);

    let xdg_config_dir = harness.root_path("xdg_config");
    let xdg_config_arg = xdg_config_dir.to_str().unwrap();
    let home_run = harness.run_custom_env(&BTreeMap::new(), &[CMD_APPLY]);
    fs::remove_dir_all(harness.root_path("state")).unwrap();
    let xdg_run = harness.run_custom_env(
        &BTreeMap::from([("XDG_CONFIG_HOME", xdg_config_arg)]),
        &[CMD_APPLY],
    );

    assert_eq!(home_run.exit_code, 0);
    assert_eq!(xdg_run.exit_code, 0);
    assert!(harness.home_path("from_home.json").exists());
    assert!(harness.home_path("from_xdg.json").exists());
}

#[test]
fn security_manifest_discovery_prefers_cli_over_env_and_fails_when_absent() {
    let harness = Harness::new();
    let desired = harness.write_desired("xdg.json", "{\"from\":\"xdg\"}\n");
    let xdg_manifest = harness.root_path("xdg_config/cohabity/manifest.json");
    let env_manifest = harness.root_path("env_manifest.json");
    let cli_manifest = harness.root_path("cli_manifest.json");
    write_manifest_at(&xdg_manifest, "from_xdg.json", &desired);
    write_manifest_at(&env_manifest, "from_env.json", &desired);
    write_manifest_at(&cli_manifest, "from_cli.json", &desired);

    let xdg_config_dir = harness.root_path("xdg_config");
    let xdg_config_arg = xdg_config_dir.to_str().unwrap();
    let env_manifest_arg = env_manifest.to_str().unwrap();
    let env_run = harness.run_custom_env(
        &BTreeMap::from([
            ("XDG_CONFIG_HOME", xdg_config_arg),
            ("COHABITY_MANIFEST", env_manifest_arg),
        ]),
        &[CMD_APPLY],
    );
    fs::remove_dir_all(harness.root_path("state")).unwrap();
    let cli_run = harness.run_custom_env(
        &BTreeMap::from([("COHABITY_MANIFEST", env_manifest_arg)]),
        &["--manifest", cli_manifest.to_str().unwrap(), CMD_APPLY],
    );
    let missing_manifest = harness.run_custom_env(&BTreeMap::new(), &[CMD_CHECK]);

    assert!(env_run.stdout.contains("from_env.json: created"));
    assert!(cli_run.stdout.contains("from_cli.json: created"));
    assert!(!harness.home_path("from_xdg.json").exists());
    assert_eq!(missing_manifest.exit_code, 2);
}

#[test]
fn concurrency_racing_mutating_runs_serialize_cleanly() {
    let harness = Harness::new();
    let desired = harness.write_desired("race.json", "{\"count\":42}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "race.json", "stateKey": "race", "desiredSourcePath": desired }]
    }));

    let results = run_parallel_applies(&harness, 4);
    let live: JsonValue = read_json(&harness.home_path("race.json"));

    assert_eq!(results, vec![0, 0, 0, 0]);
    assert_eq!(live, json!({ "count": 42 }));
    assert!(!has_temp_prefix(&harness.home_dir()));
    assert!(!has_temp_prefix(&harness.state_path("baselines")));
}

#[test]
fn collision_physical_symlink_targets_rejected_exit_2() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", "{\"a\":1}\n");
    let desired_b = harness.write_desired("b.json", "{\"b\":2}\n");
    fs::create_dir(harness.home_path("real")).unwrap();
    symlink("real", harness.home_path("alias")).unwrap();
    harness.write_manifest(&json!({
        "version": 1,
        "files": [
            { "relPath": "real/a.json", "stateKey": "a", "desiredSourcePath": desired_a },
            { "relPath": "alias/a.json", "stateKey": "alias_a", "desiredSourcePath": desired_b }
        ]
    }));

    let outcome = harness.run(&[CMD_CHECK]);

    assert_eq!(outcome.exit_code, 2);
    assert!(outcome.stderr.contains("colliding"));
}

#[test]
fn targeted_reset_ignores_unselected_drift_and_halts_on_unselected_invalid_desired() {
    let harness = setup_ab_pair(
        "real/a.json",
        "{\"a\":1}\n",
        "real/b.json",
        "{\"b\":1}\n",
        None,
    );
    let desired_b = harness.desired_path("b.json");
    harness.write_home_file("real/a.json", "{\"a\":9}\n");
    harness.write_home_file("real/b.json", "{\"b\":9}\n");

    let isolated_reset = harness.run(&[CMD_RESET, "~/real/a.json"]);
    overwrite_desired(&desired_b, "{invalid");
    let fatal_unselected = harness.run(&[CMD_RESET, "real/a.json"]);

    assert_eq!(isolated_reset.exit_code, 0);
    assert_eq!(fatal_unselected.exit_code, 2);
    assert_eq!(
        read_json(&harness.home_path("real/a.json")),
        json!({ "a": 1 })
    );
    assert_eq!(
        read_json(&harness.home_path("real/b.json")),
        json!({ "b": 9 })
    );
}

#[test]
fn json_envelope_v1_and_status_chmod_without_rewrite() {
    let harness = Harness::new();
    let desired = harness.write_desired("chmod.json", "{\"mode\":\"check\"}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "chmod.json", "stateKey": "chmod", "mode": "0600", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let target = harness.home_path("chmod.json");
    fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
    let before = set_past_mtime(&target);

    let status_outcome = harness.run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON]);
    let apply_outcome = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON]);
    let apply_json: JsonValue = serde_json::from_str(&apply_outcome.stdout).unwrap();

    assert_eq!(status_outcome.exit_code, 0);
    assert_eq!(apply_json["schema_version"], json!(1));
    assert_eq!(apply_json["files"][0]["status"], json!("chmod"));
    assert_eq!(
        file_identity(&target),
        FileIdentity {
            ino: before.ino,
            mtime: before.mtime,
            mode: 0o600
        }
    );
}

#[test]
fn status_json_envelope_reports_chmod_before_repair() {
    let harness = Harness::new();
    let desired = harness.write_desired("perm.json", "{\"mode\":\"check\"}\n");
    harness.write_manifest(&json!({
        "version": 1,
        "files": [{ "relPath": "perm.json", "stateKey": "perm", "mode": "0600", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    fs::set_permissions(
        harness.home_path("perm.json"),
        Permissions::from_mode(0o644),
    )
    .unwrap();

    let status_outcome = harness.run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON]);
    let status_json: JsonValue = serde_json::from_str(&status_outcome.stdout).unwrap();

    assert_eq!(status_outcome.exit_code, 0);
    assert_eq!(status_json["schema_version"], json!(1));
    assert_eq!(status_json["files"][0]["status"], json!("chmod"));
}

#[test]
fn json_fatal_envelope_v1_emits_structured_error_with_empty_entries() {
    let harness = Harness::new();
    let fatal_outcome =
        harness.run_custom_env(&BTreeMap::new(), &[FLAG_FORMAT, FORMAT_JSON, CMD_CHECK]);
    let fatal_json: JsonValue = serde_json::from_str(&fatal_outcome.stdout).unwrap();

    assert_eq!(fatal_outcome.exit_code, 2);
    assert_eq!(fatal_json["command"], json!(CMD_CHECK));
    assert_eq!(fatal_json["files"], json!([]));
    assert_eq!(fatal_json["orphans"], json!([]));
}

#[cfg(test)]
mod support {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, SystemTime};

    use serde_json::{Value as JsonValue, json};
    use tempfile::TempDir;

    pub const COHABITY_BIN: &str = env!("CARGO_BIN_EXE_cohabity");
    pub const CMD_STATUS: &str = "status";
    pub const CMD_CHECK: &str = "check";
    pub const CMD_APPLY: &str = "apply";
    pub const CMD_RESET: &str = "reset";
    pub const FLAG_DRY_RUN: &str = "--dry-run";
    pub const FLAG_ALL: &str = "--all";
    pub const FLAG_FORMAT: &str = "--format";
    pub const FORMAT_JSON: &str = "json";
    pub const REASON_PARSE_ERROR: &str = "parse_error";
    pub const BACKUP_SUFFIX: &str = ".cohabity-old";
    pub const NIX_PREFIX: &str = "/nix/store/";

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FileIdentity {
        pub ino: u64,
        pub mtime: SystemTime,
        pub mode: u32,
    }

    #[derive(Debug)]
    pub struct CommandResult {
        pub exit_code: i32,
        pub stdout: String,
        pub stderr: String,
    }

    impl CommandResult {
        pub fn contains_text(&self, needle: &str) -> bool {
            self.stdout.contains(needle) || self.stderr.contains(needle)
        }
    }

    pub struct Harness {
        root: TempDir,
        home: PathBuf,
        state: PathBuf,
        manifest: PathBuf,
    }

    impl Harness {
        pub fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().join("home");
            let state = root.path().join("state");
            let manifest = root.path().join("manifest.json");
            fs::create_dir_all(&home).unwrap();
            Self {
                root,
                home,
                state,
                manifest,
            }
        }

        pub fn root_path(&self, rel: &str) -> PathBuf {
            self.root.path().join(rel)
        }

        pub fn home_dir(&self) -> PathBuf {
            self.home.clone()
        }

        pub fn home_path(&self, rel: &str) -> PathBuf {
            self.home.join(rel)
        }

        pub fn state_path(&self, rel: &str) -> PathBuf {
            self.state.join(rel)
        }

        pub fn desired_path(&self, name: &str) -> PathBuf {
            self.root.path().join("desired").join(name)
        }

        pub fn write_desired(&self, name: &str, body: &str) -> PathBuf {
            let path = self.desired_path(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
            path
        }

        pub fn write_manifest(&self, value: &JsonValue) {
            fs::write(&self.manifest, serde_json::to_vec_pretty(value).unwrap()).unwrap();
        }

        pub fn write_home_file(&self, rel: &str, body: &str) {
            let path = self.home_path(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }

        pub fn symlink_home_file(&self, rel: &str, link_target: &str) {
            let path = self.home_path(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            symlink(link_target, path).unwrap();
        }

        pub fn remove_home_entry(&self, rel: &str) {
            fs::remove_file(self.home_path(rel)).unwrap();
        }

        pub fn run(&self, args: &[&str]) -> CommandResult {
            self.run_with_state_dir(&self.state, args)
        }

        pub fn must_run(&self, args: &[&str]) {
            let outcome = self.run(args);
            assert_eq!(outcome.exit_code, 0, "setup run {args:?} failed");
        }

        pub fn run_with_state_dir(&self, state_dir: &Path, args: &[&str]) -> CommandResult {
            let mut cmd = Command::new(COHABITY_BIN);
            cmd.arg("--home")
                .arg(&self.home)
                .arg("--manifest")
                .arg(&self.manifest)
                .arg("--state-dir")
                .arg(state_dir)
                .args(args);
            exec_clean(&mut cmd)
        }

        pub fn run_without_default_state(&self, args: &[&str]) -> CommandResult {
            let mut cmd = Command::new(COHABITY_BIN);
            cmd.env_clear();
            cmd.arg("--home")
                .arg(&self.home)
                .arg("--manifest")
                .arg(&self.manifest)
                .args(args);
            exec_clean(&mut cmd)
        }

        pub fn run_custom_env(
            &self,
            extra_env: &BTreeMap<&str, &str>,
            args: &[&str],
        ) -> CommandResult {
            let mut cmd = Command::new(COHABITY_BIN);
            cmd.env_clear();
            cmd.arg("--home")
                .arg(&self.home)
                .arg("--state-dir")
                .arg(&self.state)
                .args(args);
            for (key, value) in extra_env {
                cmd.env(key, value);
            }
            exec_clean(&mut cmd)
        }

        pub fn run_without_manifest_or_state(
            &self,
            extra_env: &[(&str, &str)],
            args: &[&str],
        ) -> CommandResult {
            let mut cmd = Command::new(COHABITY_BIN);
            cmd.env_clear();
            cmd.arg("--home")
                .arg(&self.home)
                .arg("--manifest")
                .arg(&self.manifest)
                .args(args);
            for (key, value) in extra_env {
                cmd.env(key, value);
            }
            exec_clean(&mut cmd)
        }
    }

    pub fn setup_ab_pair(
        rel_a: &str,
        body_a: &str,
        rel_b: &str,
        body_b: &str,
        remediation_command: Option<&str>,
    ) -> Harness {
        let harness = Harness::new();
        let desired_a = harness.write_desired("a.json", body_a);
        let desired_b = harness.write_desired("b.json", body_b);
        let remediation = remediation_command.unwrap_or("cohabity reset");
        harness.write_manifest(&json!({
            "version": 1,
            "remediationCommand": remediation,
            "files": [
                { "relPath": rel_a, "stateKey": "a", "desiredSourcePath": desired_a },
                { "relPath": rel_b, "stateKey": "b", "desiredSourcePath": desired_b }
            ]
        }));
        harness
    }

    pub fn overwrite_desired(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
    }

    pub fn write_manifest_at(manifest_path: &Path, rel_path: &str, desired_path: &Path) {
        fs::create_dir_all(manifest_path.parent().unwrap()).unwrap();
        let payload = json!({
            "version": 1,
            "files": [{
                "relPath": rel_path,
                "stateKey": rel_path.replace('.', "_"),
                "desiredSourcePath": desired_path,
            }]
        });
        fs::write(manifest_path, serde_json::to_vec_pretty(&payload).unwrap()).unwrap();
    }

    pub fn run_parallel_applies(harness: &Harness, workers: usize) -> Vec<i32> {
        let barrier = Arc::new(Barrier::new(workers));
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let start = Arc::clone(&barrier);
                handles.push(scope.spawn(move || {
                    start.wait();
                    harness.run(&[CMD_APPLY]).exit_code
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        })
    }

    pub fn set_past_mtime(path: &Path) -> FileIdentity {
        let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        file_identity(path)
    }

    pub fn file_identity(path: &Path) -> FileIdentity {
        let meta = fs::metadata(path).unwrap();
        FileIdentity {
            ino: meta.ino(),
            mtime: meta.modified().unwrap(),
            mode: meta.permissions().mode() & 0o777,
        }
    }

    pub fn dir_mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    pub fn read_json(path: &Path) -> JsonValue {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    pub fn has_temp_prefix(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".cohabity-tmp-")
        })
    }

    fn exec_clean(cmd: &mut Command) -> CommandResult {
        let output = cmd.output().unwrap();
        CommandResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}
