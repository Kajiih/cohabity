//! Black-box v2 contract conformance and adversarial test suite for the `cohabity` CLI.

use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;

use serde_json::{Value as JsonValue, json};

use self::support::{
    AllowFixture, BACKUP_SUFFIX, CMD_APPLY, CMD_CHECK, CMD_DIFF, CMD_IGNORE, CMD_INFO, CMD_RESET,
    CMD_STATUS, CMD_VALIDATE, COHABITY_BIN, FLAG_ALL, FLAG_DRY_RUN, FLAG_FORMAT, FORMAT_JSON,
    FileIdentity, Harness, NIX_PREFIX, REASON_PARSE_ERROR, dir_mode, file_identity,
    has_temp_prefix, overwrite_desired, read_json, run_contended_flock_sigint,
    run_parallel_applies, set_past_mtime, setup_ab_pair, write_manifest_at,
};

#[test]
fn cuj1_cold_creation_sets_exact_mode_and_skips_optional_missing() {
    let harness = Harness::new();
    let app_desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    let opt_desired = harness.write_desired("opt.json", "{\"enabled\":true}\n");
    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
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
        "version": 2,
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
        "version": 2,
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
        Some(&["custom-mux", "reset"]),
    );
    harness.write_home_file("b.json", "{\"b\":99}\n");

    let check_outcome = harness.run(&[CMD_CHECK]);
    let apply_outcome = harness.run(&[CMD_APPLY]);

    assert_eq!(check_outcome.exit_code, 1);
    assert_eq!(apply_outcome.exit_code, 1);
    assert!(check_outcome.stdout.contains("Run `custom-mux reset "));
    assert!(!harness.home_path("a.json").exists());
}

#[test]
fn cuj3_explicit_reset_writes_0600_backup_and_clean_repeat_leaves_backup_untouched() {
    let harness = Harness::new();
    let desired = harness.write_desired("b.json", "{\"b\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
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

    assert!(status_outcome.stdout.contains("pending (retire-symlink)"));
    assert_eq!(apply_outcome.exit_code, 0);
    assert!(meta.file_type().is_file());
    assert!(!backup_exists);
}

#[test]
fn cuj4_disallowed_dotdot_and_escaping_symlinks_fail_exit_2() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "old_key", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let target = harness.home_path("app.json");
    let before = set_past_mtime(&target);
    harness.write_manifest(&json!({
        "version": 2,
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
    harness.write_manifest(&json!({ "version": 2, "files": [] }));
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
    harness.write_manifest(&json!({ "version": 2, "files": [] }));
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
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/userSettings"],
            "desiredSourcePath": desired
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", "{\"userSettings\":{\"a\":999}}\n");
    harness.write_manifest(&json!({ "version": 2, "files": [] }));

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
        "version": 2,
        "files": [{ "relPath": "old.json", "stateKey": "old", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.remove_home_entry("old.json");
    harness.symlink_home_file("old.json", "/nix/store/new-tier1/old.json");
    harness.write_manifest(&json!({ "version": 2, "files": [] }));

    let check_outcome = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let apply_outcome = harness.run(&[CMD_APPLY]);
    let report: JsonValue = serde_json::from_str(&check_outcome.stdout).unwrap();

    assert_eq!(check_outcome.exit_code, 0);
    assert_eq!(apply_outcome.exit_code, 0);
    assert_eq!(
        report["entries"][0]["condition"]["change"]["reason"],
        "absent_or_symlink"
    );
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
        "version": 2,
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

    let conflicts = report["entries"][0]["condition"]["drift"]["conflicts"]
        .as_array()
        .unwrap();

    assert_eq!(outcome.exit_code, 1);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["pointer"], "/literalMap/*/selected");
}

#[test]
fn optic_domain_narrowing_converges_cleanly() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"a\":1,\"b\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", "{\"a\":1,\"b\":99}\n");
    overwrite_desired(&desired, "{\"a\":3,\"b\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a"], "desiredSourcePath": desired }]
    }));

    let narrowed = harness.run(&[CMD_APPLY]);
    let live: JsonValue = read_json(&harness.home_path("cfg.json"));

    assert_eq!(narrowed.exit_code, 0);
    assert_eq!(live["a"], json!(3));
    assert_eq!(live["b"], json!(99));
}

#[test]
fn optic_domain_widening_converges_absent_or_matching_keys_and_halts_on_collision() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"a\":1,\"b\":2,\"c\":3,\"m\":7}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a"], "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);

    // Add newly claimed /b (absent) and /m (already matching desired) while updating /a -> converges cleanly.
    overwrite_desired(&desired, "{\"a\":2,\"b\":3,\"c\":4,\"m\":7}\n");
    harness.write_home_file("cfg.json", "{\"a\":1,\"m\":7,\"sibling\":\"keep\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a", "/b", "/m"], "desiredSourcePath": desired }]
    }));
    let absent_and_matching = harness.run(&[CMD_APPLY]);
    let after_widening: JsonValue = read_json(&harness.home_path("cfg.json"));

    // Add /c when /c already exists with differing value -> halts with base_covered: false at /c only.
    overwrite_desired(&desired, "{\"a\":5,\"b\":3,\"c\":4,\"m\":7}\n");
    harness.write_home_file(
        "cfg.json",
        "{\"a\":2,\"b\":3,\"c\":99,\"m\":7,\"sibling\":\"keep\"}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "guardedPaths": ["/a", "/b", "/c", "/m"], "desiredSourcePath": desired }]
    }));
    let colliding = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON]);
    let colliding_json: JsonValue = serde_json::from_str(&colliding.stdout).unwrap();

    assert_eq!(absent_and_matching.exit_code, 0);
    assert_eq!(
        after_widening,
        json!({"a": 2, "b": 3, "m": 7, "sibling": "keep"})
    );
    assert_eq!(colliding.exit_code, 1);
    assert_eq!(
        colliding_json["entries"][0]["condition"]["drift"]["conflicts"],
        json!([
            { "kind": "value", "pointer": "/c", "base_covered": false, "desired": 4, "live": 99 }
        ])
    );
}

#[test]
fn optic_cold_adoption_halts_on_existing_empty_guarded_container() {
    let harness = Harness::new();
    let desired = harness.write_desired("cold.json", "{\"u\":{\"a\":1}}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cold.json",
            "stateKey": "cold",
            "guardedPaths": ["/u"],
            "desiredSourcePath": desired
        }]
    }));
    harness.write_home_file("cold.json", "{\"u\":{}}\n");

    let halted = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON]);
    let halted_json: JsonValue = serde_json::from_str(&halted.stdout).unwrap();

    assert_eq!(halted.exit_code, 1);
    assert_eq!(
        halted_json["entries"][0]["condition"]["drift"]["conflicts"],
        json!([
            { "kind": "value", "pointer": "/u/a", "base_covered": false, "desired": 1 }
        ])
    );
}

#[test]
fn optic_domain_widening_handles_hole_removal_container_widening_and_simultaneous_narrow_widen() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"a\":1,\"old\":1,\"u\":{\"x\":1}}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/a", "/old", "/u/x"],
            "desiredSourcePath": desired
        }]
    }));
    harness.must_run(&[CMD_APPLY]);

    // Simultaneous narrow (/old dropped) + widen (/new added) + container widen (/u/x -> /u).
    harness.write_home_file("cfg.json", "{\"a\":1,\"old\":99,\"u\":{\"x\":1}}\n");
    overwrite_desired(&desired, "{\"a\":2,\"new\":3,\"u\":{\"x\":2,\"y\":4}}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/a", "/new", "/u"],
            "runtimePaths": ["/u/hole"],
            "desiredSourcePath": desired
        }]
    }));
    let step1 = harness.run(&[CMD_APPLY]);

    // Remove map runtimePath hole /u/hole while absent on disk -> converges cleanly.
    overwrite_desired(
        &desired,
        "{\"a\":3,\"new\":3,\"u\":{\"x\":3,\"y\":4,\"hole\":7}}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/a", "/new", "/u"],
            "desiredSourcePath": desired
        }]
    }));
    let step2 = harness.run(&[CMD_APPLY]);
    let final_live: JsonValue = read_json(&harness.home_path("cfg.json"));

    assert_eq!(step1.exit_code, 0);
    assert_eq!(step2.exit_code, 0);
    assert_eq!(
        final_live,
        json!({"a": 3, "new": 3, "old": 99, "u": {"x": 3, "y": 4, "hole": 7}})
    );
}

#[test]
fn optic_mixed_promoted_edit_and_first_time_partial_adoption_converge_while_null_and_proto_collide()
{
    let harness = Harness::new();
    let desired = harness.write_desired(
        "mix.json",
        "{\"a\":1,\"b\":1,\"u\":{\"k\":1},\"fooBar\":true,\"nullKey\":\"x\"}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "mix.json",
            "stateKey": "mix",
            "aliasMode": "protojson",
            "guardedPaths": ["/a", "/b", "/u/k"],
            "desiredSourcePath": desired
        }]
    }));
    // Cold partial adoption with absent guarded leaves and unguarded sibling -> converges cleanly.
    harness.write_home_file("mix.json", "{\"auth\":\"tok\"}\n");
    let cold_partial = harness.run(&[CMD_APPLY]);

    // Mixed promoted local edit (/a == desired) + upstream update (/b == base) -> converges cleanly.
    harness.write_home_file(
        "mix.json",
        "{\"auth\":\"tok\",\"a\":2,\"b\":1,\"u\":{\"k\":1}}\n",
    );
    overwrite_desired(
        &desired,
        "{\"a\":2,\"b\":2,\"u\":{\"k\":1},\"fooBar\":true,\"nullKey\":\"x\"}\n",
    );
    let mixed = harness.run(&[CMD_APPLY]);

    // Newly claimed keys with literal null and protojson alias on disk -> halt cleanly.
    harness.write_home_file(
        "mix.json",
        "{\"auth\":\"tok\",\"a\":2,\"b\":2,\"u\":{\"k\":1},\"foo_bar\":false,\"nullKey\":null}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "mix.json",
            "stateKey": "mix",
            "aliasMode": "protojson",
            "guardedPaths": ["/a", "/b", "/u/k", "/fooBar", "/nullKey"],
            "desiredSourcePath": desired
        }]
    }));
    let collided = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let collided_json: JsonValue = serde_json::from_str(&collided.stdout).unwrap();

    assert_eq!(cold_partial.exit_code, 0);
    assert_eq!(mixed.exit_code, 0);
    assert_eq!(collided.exit_code, 1);
    assert_eq!(
        collided_json["entries"][0]["condition"]["drift"]["conflicts"],
        json!([
            { "kind": "value", "pointer": "/fooBar", "base_covered": false, "desired": true, "live": false },
            { "kind": "value", "pointer": "/nullKey", "base_covered": false, "desired": "x", "live": null }
        ])
    );
}

#[test]
fn optic_removed_array_wildcard_hole_preserves_sibling_base_and_halts_on_present_hole() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "arr.json",
        "{\"g\":1,\"p\":[{\"n\":\"a\",\"sel\":false}]}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "arr.json",
            "stateKey": "arr",
            "guardedPaths": ["/g", "/p"],
            "runtimePaths": ["/p/*/sel"],
            "desiredSourcePath": desired
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("arr.json", "{\"g\":1,\"p\":[{\"n\":\"a\",\"sel\":true}]}\n");
    overwrite_desired(&desired, "{\"g\":2,\"p\":[{\"n\":\"a\",\"sel\":false}]}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "arr.json",
            "stateKey": "arr",
            "guardedPaths": ["/g", "/p"],
            "desiredSourcePath": desired
        }]
    }));

    let drifted = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let drifted_json: JsonValue = serde_json::from_str(&drifted.stdout).unwrap();

    assert_eq!(drifted.exit_code, 1);
    assert_eq!(
        drifted_json["entries"][0]["condition"]["drift"]["conflicts"],
        json!([
            { "kind": "value", "pointer": "/p/0/sel", "base_covered": false, "desired": false, "live": true }
        ])
    );
}

#[test]
fn optic_protojson_aliasing_converges_cleanly_with_zero_writes() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "proto.json",
        "{\"userSettings\":{\"autoCompact\":false},\"siblingKeep\":1}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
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
    assert_eq!(
        parsed_ambiguous["entries"][0]["condition"]["drift"]["kind"],
        "ambiguous_alias"
    );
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
        "version": 2,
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
        "version": 2,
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
        "version": 2,
        "files": [{ "relPath": "strict.json", "stateKey": "strict", "format": "json", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("strict.json", "// comment\n{\"a\":1}\n");
    let comment_outcome = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);

    overwrite_desired(&desired, "{\"a\":NaN}\n");
    let nan_desired = harness.run(&[CMD_CHECK]);
    let report: JsonValue = serde_json::from_str(&comment_outcome.stdout).unwrap();

    assert_eq!(comment_outcome.exit_code, 1);
    assert_eq!(nan_desired.exit_code, 2);
    assert_eq!(
        report["entries"][0]["condition"]["drift"]["kind"],
        REASON_PARSE_ERROR
    );
}

#[test]
fn format_jsonc_accepts_comments_and_trailing_commas_rejects_malformed() {
    let harness = Harness::new();
    let desired = harness.write_desired("settings.jsonc", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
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
fn format_toml_rejects_null_desired_and_flags_zero_byte_live_target() {
    let harness = Harness::new();
    let valid_desired = harness.write_desired("p.toml", "k = 1\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "p.toml", "stateKey": "pt", "format": "toml", "desiredSourcePath": valid_desired }]
    }));
    harness.write_home_file("p.toml", "");
    let empty_live = harness.run(&[CMD_CHECK]);

    let json_desired = harness.write_desired("bad.json", "{\"k\":null}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "bad.toml", "stateKey": "bad", "format": "toml", "desiredSourcePath": json_desired }]
    }));
    let null_desired = harness.run(&[CMD_CHECK]);

    assert_eq!(empty_live.exit_code, 1);
    assert_eq!(null_desired.exit_code, 2);
}

#[test]
fn format_yaml_1_2_preserves_yes_on_strings_and_rejects_hazards() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.yaml", concat!("answer: \"yes\"\n", "flag: true\n"));
    harness.write_manifest(&json!({
        "version": 2,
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
fn format_all_codecs_emit_parse_error_envelopes_without_secret_echo() {
    let harness = Harness::new();
    let secret = "parseSecretTokenNeverEcho987";
    let desired_json = harness.write_desired("p.json", "{\"a\":1}\n");
    let desired_jsonc = harness.write_desired("p.jsonc", "{\"a\":1}\n");
    let desired_yaml = harness.write_desired("p.yaml", "k: 1\n");
    let desired_toml = harness.write_desired("p.toml", "k = 1\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "p.json", "stateKey": "pjson", "format": "json", "desiredSourcePath": desired_json },
            { "relPath": "p.jsonc", "stateKey": "pjsonc", "format": "jsonc", "desiredSourcePath": desired_jsonc },
            { "relPath": "p.yaml", "stateKey": "pyaml", "format": "yaml", "desiredSourcePath": desired_yaml },
            { "relPath": "p.toml", "stateKey": "ptoml", "format": "toml", "desiredSourcePath": desired_toml }
        ]
    }));
    harness.write_home_file("p.json", &format!("{{ unquotedKey: \"{secret}\" }}"));
    harness.write_home_file("p.jsonc", &format!("{{ unquoted: \"{secret}\" }}"));
    harness.write_home_file("p.yaml", &format!("!secret \"{secret}\""));
    harness.write_home_file("p.toml", &format!("k = \"{secret}\" [broken"));

    let check_json = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let report: JsonValue = serde_json::from_str(&check_json.stdout).unwrap();
    let drift_kinds: Vec<&str> = report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["condition"]["drift"]["kind"].as_str().unwrap())
        .collect();

    assert_eq!(check_json.exit_code, 1);
    assert_eq!(drift_kinds, vec![REASON_PARSE_ERROR; 4]);
    assert!(!check_json.contains_text(secret));
}

#[test]
fn format_yaml_rejects_alias_bomb_without_secret_echo() {
    let harness = Harness::new();
    let secret = "yamlBombSecretTokenNeverEcho777";
    let desired_yaml = harness.write_desired("bomb.yaml", "k: 1\n");
    harness.write_manifest(&json!({
        "version": 2,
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
    assert_eq!(
        live_report["entries"][0]["condition"]["drift"]["kind"],
        REASON_PARSE_ERROR
    );
    assert!(!live_bomb.contains_text(secret));
    assert_eq!(desired_bomb.exit_code, 2);
}

#[test]
fn security_symlinked_state_dir_and_state_dir_target_overlap_rejected() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));

    let real_state = harness.root_path("real_state");
    fs::create_dir(&real_state).unwrap();
    let symlink_state = harness.home_path("linked_state");
    symlink(&real_state, &symlink_state).unwrap();
    let symlink_state_outcome = harness.cmd(&[CMD_APPLY]).state_dir(&symlink_state).run();

    harness.write_manifest(&json!({
        "version": 2,
        "stateDir": ".local/state/cohabity",
        "files": [{ "relPath": ".local/state/cohabity/baselines/app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    let overlap_outcome = harness.cmd(&[CMD_CHECK]).no_state_dir().run();

    assert_eq!(symlink_state_outcome.exit_code, 2);
    assert_eq!(overlap_outcome.exit_code, 2);
}

#[test]
fn security_fifo_target_rejected_nonblocking_exit_2() {
    let harness = Harness::new();
    let desired = harness.write_desired("pipe.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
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
        "version": 2,
        "files": [{ "relPath": "ro.json", "stateKey": "ro", "mode": "0400", "desiredSourcePath": desired }]
    }));
    let read_only_mode = harness.run(&[CMD_CHECK]);

    harness.write_manifest(&json!({
        "version": 2,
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
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    let fresh_state = harness.home_path(".local/state/cohabity");

    let exits = [
        harness.cmd(&[CMD_STATUS]).state_dir(&fresh_state).run(),
        harness.cmd(&[CMD_CHECK]).state_dir(&fresh_state).run(),
        harness
            .cmd(&[CMD_APPLY, FLAG_DRY_RUN])
            .state_dir(&fresh_state)
            .run(),
        harness
            .cmd(&[CMD_RESET, FLAG_DRY_RUN, FLAG_ALL])
            .state_dir(&fresh_state)
            .run(),
        harness
            .cmd(&[CMD_RESET, "unknown.json"])
            .state_dir(&fresh_state)
            .run(),
    ]
    .map(|outcome| outcome.exit_code);

    assert_eq!(exits, [0, 0, 0, 0, 2]);
    assert!(!harness.home_path(".local").exists());
}

#[test]
fn security_state_dir_precedence_and_relative_manifest_state_dir_resolves_under_home() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"k\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    let xdg_state = harness.root_path("xdg_state");
    let xdg_state_arg = xdg_state.to_str().unwrap();

    let default_run = harness
        .cmd(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON])
        .home_env()
        .no_state_dir()
        .run();
    let xdg_run = harness
        .cmd(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON])
        .home_env()
        .no_state_dir()
        .env("XDG_STATE_HOME", xdg_state_arg)
        .run();
    harness.write_manifest(&json!({
        "version": 2,
        "stateDir": ".drift_state",
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    let rel_manifest_run = harness
        .cmd(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON])
        .home_env()
        .no_state_dir()
        .env("XDG_STATE_HOME", xdg_state_arg)
        .run();
    let cli_state = harness.root_path("cli_state");
    let cli_override = harness
        .cmd(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON])
        .state_dir(&cli_state)
        .run();

    let default_json: JsonValue = serde_json::from_str(&default_run.stdout).unwrap();
    let xdg_json: JsonValue = serde_json::from_str(&xdg_run.stdout).unwrap();
    let rel_json: JsonValue = serde_json::from_str(&rel_manifest_run.stdout).unwrap();
    let cli_json: JsonValue = serde_json::from_str(&cli_override.stdout).unwrap();

    assert_eq!(
        default_json["context"]["state_dir"]["path"],
        json!(harness.home_path(".local/state/cohabity").to_str().unwrap())
    );
    assert_eq!(
        xdg_json["context"]["state_dir"]["path"],
        json!(xdg_state.join("cohabity").to_str().unwrap())
    );
    assert_eq!(
        rel_json["context"]["state_dir"]["path"],
        json!(harness.home_path(".drift_state").to_str().unwrap())
    );
    assert_eq!(
        cli_json["context"]["state_dir"]["path"],
        json!(cli_state.to_str().unwrap())
    );
}

#[test]
fn security_relative_state_dir_cli_flag_resolves_under_home_and_rejects_escape() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"k\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "desiredSourcePath": desired }]
    }));

    let relative_ok = harness
        .cmd(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON])
        .state_dir(Path::new("custom/state"))
        .run();
    let escaping = harness
        .cmd(&[CMD_APPLY])
        .state_dir(Path::new("../escape"))
        .run();
    let report: JsonValue = serde_json::from_str(&relative_ok.stdout).unwrap();

    assert_eq!(relative_ok.exit_code, 0);
    assert_eq!(
        report["context"]["state_dir"]["path"],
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
        "version": 2,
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
        "version": 2,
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
    let home_run = harness.cmd(&[CMD_APPLY]).home_env().no_manifest().run();
    fs::remove_dir_all(harness.root_path("state")).unwrap();
    let xdg_run = harness
        .cmd(&[CMD_APPLY])
        .home_env()
        .no_manifest()
        .env("XDG_CONFIG_HOME", xdg_config_arg)
        .run();

    assert_eq!(home_run.exit_code, 0);
    assert_eq!(xdg_run.exit_code, 0);
    assert!(harness.home_path("from_home.json").exists());
    assert!(harness.home_path("from_xdg.json").exists());
}

#[test]
fn security_explicit_home_flag_ignores_ambient_xdg_env_vars() {
    let harness = Harness::new();
    let desired = harness.write_desired("home.json", "{\"from\":\"home\"}\n");
    let home_manifest = harness.home_path(".config/cohabity/manifest.json");
    let ambient_xdg_manifest = harness.root_path("ambient_xdg/cohabity/manifest.json");
    write_manifest_at(&home_manifest, "from_home.json", &desired);
    write_manifest_at(&ambient_xdg_manifest, "from_ambient_xdg.json", &desired);

    let ambient_config = harness.root_path("ambient_xdg");
    let ambient_state = harness.root_path("ambient_state");
    let run = harness
        .cmd(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON])
        .no_manifest()
        .no_state_dir()
        .env("XDG_CONFIG_HOME", ambient_config.to_str().unwrap())
        .env("XDG_STATE_HOME", ambient_state.to_str().unwrap())
        .run();
    let report: JsonValue = serde_json::from_str(&run.stdout).unwrap();

    assert_eq!(run.exit_code, 0);
    assert!(harness.home_path("from_home.json").exists());
    assert!(!harness.home_path("from_ambient_xdg.json").exists());
    assert_eq!(
        report["context"]["state_dir"]["path"],
        json!(harness.home_path(".local/state/cohabity").to_str().unwrap())
    );
}

#[test]
fn cuj5_group_metadata_edit_self_heals_baseline_without_rewriting_target() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"k\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let target = harness.home_path("app.json");
    let before = set_past_mtime(&target);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "app.json",
            "stateKey": "app",
            "group": "launcher",
            "desiredSourcePath": desired
        }]
    }));

    let healed = harness.run(&[CMD_APPLY]);
    let baseline = read_json(&harness.state_path("baselines/app.json"));

    assert_eq!(healed.exit_code, 0);
    assert_eq!(file_identity(&target), before);
    assert_eq!(baseline["version"], json!(2));
    assert_eq!(baseline["group"], json!("launcher"));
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
    let env_run = harness
        .cmd(&[CMD_APPLY])
        .no_manifest()
        .env("XDG_CONFIG_HOME", xdg_config_arg)
        .env("COHABITY_MANIFEST", env_manifest_arg)
        .run();
    fs::remove_dir_all(harness.root_path("state")).unwrap();
    let cli_run = harness
        .cmd(&[CMD_APPLY, "--manifest", cli_manifest.to_str().unwrap()])
        .no_manifest()
        .env("COHABITY_MANIFEST", env_manifest_arg)
        .run();
    let missing_manifest = harness.cmd(&[CMD_CHECK]).no_manifest().run();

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
        "version": 2,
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
        "version": 2,
        "files": [
            { "relPath": "real/a.json", "stateKey": "a", "desiredSourcePath": desired_a },
            { "relPath": "alias/a.json", "stateKey": "alias_a", "desiredSourcePath": desired_b }
        ]
    }));

    let outcome = harness.run(&[CMD_CHECK]);

    assert_eq!(outcome.exit_code, 2);
    assert!(outcome.stderr.contains("error[target_collision]:"));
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

    let abs_target = harness.home_path("real/a.json");
    let isolated_reset = harness.run(&[CMD_RESET, abs_target.to_str().unwrap()]);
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
fn json_v2_envelope_and_chmod_repair_without_rewrite() {
    let harness = Harness::new();
    let desired = harness.write_desired("chmod.json", "{\"mode\":\"check\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "chmod.json", "stateKey": "chmod", "mode": "0600", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let target = harness.home_path("chmod.json");
    fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
    let before = set_past_mtime(&target);

    let status_plain = harness.run(&[CMD_STATUS]);
    let apply_outcome = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON]);
    let apply_json: JsonValue = serde_json::from_str(&apply_outcome.stdout).unwrap();

    assert_eq!(
        status_plain.stdout,
        "chmod.json: pending (chmod 0644 -> 0600)\n"
    );
    assert_eq!(apply_json["schema_version"], json!(2));
    assert_eq!(
        apply_json["entries"][0]["condition"]["change"]["kind"],
        json!("chmod")
    );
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
fn json_v2_outcome_matches_exit_code_tagged_baseline_and_flat_state_dir_health() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "old_key", "desiredSourcePath": desired }]
    }));
    let info_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let diff_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_DIFF, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "new_key", "desiredSourcePath": desired }]
    }));
    let migrate_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();

    assert_eq!(info_json["state_dir"]["health"], json!("missing"));
    assert_eq!(diff_json["outcome"], json!("pending"));
    assert_eq!(
        migrate_json["entries"][0]["action"]["baseline"],
        json!({ "kind": "migrate", "remove_key": "old_key" })
    );
    assert_eq!(migrate_json["outcome"], json!("ok"));
}

#[test]
fn json_fatal_envelope_v2_emits_structured_diagnostics() {
    let harness = Harness::new();
    let fatal_outcome = harness
        .cmd(&[FLAG_FORMAT, FORMAT_JSON, CMD_CHECK])
        .no_manifest()
        .run();
    let fatal_json: JsonValue = serde_json::from_str(&fatal_outcome.stdout).unwrap();

    assert_eq!(fatal_outcome.exit_code, 2);
    assert_eq!(fatal_json["schema_version"], json!(2));
    assert_eq!(fatal_json["outcome"], json!("error"));
    assert_eq!(fatal_json["diagnostics"][0]["code"], json!("manifest_io"));
}

#[test]
fn diff_exits_zero_on_clean_and_housekeeping_and_three_on_pending_update() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);

    // Group metadata edit only -> baseline housekeeping, zero target writes -> diff exits 0.
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "app", "group": "ui", "desiredSourcePath": desired }]
    }));
    let housekeeping_plain = harness.run(&[CMD_DIFF]);
    let housekeeping_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_DIFF, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();

    // Desired value update -> pending target write -> diff exits 3 with forward patch.
    overwrite_desired(&desired, "{\"theme\":\"solarized\"}\n");
    let pending_diff = harness.run(&[CMD_DIFF]);

    assert_eq!(housekeeping_plain.exit_code, 0);
    assert_eq!(housekeeping_plain.stdout, "");
    assert_eq!(
        housekeeping_json["summary"]["verdict"],
        json!("housekeeping")
    );
    assert_eq!(pending_diff.exit_code, 3);
}

#[test]
fn diff_renders_forward_patch_and_drift_takes_precedence_over_pending() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", "{\"theme\":\"dark\"}\n");
    let desired_b = harness.write_desired("b.json", "{\"n\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "a.json", "stateKey": "a", "group": "ui", "desiredSourcePath": desired_a },
            { "relPath": "b.json", "stateKey": "b", "group": "core", "desiredSourcePath": desired_b }
        ]
    }));
    harness.must_run(&[CMD_APPLY]);
    overwrite_desired(&desired_a, "{\"theme\":\"solarized\"}\n");
    let pending_diff = harness.run(&[CMD_DIFF]);
    harness.write_home_file("b.json", "{\"n\":99}\n");
    let mixed_drift = harness.run(&[CMD_DIFF]);

    assert_eq!(pending_diff.exit_code, 3);
    assert!(
        pending_diff
            .stdout
            .contains("~ /theme: \"dark\" -> \"solarized\"")
    );
    assert_eq!(mixed_drift.exit_code, 1);
    assert!(mixed_drift.stdout.contains("b.json: drift"));
}

#[test]
fn check_is_silent_when_pending_or_clean_and_emits_drift_with_remediation() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"v\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));

    let pending_check = harness.run(&[CMD_CHECK]);
    harness.must_run(&[CMD_APPLY]);
    let clean_check = harness.run(&[CMD_CHECK]);
    harness.write_home_file("a.json", "{\"v\":9}\n");
    let drifted_check = harness.run(&[CMD_CHECK]);

    assert_eq!(pending_check.exit_code, 0);
    assert_eq!(pending_check.stdout, "");
    assert_eq!(clean_check.stdout, "");
    assert!(drifted_check.stdout.contains("Run `cohabity reset "));
}

#[test]
fn diff_renders_added_and_removed_pending_keys_and_respects_quiet() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"keep\":1,\"old\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    overwrite_desired(&desired, "{\"keep\":1,\"added\":3}\n");

    let pending_plain = harness.run(&[CMD_DIFF]);
    let pending_quiet = harness.run(&[CMD_DIFF, "-q"]);

    assert_eq!(pending_plain.exit_code, 3);
    assert!(pending_plain.stdout.contains("+ /added: 3"));
    assert!(pending_plain.stdout.contains("- /old: 2"));
    assert_eq!(pending_quiet.stdout, "");
}

#[test]
fn apply_quiet_is_silent_when_clean_and_remediation_propagates_overrides() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"v\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "-dash.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    let clean_quiet = harness.run(&[CMD_APPLY, "-q"]);
    harness.write_home_file("-dash.json", "{\"v\":9}\n");
    let drift_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let argv: Vec<&str> = drift_json["next_steps"][0]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|val| val.as_str().unwrap())
        .collect();

    assert_eq!(clean_quiet.exit_code, 0);
    assert_eq!(clean_quiet.stdout, "");
    assert!(argv.contains(&"--manifest"));
    assert!(argv.ends_with(&["-k", "a"]));
}

#[test]
fn status_concise_default_verbose_quiet_and_json_v2_summary() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", "{\"a\":1}\n");
    let desired_b = harness.write_desired("b.json", "{\"b\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "a.json", "stateKey": "a", "group": "alpha", "desiredSourcePath": desired_a },
            { "relPath": "b.json", "stateKey": "b", "group": "beta", "desiredSourcePath": desired_b }
        ]
    }));
    harness.must_run(&[CMD_APPLY]);

    let clean_default = harness.run(&[CMD_STATUS]);
    let clean_quiet = harness.run(&[CMD_STATUS, "-q"]);
    let clean_verbose = harness.run(&[CMD_STATUS, "-v"]);
    harness.write_home_file("a.json", "{\"a\":99}\n");
    let drift_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();

    assert_eq!(clean_default.stdout, "All 2 targets clean.\n");
    assert_eq!(clean_quiet.stdout, "");
    assert!(clean_verbose.stdout.contains("a.json: clean"));
    assert_eq!(drift_json["summary"]["verdict"], json!("drift"));
}

#[test]
fn status_on_drift_exits_zero_with_ok_outcome_while_check_emits_drift_outcome() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("a.json", "{\"a\":99}\n");

    let status_run = harness.run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON]);
    let check_run = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let status_json: JsonValue = serde_json::from_str(&status_run.stdout).unwrap();
    let check_json: JsonValue = serde_json::from_str(&check_run.stdout).unwrap();

    assert_eq!(status_run.exit_code, 0);
    assert_eq!(status_json["outcome"], json!("ok"));
    assert_eq!(check_run.exit_code, 1);
    assert_eq!(check_json["outcome"], json!("drift"));
}

#[test]
fn selectors_filter_apply_check_and_dir_prefix_status() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", "{\"v\": 1}\n");
    let desired_b = harness.write_desired("b.json", "{\"v\": 2}\n");
    let desired_other = harness.write_desired("other.json", "{\"v\": 3}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": ".config/app/a.json", "stateKey": "app-a", "group": "app", "desiredSourcePath": desired_a },
            { "relPath": ".config/app/b.json", "stateKey": "app-b", "group": "app", "desiredSourcePath": desired_b },
            { "relPath": ".config/other.json", "stateKey": "other", "group": "other", "desiredSourcePath": desired_other }
        ]
    }));

    let scoped_apply = harness.run(&[CMD_APPLY, "-g", "app"]);
    let other_missing_after_group_apply = !harness.home_path(".config/other.json").exists();
    let dir_status = harness.run(&[FLAG_FORMAT, FORMAT_JSON, CMD_STATUS, ".config/app/"]);
    let dir_json: JsonValue = serde_json::from_str(&dir_status.stdout).unwrap();

    assert_eq!(scoped_apply.exit_code, 0);
    assert!(other_missing_after_group_apply);
    assert_eq!(dir_status.exit_code, 0);
    assert_eq!(dir_json["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn selectors_isolate_check_and_reset_by_group_and_key() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", "{\"v\": 1}\n");
    let desired_other = harness.write_desired("other.json", "{\"v\": 3}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": ".config/app/a.json", "stateKey": "app-a", "group": "app", "desiredSourcePath": desired_a },
            { "relPath": ".config/other.json", "stateKey": "other", "group": "other", "desiredSourcePath": desired_other }
        ]
    }));

    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file(".config/other.json", "{\"v\": 99}\n");
    let clean_group_check = harness.run(&[CMD_CHECK, "-g", "app"]);
    let drifted_key_check = harness.run(&[CMD_CHECK, "-k", "other"]);
    let key_reset = harness.run(&[CMD_RESET, "-k", "other"]);

    assert_eq!(clean_group_check.exit_code, 0);
    assert_eq!(drifted_key_check.exit_code, 1);
    assert_eq!(key_reset.exit_code, 0);
    assert_eq!(
        read_json(&harness.home_path(".config/other.json")),
        json!({"v": 3})
    );
}

#[test]
fn selectors_match_retired_orphans_by_group_and_reject_partial_orphan_on_reset() {
    let harness = Harness::new();
    let desired_whole = harness.write_desired("whole.json", "{\"w\": 1}\n");
    let desired_partial = harness.write_desired("partial.json", "{\"k\": 1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "whole.json", "stateKey": "whole", "group": "retired-grp", "desiredSourcePath": desired_whole },
            { "relPath": "partial.json", "stateKey": "partial", "group": "retired-grp", "guardedPaths": ["/k"], "desiredSourcePath": desired_partial }
        ]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("whole.json", "{\"w\": 999}\n");
    harness.write_manifest(&json!({ "version": 2, "files": [] }));

    let partial_reset = harness.run(&[CMD_RESET, "-k", "partial"]);
    let partial_apply = harness.run(&[CMD_APPLY, "-k", "partial"]);
    let group_reset = harness.run(&[CMD_RESET, "-g", "retired-grp"]);

    assert_eq!(partial_reset.exit_code, 2);
    assert!(partial_reset.contains_text("partial-file orphan"));
    assert_eq!(partial_apply.exit_code, 0);
    assert_eq!(group_reset.exit_code, 0);
}

#[test]
fn selectors_reject_unknown_and_root_selectors_without_creating_state_dir() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"a\": 1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "group": "grp", "desiredSourcePath": desired }]
    }));

    let unknown_group = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON, "-g", "missing"]);
    let dot_root = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON, "."]);
    let tilde_root = harness.run(&[CMD_APPLY, FLAG_FORMAT, FORMAT_JSON, "~"]);
    let unknown_json: JsonValue = serde_json::from_str(&unknown_group.stdout).unwrap();
    let dot_json: JsonValue = serde_json::from_str(&dot_root.stdout).unwrap();
    let tilde_json: JsonValue = serde_json::from_str(&tilde_root.stdout).unwrap();

    assert_eq!(
        unknown_json["diagnostics"][0]["code"],
        json!("selector_unmatched")
    );
    assert_eq!(dot_json["diagnostics"][0]["code"], json!("usage"));
    assert_eq!(
        tilde_json["diagnostics"][0]["code"],
        json!("selector_unmatched")
    );
    assert!(!harness.state_path("").exists());
}

#[test]
fn info_reports_uninitialized_configured_and_orphaned_state_without_creating_state_dir() {
    let harness = Harness::new();
    let uninit = harness.run(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON]);
    let uninit_json: JsonValue = serde_json::from_str(&uninit.stdout).unwrap();
    let state_absent_after_uninit = !harness.state_path("").exists();

    let desired = harness.write_desired("a.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "group": "ui", "desiredSourcePath": desired }]
    }));
    let configured_plain = harness.run(&[CMD_INFO]);
    harness.must_run(&[CMD_APPLY]);
    fs::remove_file(harness.root_path("manifest.json")).unwrap();
    let orphaned_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();

    assert_eq!(uninit_json["host_state"], json!("uninitialized"));
    assert!(state_absent_after_uninit);
    assert!(configured_plain.stdout.contains("host_state: configured"));
    assert_eq!(orphaned_json["host_state"], json!("orphaned_state"));
}

#[test]
fn info_emits_typed_json_on_exit_2_for_invalid_manifest_and_unsafe_state_dir() {
    let harness = Harness::new();
    fs::write(harness.root_path("manifest.json"), "{corrupt").unwrap();
    let invalid_manifest = harness
        .cmd(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON])
        .no_state_dir()
        .run();
    let invalid_manifest_json: JsonValue = serde_json::from_str(&invalid_manifest.stdout).unwrap();

    let desired = harness.write_desired("a.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));
    let real_state = harness.root_path("real-state");
    fs::create_dir_all(&real_state).unwrap();
    let symlink_state = harness.root_path("state-link");
    symlink(&real_state, &symlink_state).unwrap();
    let unsafe_state = harness
        .cmd(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON])
        .state_dir(&symlink_state)
        .run();
    let unsafe_state_json: JsonValue = serde_json::from_str(&unsafe_state.stdout).unwrap();

    assert_eq!(invalid_manifest.exit_code, 2);
    assert!(invalid_manifest_json["context"]["state_dir"].is_null());
    assert_eq!(
        invalid_manifest_json["state_dir"]["reason"],
        json!("invalid_manifest")
    );
    assert_eq!(unsafe_state_json["host_state"], json!("invalid_state_dir"));
}

#[test]
fn info_resolves_manifest_state_dir_keeps_quiet_stderr_and_does_not_block_on_flock() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"a\":1}\n");
    let custom_state = harness.home_path(".custom-state");
    fs::create_dir_all(&custom_state).unwrap();
    let lock_file = fs::File::create(custom_state.join("lock")).unwrap();
    rustix::fs::flock(
        &lock_file,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap();
    harness.write_manifest(&json!({
        "version": 2,
        "stateDir": ".custom-state",
        "files": [{ "relPath": "a.json", "stateKey": "a", "group": "ui", "desiredSourcePath": desired }]
    }));

    let plain = harness.cmd(&[CMD_INFO]).no_state_dir().run();
    let json_run = harness
        .cmd(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON])
        .no_state_dir()
        .run();
    let parsed: JsonValue = serde_json::from_str(&json_run.stdout).unwrap();
    fs::write(harness.root_path("manifest.json"), "{bad").unwrap();
    let quiet_error = harness.cmd(&[CMD_INFO, "-q"]).no_state_dir().run();
    drop(lock_file);

    assert!(plain.stdout.contains("groups: ui\n"));
    assert_eq!(parsed["context"]["state_dir"]["source"], json!("manifest"));
    assert_eq!(quiet_error.exit_code, 2);
    assert!(quiet_error.stderr.contains("error[manifest_schema]:"));
}

#[test]
fn validate_runs_offline_under_empty_env_and_rejects_home_or_state_dir_flags() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "guardedPaths": ["/theme"], "desiredSourcePath": desired }]
    }));
    let manifest_path = harness.root_path("manifest.json");

    let ok_output = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_VALIDATE)
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();
    let quiet_output = Command::new(COHABITY_BIN)
        .env_clear()
        .arg("-q")
        .arg(CMD_VALIDATE)
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();
    let rejected_home = harness.run(&[CMD_VALIDATE]);

    assert_eq!(ok_output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&ok_output.stdout),
        "Manifest valid (1 target).\n"
    );
    assert_eq!(String::from_utf8_lossy(&quiet_output.stdout), "");
    assert_eq!(rejected_home.exit_code, 2);
}

#[test]
fn validate_accumulates_schema_collision_syntax_and_i2_diagnostics_in_one_pass() {
    let harness = Harness::new();
    let bad_i2 = harness.write_desired("a.json", "{\"other\": 1}\n");
    let bad_syntax = harness.write_desired("b.json", "{broken");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "a.json", "stateKey": "dup", "guardedPaths": ["/theme"], "desiredSourcePath": bad_i2 },
            { "relPath": "b.json", "stateKey": "DUP", "desiredSourcePath": bad_syntax },
            { "relPath": "c.json", "stateKey": "c", "group": "BadGroup", "desiredSourcePath": bad_i2 }
        ]
    }));
    let manifest_path = harness.root_path("manifest.json");

    let output = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(FLAG_FORMAT)
        .arg(FORMAT_JSON)
        .arg(CMD_VALIDATE)
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();
    let parsed: JsonValue = serde_json::from_slice(&output.stdout).unwrap();
    let codes: BTreeSet<&str> = parsed["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["code"].as_str().unwrap())
        .collect();

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        codes,
        BTreeSet::from([
            "desired_i2",
            "desired_syntax",
            "manifest_collision",
            "manifest_schema",
        ])
    );
}

#[test]
fn validate_rejects_state_dir_alone_and_emits_plain_stderr_for_syntax_and_io_errors() {
    let harness = Harness::new();
    let bad_syntax = harness.write_desired("b.json", "{broken");
    let missing_desired = harness.desired_path("absent.json");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "b.json", "stateKey": "b", "desiredSourcePath": bad_syntax },
            { "relPath": "m.json", "stateKey": "m", "desiredSourcePath": missing_desired }
        ]
    }));
    let manifest_path = harness.root_path("manifest.json");

    let rejected_state = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_VALIDATE)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--state-dir")
        .arg(harness.state_path(""))
        .output()
        .unwrap();
    let plain_errors = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_VALIDATE)
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();
    let stderr_text = String::from_utf8_lossy(&plain_errors.stderr);

    assert_eq!(rejected_state.status.code(), Some(2));
    assert_eq!(plain_errors.status.code(), Some(2));
    assert!(stderr_text.contains("error[desired_syntax]:"));
    assert!(stderr_text.contains("error[desired_io]:"));
}

#[test]
fn validate_json_omits_host_context_and_reports_target_count_and_sorted_groups() {
    let harness = Harness::new();
    let shell_desired = harness.write_desired("shell.json", "{\"shell\":2}\n");
    let editor_desired = harness.write_desired("editor.json", "{\"editor\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "shell.json", "stateKey": "shell", "group": "shell", "desiredSourcePath": shell_desired },
            { "relPath": "editor.json", "stateKey": "editor", "group": "editors", "desiredSourcePath": editor_desired }
        ]
    }));
    let manifest_path = harness.root_path("manifest.json");

    let output = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_VALIDATE)
        .arg(FLAG_FORMAT)
        .arg(FORMAT_JSON)
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();
    let parsed: JsonValue = serde_json::from_slice(&output.stdout).unwrap();

    assert!(parsed["context"]["home"].is_null());
    assert!(parsed["context"]["state_dir"].is_null());
    assert_eq!(parsed["target_count"], json!(2));
    assert_eq!(parsed["groups"], json!(["editors", "shell"]));
}

#[test]
fn validate_quiet_exits_zero_on_valid_manifest_and_writes_stderr_on_error() {
    let harness = Harness::new();
    let desired = harness.write_desired("only.json", "{\"ok\":true}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "only.json", "stateKey": "only", "desiredSourcePath": desired }]
    }));
    let manifest_path = harness.root_path("manifest.json");

    let quiet_ok = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_VALIDATE)
        .arg("-q")
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();
    fs::write(&manifest_path, "{broken").unwrap();
    let quiet_error = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_VALIDATE)
        .arg("-q")
        .arg("--manifest")
        .arg(&manifest_path)
        .output()
        .unwrap();

    assert_eq!(quiet_ok.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&quiet_ok.stdout), "");
    assert_eq!(quiet_error.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&quiet_error.stderr).contains("error[manifest_schema]:"));
}

#[test]
fn info_reports_broken_symlink_manifest_plain_stderr_and_ignores_ambient_xdg_under_home_flag() {
    let harness = Harness::new();
    let broken_manifest = harness.root_path("broken-manifest.json");
    symlink(harness.root_path("nowhere.json"), &broken_manifest).unwrap();
    let broken_plain = harness
        .cmd(&[CMD_INFO, "--manifest", broken_manifest.to_str().unwrap()])
        .no_manifest()
        .no_state_dir()
        .run();

    let ambient_xdg = harness.root_path("ambient-xdg");
    let isolated_info = harness
        .cmd(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON])
        .no_manifest()
        .no_state_dir()
        .env("XDG_CONFIG_HOME", ambient_xdg.to_str().unwrap())
        .env("XDG_STATE_HOME", ambient_xdg.to_str().unwrap())
        .run();
    let isolated_json: JsonValue = serde_json::from_str(&isolated_info.stdout).unwrap();

    assert_eq!(broken_plain.exit_code, 2);
    assert!(broken_plain.stderr.contains("error[manifest_io]:"));
    assert_eq!(isolated_info.exit_code, 0);
    assert_eq!(
        isolated_json["context"]["manifest"]["source"],
        json!("home_default")
    );
}

#[test]
fn epipe_on_drifted_check_preserves_exit_code_1() {
    let harness = Harness::new();
    let desired_fields: serde_json::Map<String, JsonValue> = (0..2500)
        .map(|index| {
            (
                format!("key_{index:04}"),
                json!("desired-value-padding-1234567890"),
            )
        })
        .collect();
    let live_fields: serde_json::Map<String, JsonValue> = (0..2500)
        .map(|index| {
            (
                format!("key_{index:04}"),
                json!("live-value-padding-0987654321"),
            )
        })
        .collect();
    let desired = harness.write_desired("big.json", &JsonValue::Object(desired_fields).to_string());
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "big.json", "stateKey": "big", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("big.json", &JsonValue::Object(live_fields).to_string());

    let mut child = Command::new(COHABITY_BIN)
        .current_dir(harness.home_dir())
        .arg(CMD_CHECK)
        .arg("--home")
        .arg(harness.home_dir())
        .arg("--manifest")
        .arg(harness.root_path("manifest.json"))
        .arg("--state-dir")
        .arg(harness.state_path(""))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

#[test]
fn validate_unreadable_manifest_emits_json_v2_manifest_io_diagnostic() {
    let harness = Harness::new();
    let missing_manifest = harness.root_path("missing-manifest.json");
    let output = Command::new(COHABITY_BIN)
        .env_clear()
        .args([
            CMD_VALIDATE,
            FLAG_FORMAT,
            FORMAT_JSON,
            "--manifest",
            missing_manifest.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let parsed: JsonValue = serde_json::from_slice(&output.stdout).unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(parsed["schema_version"], json!(2));
    assert_eq!(parsed["outcome"], json!("error"));
    assert_eq!(parsed["diagnostics"][0]["code"], json!("manifest_io"));
}

#[test]
fn json_usage_errors_emit_v2_envelope_with_usage_code() {
    let unknown = Command::new(COHABITY_BIN)
        .args([FLAG_FORMAT, FORMAT_JSON, CMD_STATUS, "--bogus-flag"])
        .output()
        .unwrap();
    let validate_home = Command::new(COHABITY_BIN)
        .args([CMD_VALIDATE, FLAG_FORMAT, FORMAT_JSON, "--home", "/tmp/h"])
        .output()
        .unwrap();
    let bare_reset = Command::new(COHABITY_BIN)
        .args([CMD_RESET, "--format=json"])
        .output()
        .unwrap();
    let unknown_json: JsonValue = serde_json::from_slice(&unknown.stdout).unwrap();
    let validate_json: JsonValue = serde_json::from_slice(&validate_home.stdout).unwrap();
    let reset_json: JsonValue = serde_json::from_slice(&bare_reset.stdout).unwrap();

    assert_eq!(unknown.status.code(), Some(2));
    assert_eq!(unknown_json["diagnostics"][0]["code"], json!("usage"));
    assert_eq!(validate_json["diagnostics"][0]["code"], json!("usage"));
    assert_eq!(reset_json["diagnostics"][0]["code"], json!("usage"));
}

#[test]
fn json_v2_distinguishes_literal_null_from_absent_key_in_conflict_and_patch() {
    let harness = Harness::new();
    let desired = harness.write_desired("nulls.json", "{\"keep\":1,\"nullable\":null}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "nulls.json", "stateKey": "nulls", "desiredSourcePath": desired }]
    }));
    harness.write_home_file("nulls.json", "{\"keep\":1}\n");

    let check_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let conflict = check_json["entries"][0]["condition"]["drift"]["conflicts"][0]
        .as_object()
        .unwrap();
    harness.must_run(&[CMD_RESET, "nulls.json"]);
    overwrite_desired(&desired, "{\"keep\":1,\"nullable\":null,\"added\":null}\n");
    let diff_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_DIFF, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let patch_op = diff_json["entries"][0]["condition"]["change"]["patch"][0]
        .as_object()
        .unwrap();

    assert!(!conflict.contains_key("base"));
    assert!(!conflict.contains_key("live"));
    assert_eq!(conflict.get("desired"), Some(&JsonValue::Null));
    assert_eq!(patch_op.get("value"), Some(&JsonValue::Null));
}

#[test]
fn remediation_next_step_round_trips_literal_tilde_and_leading_dash_via_state_key() {
    let harness = Harness::new();
    let desired_tilde = harness.write_desired("t.json", "{\"v\":1}\n");
    let desired_dash = harness.write_desired("d.json", "{\"v\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "~/tilde.json", "stateKey": "tilde-key", "desiredSourcePath": desired_tilde },
            { "relPath": "-dash.json", "stateKey": "dash-key", "desiredSourcePath": desired_dash }
        ]
    }));
    harness.write_home_file("~/tilde.json", "{\"v\":9}\n");
    harness.write_home_file("-dash.json", "{\"v\":9}\n");

    let check_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let argv: Vec<&str> = check_json["next_steps"][0]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    let replay = Command::new(COHABITY_BIN)
        .current_dir(harness.root_path(""))
        .args(&argv[1..])
        .output()
        .unwrap();

    assert!(argv.ends_with(&["-k", "tilde-key", "-k", "dash-key"]));
    assert_eq!(replay.status.code(), Some(0));
    assert_eq!(
        read_json(&harness.home_path("~/tilde.json")),
        json!({"v": 1})
    );
    assert_eq!(read_json(&harness.home_path("-dash.json")), json!({"v": 2}));
}

#[test]
fn path_selectors_are_cwd_relative_and_exact_unless_trailing_slash() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"v\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": ".config/app/settings.json", "stateKey": "settings", "desiredSourcePath": desired }
        ]
    }));
    let subdir = harness.home_path(".config/app");
    fs::create_dir_all(&subdir).unwrap();

    let bare_dir = harness.run(&[CMD_STATUS, ".config/app"]);
    let trailing_slash = harness.run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON, ".config/app/"]);
    let from_subdir = harness
        .cmd(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON, "settings.json"])
        .cwd(&subdir)
        .run();
    let subdir_json: JsonValue = serde_json::from_str(&from_subdir.stdout).unwrap();

    assert_eq!(bare_dir.exit_code, 2);
    assert_eq!(trailing_slash.exit_code, 0);
    assert_eq!(from_subdir.exit_code, 0);
    assert_eq!(
        subdir_json["entries"][0]["target"]["key"],
        json!("settings")
    );
}

#[test]
fn three_way_conflict_preserves_base_desired_live_and_shows_on_reset_dry_run() {
    let harness = Harness::new();
    let desired = harness.write_desired("app.json", "{\"theme\":\"base\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
    }));
    harness.must_run(&[CMD_APPLY]);
    overwrite_desired(&desired, "{\"theme\":\"desired\"}\n");
    harness.write_home_file("app.json", "{\"theme\":\"live\"}\n");

    let dry_json: JsonValue = serde_json::from_str(
        &harness
            .run(&[CMD_RESET, FLAG_DRY_RUN, FLAG_ALL, FLAG_FORMAT, FORMAT_JSON])
            .stdout,
    )
    .unwrap();
    let dry_plain = harness.run(&[CMD_RESET, FLAG_DRY_RUN, FLAG_ALL]);
    let conflict = &dry_json["entries"][0]["condition"]["drift"]["conflicts"][0];

    assert_eq!(conflict["base"], json!("base"));
    assert_eq!(conflict["desired"], json!("desired"));
    assert_eq!(conflict["live"], json!("live"));
    assert!(
        dry_plain
            .stdout
            .contains("base \"base\", desired \"desired\", live \"live\"")
    );
}

#[test]
fn info_json_preserves_manifest_collision_subject_without_duplicate_message() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"v\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "dup.json", "stateKey": "first", "desiredSourcePath": desired },
            { "relPath": "dup.json", "stateKey": "second", "desiredSourcePath": desired }
        ]
    }));

    let result = harness.run(&[CMD_INFO, FLAG_FORMAT, FORMAT_JSON]);
    let parsed: JsonValue = serde_json::from_str(&result.stdout).unwrap();

    assert_eq!(result.exit_code, 2);
    assert_eq!(
        parsed["manifest"],
        json!({ "kind": "defective", "defect": "invalid" })
    );
    assert_eq!(
        parsed["diagnostics"][0]["code"],
        json!("manifest_collision")
    );
    assert_eq!(
        parsed["diagnostics"][0]["subject"]["kind"],
        json!("manifest_entry")
    );
}

#[test]
fn bare_format_json_emits_usage_error_while_no_args_prints_help() {
    let bare = Command::new(COHABITY_BIN).output().unwrap();
    let json_only = Command::new(COHABITY_BIN)
        .args([FLAG_FORMAT, FORMAT_JSON])
        .output()
        .unwrap();
    let parsed: JsonValue = serde_json::from_slice(&json_only.stdout).unwrap();

    assert_eq!(bare.status.code(), Some(0));
    assert_eq!(json_only.status.code(), Some(2));
    assert_eq!(parsed["command"], JsonValue::Null);
    assert_eq!(parsed["diagnostics"][0]["code"], json!("usage"));
}

#[test]
fn prescan_usage_errors_handle_missing_flag_value_and_invalid_first_positional() {
    let missing_value = Command::new(COHABITY_BIN)
        .args([CMD_STATUS, "--manifest", FLAG_FORMAT, FORMAT_JSON])
        .output()
        .unwrap();
    let bogus_first = Command::new(COHABITY_BIN)
        .args(["bogus", CMD_STATUS, FLAG_FORMAT, FORMAT_JSON])
        .output()
        .unwrap();
    let missing_json: JsonValue = serde_json::from_slice(&missing_value.stdout).unwrap();
    let bogus_json: JsonValue = serde_json::from_slice(&bogus_first.stdout).unwrap();

    assert_eq!(missing_value.status.code(), Some(2));
    assert_eq!(missing_json["command"], json!(CMD_STATUS));
    assert_eq!(bogus_first.status.code(), Some(2));
    assert_eq!(bogus_json["command"], JsonValue::Null);
}

#[test]
fn prescan_clears_command_when_subcommand_flag_precedes_verb() {
    let subcommand_flag_before_verb = Command::new(COHABITY_BIN)
        .args(["--home", "/tmp/h", CMD_STATUS, FLAG_FORMAT, FORMAT_JSON])
        .output()
        .unwrap();
    let root_flag_json: JsonValue =
        serde_json::from_slice(&subcommand_flag_before_verb.stdout).unwrap();

    assert_eq!(subcommand_flag_before_verb.status.code(), Some(2));
    assert_eq!(root_flag_json["command"], JsonValue::Null);
    assert_eq!(root_flag_json["diagnostics"][0]["code"], json!("usage"));
}

#[test]
fn plain_validate_shows_i2_pointer_and_rejects_relative_home_env() {
    let harness = Harness::new();
    let desired = harness.write_desired("i2.json", "{\"editor\":{}}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "i2.json",
            "stateKey": "i2",
            "desiredSourcePath": desired,
            "guardedPaths": ["/editor/theme"]
        }]
    }));
    let plain_i2 = Command::new(COHABITY_BIN)
        .env_clear()
        .args([
            CMD_VALIDATE,
            "--manifest",
            harness.root_path("manifest.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let relative_home = Command::new(COHABITY_BIN)
        .env_clear()
        .env("HOME", "relative/dir")
        .args([CMD_VALIDATE, FLAG_FORMAT, FORMAT_JSON])
        .output()
        .unwrap();
    let relative_json: JsonValue = serde_json::from_slice(&relative_home.stdout).unwrap();

    assert_eq!(plain_i2.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&plain_i2.stderr).contains("(/editor/theme)"));
    assert_eq!(relative_home.status.code(), Some(2));
    assert_eq!(relative_json["diagnostics"][0]["code"], json!("location"));
}

#[test]
fn quiet_silences_healthy_info_and_pending_status() {
    let harness = Harness::new();
    let desired = harness.write_desired("pending.json", "{\"v\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "pending.json",
            "stateKey": "pending",
            "desiredSourcePath": desired
        }]
    }));
    let info_quiet = harness.run(&[CMD_INFO, "-q"]);
    let status_quiet = harness.run(&[CMD_STATUS, "-q"]);

    assert_eq!(info_quiet.exit_code, 0);
    assert_eq!(info_quiet.stdout, "");
    assert_eq!(status_quiet.exit_code, 0);
    assert_eq!(status_quiet.stdout, "");
}

#[test]
fn empty_host_cli_flags_emit_location_diagnostics_with_typed_subjects() {
    let harness = Harness::new();
    let desired = harness.write_desired("a.json", "{\"v\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "a.json", "stateKey": "a", "desiredSourcePath": desired }]
    }));

    let empty_home = Command::new(COHABITY_BIN)
        .env_clear()
        .args([FLAG_FORMAT, FORMAT_JSON, CMD_STATUS, "--home", ""])
        .output()
        .unwrap();
    let empty_manifest = Command::new(COHABITY_BIN)
        .env_clear()
        .args([FLAG_FORMAT, FORMAT_JSON, CMD_VALIDATE, "--manifest", ""])
        .output()
        .unwrap();
    let empty_state = harness
        .cmd(&[FLAG_FORMAT, FORMAT_JSON, CMD_STATUS])
        .state_dir(Path::new(""))
        .run();

    let home_json: JsonValue = serde_json::from_slice(&empty_home.stdout).unwrap();
    let manifest_json: JsonValue = serde_json::from_slice(&empty_manifest.stdout).unwrap();
    let state_json: JsonValue = serde_json::from_str(&empty_state.stdout).unwrap();

    assert_eq!(home_json["diagnostics"][0]["code"], json!("location"));
    assert_eq!(
        home_json["diagnostics"][0]["subject"]["kind"],
        json!("home")
    );
    assert_eq!(
        manifest_json["diagnostics"][0]["subject"]["kind"],
        json!("manifest")
    );
    assert_eq!(
        state_json["diagnostics"][0]["subject"]["kind"],
        json!("state_dir")
    );
}

#[test]
fn scoped_apply_ignores_unselected_fifo_and_protojson_casing_switch_converges_cleanly() {
    let harness = Harness::new();
    let desired_proto = harness.write_desired(
        "proto.json",
        "{\"userSettings\":{\"auto_compact\":false}}\n",
    );
    let desired_fifo = harness.write_desired("pipe.json", "{\"a\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            {
                "relPath": "proto.json",
                "stateKey": "proto",
                "aliasMode": "protojson",
                "guardedPaths": ["/userSettings"],
                "desiredSourcePath": desired_proto
            },
            {
                "relPath": "pipe.json",
                "stateKey": "pipe",
                "desiredSourcePath": desired_fifo
            }
        ]
    }));
    let fifo = harness.home_path("pipe.json");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo).status().unwrap();

    let first_apply = harness.run(&[CMD_APPLY, "-k", "proto"]);
    overwrite_desired(
        &desired_proto,
        "{\"userSettings\":{\"autoCompact\":true}}\n",
    );
    let casing_switch = harness.run(&[CMD_APPLY, "-k", "proto"]);

    assert!(mkfifo_status.success());
    assert_eq!(first_apply.exit_code, 0);
    assert_eq!(casing_switch.exit_code, 0);
    assert_eq!(
        read_json(&harness.home_path("proto.json")),
        json!({ "userSettings": { "autoCompact": true } })
    );
}

#[test]
fn native_binary_contended_flock_sigint_exits_130_silently_in_plain_mode() {
    let outcome = run_contended_flock_sigint(&[]);

    assert_eq!(outcome.exit_code, 130);
    assert_eq!(outcome.stdout, "");
    assert_eq!(outcome.stderr, "");
}

#[test]
fn native_binary_contended_flock_sigint_emits_v2_interrupted_json() {
    let outcome = run_contended_flock_sigint(&[FLAG_FORMAT, FORMAT_JSON]);
    let payload: JsonValue = serde_json::from_str(&outcome.stdout).unwrap();

    assert_eq!(outcome.exit_code, 130);
    assert_eq!(outcome.stderr, "");
    assert_eq!(payload["schema_version"], 2);
    assert_eq!(payload["outcome"], "interrupted");
}

#[test]
fn symlink_resolved_state_dir_overlap_fails_before_touching_state_dir() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"theme\":\"dark\"}\n");
    let app_dir = harness.home_path("app");
    fs::create_dir(&app_dir).unwrap();
    fs::set_permissions(&app_dir, Permissions::from_mode(0o755)).unwrap();
    symlink("app", harness.home_path("alias")).unwrap();
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "alias/cfg.json", "stateKey": "cfg", "desiredSourcePath": desired }]
    }));

    let overlap = harness
        .cmd(&[FLAG_FORMAT, FORMAT_JSON, CMD_APPLY])
        .state_dir(&app_dir)
        .run();
    let overlap_json: JsonValue = serde_json::from_str(&overlap.stdout).unwrap();

    assert_eq!(overlap.exit_code, 2);
    assert_eq!(overlap_json["diagnostics"][0]["code"], "target_collision");
    assert_eq!(dir_mode(&app_dir), 0o755);
    assert!(!app_dir.join("lock").exists());
}

#[test]
fn home_ancestor_state_dir_fails_before_chmodding_home() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", "{\"theme\":\"dark\"}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "cfg.json", "stateKey": "cfg", "desiredSourcePath": desired }]
    }));
    let ancestor_home = harness.root_path("baselines");
    fs::create_dir(&ancestor_home).unwrap();
    fs::set_permissions(&ancestor_home, Permissions::from_mode(0o755)).unwrap();

    let output = Command::new(COHABITY_BIN)
        .env_clear()
        .arg(CMD_APPLY)
        .arg("--home")
        .arg(&ancestor_home)
        .arg("--manifest")
        .arg(harness.root_path("manifest.json"))
        .arg("--state-dir")
        .arg(harness.root_path(""))
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr.contains("cannot be or contain the home root"));
    assert_eq!(dir_mode(&ancestor_home), 0o755);
    assert!(!harness.root_path("lock").exists());
}

#[test]
fn next_steps_replays_cleanly_under_chain_rename_and_partial_orphan_key_reuse() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", "{\"v\":1}\n");
    let desired_b = harness.write_desired("b.json", "{\"v\":2}\n");
    let desired_old = harness.write_desired("old.json", "{\"k\":1}\n");
    let desired_new = harness.write_desired("new.json", "{\"k\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "a.json", "stateKey": "k1", "desiredSourcePath": desired_a },
            { "relPath": "old.json", "stateKey": "reused", "guardedPaths": ["/k"], "desiredSourcePath": desired_old }
        ]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("b.json", "{\"v\":99}\n");
    harness.write_home_file("new.json", "{\"k\":99}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "a.json", "stateKey": "k2", "desiredSourcePath": desired_a },
            { "relPath": "b.json", "stateKey": "k1", "desiredSourcePath": desired_b },
            { "relPath": "new.json", "stateKey": "reused", "desiredSourcePath": desired_new }
        ]
    }));

    let check_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let argv: Vec<&str> = check_json["next_steps"][0]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    let replay = Command::new(COHABITY_BIN)
        .current_dir(harness.root_path(""))
        .args(&argv[1..])
        .output()
        .unwrap();

    assert_eq!(replay.status.code(), Some(0));
    assert_eq!(read_json(&harness.home_path("b.json")), json!({"v": 2}));
    assert_eq!(read_json(&harness.home_path("new.json")), json!({"k": 2}));
    assert!(harness.home_path("old.json").exists());
}

#[test]
fn non_mapping_routing_ancestor_halts_without_leakage() {
    let harness = Harness::new();
    let secret = "nonMapSecretPayloadNeverLeak";
    let desired = harness.write_desired(
        "partial.json",
        "{\"userSettings\":{\"theme\":\"dark\"},\"plugins\":{\"default\":true}}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "partial.json",
            "stateKey": "partial",
            "guardedPaths": ["/userSettings/theme"],
            "desiredSourcePath": desired
        }]
    }));
    harness.write_home_file("partial.json", "[1, 2, 3]\n");
    let root_check = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let root_json: JsonValue = serde_json::from_str(&root_check.stdout).unwrap();

    harness.write_home_file(
        "partial.json",
        &format!("{{\"keep\":true,\"userSettings\":\"{secret}\"}}\n"),
    );
    let nested_check = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let nested_json: JsonValue = serde_json::from_str(&nested_check.stdout).unwrap();

    assert_eq!(
        root_json["entries"][0]["condition"]["drift"],
        json!({ "kind": "non_mapping_ancestor", "pointer": "" })
    );
    assert_eq!(
        nested_json["entries"][0]["condition"]["drift"],
        json!({ "kind": "non_mapping_ancestor", "pointer": "/userSettings" })
    );
    assert!(!nested_check.contains_text(secret));
}

#[test]
fn non_mapping_routing_ancestor_reset_writes_0600_backup_and_preserves_siblings() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "partial.json",
        "{\"userSettings\":{\"theme\":\"dark\"},\"plugins\":{\"default\":true}}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "partial.json",
            "stateKey": "partial",
            "guardedPaths": ["/userSettings/theme"],
            "desiredSourcePath": desired
        }]
    }));
    let live_raw = "{\"keep\":true,\"userSettings\":42}\n";
    harness.write_home_file("partial.json", live_raw);

    let reset = harness.run(&[CMD_RESET, "-k", "partial"]);
    let backup = harness.home_path(&format!("partial.json{BACKUP_SUFFIX}"));

    assert_eq!(reset.exit_code, 0);
    assert_eq!(file_identity(&backup).mode, 0o600);
    assert_eq!(fs::read_to_string(&backup).unwrap(), live_raw);
    assert_eq!(
        read_json(&harness.home_path("partial.json")),
        json!({"keep": true, "userSettings": {"theme": "dark"}})
    );
}

#[test]
fn corrupt_partial_target_reset_preserves_skeleton_keys() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "partial.json",
        "{\"userSettings\":{\"theme\":\"dark\"},\"plugins\":{\"default\":true}}\n",
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "partial.json",
            "stateKey": "partial",
            "guardedPaths": ["/userSettings"],
            "desiredSourcePath": desired
        }]
    }));
    harness.write_home_file("partial.json", "{corrupt");

    let reset = harness.run(&[CMD_RESET, "-k", "partial"]);

    assert_eq!(reset.exit_code, 0);
    assert_eq!(
        read_json(&harness.home_path("partial.json")),
        json!({"userSettings": {"theme": "dark"}, "plugins": {"default": true}})
    );
}

#[test]
fn scope_collision_rejects_unselected_key_and_optional_deleted_drops_baseline() {
    let harness = Harness::new();
    let desired_opt = harness.write_desired("opt.json", "{\"opt\":1}\n");
    let desired_reclaim = harness.write_desired("reclaim.json", "{\"reclaim\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "opt.json",
            "stateKey": "k1",
            "createIfMissing": false,
            "desiredSourcePath": desired_opt
        }]
    }));
    harness.write_home_file("opt.json", "{\"opt\":1}\n");
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "opt.json", "stateKey": "k2", "createIfMissing": false, "desiredSourcePath": desired_opt },
            { "relPath": "reclaim.json", "stateKey": "k1", "desiredSourcePath": desired_reclaim }
        ]
    }));
    let collision = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON, "-k", "k1"]);
    let collision_json: JsonValue = serde_json::from_str(&collision.stdout).unwrap();
    fs::remove_file(harness.home_path("opt.json")).unwrap();
    harness.must_run(&[CMD_APPLY]);

    assert_eq!(collision.exit_code, 2);
    assert_eq!(
        collision_json["diagnostics"][0]["code"],
        json!("scope_collision")
    );
    assert!(!harness.state_path("baselines/k2.json").exists());
    assert!(harness.state_path("baselines/k1.json").exists());
}

#[test]
fn selectors_union_key_group_and_path() {
    let harness = Harness::new();
    let desired_x = harness.write_desired("x.json", "{\"x\":1}\n");
    let desired_y = harness.write_desired("y.json", "{\"y\":2}\n");
    let desired_z = harness.write_desired("z.json", "{\"z\":3}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "x.json", "stateKey": "kx", "group": "gx", "desiredSourcePath": desired_x },
            { "relPath": "y.json", "stateKey": "ky", "group": "gy", "desiredSourcePath": desired_y },
            { "relPath": "z.json", "stateKey": "kz", "group": "gz", "desiredSourcePath": desired_z }
        ]
    }));

    let union_apply = harness.run(&[CMD_APPLY, "-k", "kx", "-g", "gy", "z.json"]);

    assert_eq!(union_apply.exit_code, 0);
    assert!(harness.home_path("x.json").exists());
    assert!(harness.home_path("y.json").exists());
    assert!(harness.home_path("z.json").exists());
}

#[test]
fn selectors_fail_closed_on_partial_unmatched_without_touching_state() {
    let harness = Harness::new();
    let desired_only = harness.write_desired("only.json", "{\"only\":1}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{ "relPath": "only.json", "stateKey": "only", "desiredSourcePath": desired_only }]
    }));

    let partial_bad = harness.run(&[CMD_APPLY, "-k", "only", "-k", "missing"]);

    assert_eq!(partial_bad.exit_code, 2);
    assert!(!harness.home_path("only.json").exists());
    assert!(!harness.state_path("").exists());
}

#[test]
fn scoped_reclaim_of_case_differing_partial_orphan_key_leaves_clean_state() {
    let harness = Harness::new();
    let desired_old = harness.write_desired("old.json", "{\"managed\":{\"k\":1}}\n");
    let desired_new = harness.write_desired("new.json", "{\"v\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "old.json",
            "stateKey": "Shared",
            "guardedPaths": ["/managed"],
            "desiredSourcePath": desired_old
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "new.json",
            "stateKey": "shared",
            "desiredSourcePath": desired_new
        }]
    }));

    let scoped_apply = harness.run(&[CMD_APPLY, "-k", "shared"]);
    let followup_status = harness.run(&[CMD_STATUS]);

    assert_eq!(scoped_apply.exit_code, 0);
    assert_eq!(followup_status.exit_code, 0);
    assert!(harness.state_path("baselines/shared.json").exists());
    assert!(harness.home_path("old.json").exists());
}

#[test]
fn next_steps_replays_cleanly_for_optional_removed_and_case_differing_whole_orphan() {
    let harness = Harness::new();
    let desired_opt = harness.write_desired("opt.json", "{\"opt\":1}\n");
    let desired_old = harness.write_desired("old.json", "{\"old\":1}\n");
    let desired_reclaim = harness.write_desired("reclaim.json", "{\"v\":1}\n");
    let desired_app = harness.write_desired("app.json", "{\"v\":2}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "opt.json", "stateKey": "k1", "createIfMissing": false, "desiredSourcePath": desired_opt },
            { "relPath": "old.json", "stateKey": "App", "desiredSourcePath": desired_old }
        ]
    }));
    harness.write_home_file("opt.json", "{\"opt\":1}\n");
    harness.must_run(&[CMD_APPLY]);
    fs::remove_file(harness.home_path("opt.json")).unwrap();
    harness.write_home_file("reclaim.json", "{\"v\":99}\n");
    harness.write_home_file("app.json", "{\"v\":99}\n");
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            { "relPath": "opt.json", "stateKey": "k2", "createIfMissing": false, "desiredSourcePath": desired_opt },
            { "relPath": "reclaim.json", "stateKey": "k1", "desiredSourcePath": desired_reclaim },
            { "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired_app }
        ]
    }));

    let check_json: JsonValue =
        serde_json::from_str(&harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]).stdout).unwrap();
    let argv: Vec<&str> = check_json["next_steps"][0]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    let replay = Command::new(COHABITY_BIN)
        .current_dir(harness.home_dir())
        .args(&argv[1..])
        .output()
        .unwrap();

    assert_eq!(replay.status.code(), Some(0));
    assert_eq!(
        read_json(&harness.home_path("reclaim.json")),
        json!({"v": 1})
    );
    assert_eq!(read_json(&harness.home_path("app.json")), json!({"v": 2}));
    assert!(!harness.home_path("old.json").exists());
}

#[test]
fn set_paths_order_only_diff_is_zero_write_and_sibling_write_restores_desired_order() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "cfg.json",
        r#"{"userSettings":{"allowList":["alpha","beta"],"themeMode":"dark"}}"#,
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "aliasMode": "protojson",
            "guardedPaths": ["/userSettings"],
            "runtimePaths": ["/userSettings/localHost"],
            "setPaths": ["/userSettings/allowList"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file(
        "cfg.json",
        r#"{"sibling":"keep","user_settings":{"allow_list":["beta","alpha","beta"],"local_host":"box","theme_mode":"dark"}}"#,
    );
    let target = harness.home_path("cfg.json");
    fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
    let before = set_past_mtime(&target);

    let seed = harness.run(&[CMD_APPLY]);
    let after_seed = file_identity(&target);
    overwrite_desired(
        &desired,
        r#"{"userSettings":{"allowList":["alpha","beta"],"themeMode":"light"}}"#,
    );
    let update = harness.run(&[CMD_APPLY]);
    let written = read_json(&target);

    assert_eq!(seed.exit_code, 0);
    assert_eq!(after_seed, before);
    assert_eq!(update.exit_code, 0);
    assert_eq!(
        written,
        json!({
            "sibling": "keep",
            "userSettings": {
                "allowList": ["alpha", "beta"],
                "localHost": "box",
                "themeMode": "light",
            }
        })
    );
}

#[test]
fn set_paths_three_way_merges_and_halts_with_untruncated_set_conflict() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"allow":["a","b"],"ask":["x","y"]}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "setPaths": ["/allow"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", r#"{"allow":["b","a"],"ask":["x","y"]}"#);
    overwrite_desired(&desired, r#"{"allow":["a","c"],"ask":["x","y"]}"#);
    harness.must_run(&[CMD_APPLY]);
    let merged_disk: JsonValue =
        serde_json::from_str(&fs::read_to_string(harness.home_path("cfg.json")).unwrap()).unwrap();

    let long_grant = format!("exec:{}", "k".repeat(120));
    harness.write_home_file(
        "cfg.json",
        &json!({"allow": ["a", &long_grant, &long_grant], "ask": ["x", "y"]}).to_string(),
    );
    let plain_drift = harness.run(&[CMD_CHECK]);
    let json_drift = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let parsed: JsonValue = serde_json::from_str(&json_drift.stdout).unwrap();

    assert_eq!(merged_disk["allow"], json!(["a", "c"]));
    assert_eq!(plain_drift.exit_code, 1);
    assert!(
        plain_drift
            .stdout
            .contains(&format!("  + /allow: extra \"{long_grant}\"\n"))
    );
    assert_eq!(
        parsed["entries"][0]["condition"]["drift"]["conflicts"],
        json!([{
            "kind": "set",
            "pointer": "/allow",
            "base_covered": true,
            "missing": ["c"],
            "extra": [long_grant],
        }])
    );
}

#[test]
fn set_paths_validate_reports_duplicate_and_null_pointers() {
    let harness = Harness::new();
    let bad_desired = harness.write_desired("bad.json", r#"{"allow":[1,1.0,null]}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "setPaths": ["/allow"],
            "desiredSourcePath": bad_desired,
        }]
    }));
    let invalid = harness
        .cmd(&[CMD_VALIDATE, FLAG_FORMAT, FORMAT_JSON])
        .home_env()
        .no_state_dir()
        .run();
    let parsed_invalid: JsonValue = serde_json::from_str(&invalid.stdout).unwrap();
    let summary: Vec<(&str, &str)> = parsed_invalid["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["code"].as_str().unwrap(),
                entry["pointer"].as_str().unwrap(),
            )
        })
        .collect();

    assert_eq!(invalid.exit_code, 2);
    assert_eq!(
        summary,
        vec![("desired_i2", "/allow/1"), ("desired_i2", "/allow/2")]
    );
}

#[test]
fn set_paths_aligned_null_live_reports_value_conflict_at_set_pointer() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"allow":["a","b"]}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "setPaths": ["/allow"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file("cfg.json", r#"{"allow":["a",null]}"#);
    let live_null = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let parsed: JsonValue = serde_json::from_str(&live_null.stdout).unwrap();

    assert_eq!(live_null.exit_code, 1);
    assert_eq!(
        parsed["entries"][0]["condition"]["drift"]["conflicts"],
        json!([{
            "kind": "value",
            "pointer": "/allow",
            "base_covered": false,
            "desired": ["a", "b"],
            "live": ["a", null],
        }])
    );
}

#[test]
fn set_paths_retired_orphan_unlinks_when_reordered_and_halts_on_extra() {
    let harness = Harness::new();
    let desired = harness.write_desired("old.json", r#"{"allow":["a","b"]}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "old.json",
            "stateKey": "old",
            "setPaths": ["/allow"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({"version": 2, "files": []}));
    harness.write_home_file("old.json", r#"{"allow":["b","a","extra"]}"#);
    let drifted = harness.run(&[CMD_APPLY]);
    let kept_when_drifted = harness.home_path("old.json").exists();

    harness.write_home_file("old.json", r#"{"allow":["b","a","a"]}"#);
    let unlinked = harness.run(&[CMD_APPLY]);

    assert_eq!(drifted.exit_code, 1);
    assert!(kept_when_drifted);
    assert_eq!(unlinked.exit_code, 0);
    assert!(!harness.home_path("old.json").exists());
}

#[test]
fn ignore_pins_set_entries_loudly_and_shows_untruncated_diff() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a","b"],"theme":"dark"}"#);
    let long_temp = format!("exec:{}", "t".repeat(110));
    fixture.harness.write_home_file(
        "cfg.json",
        &json!({"allow": ["a", &long_temp], "theme": "dark"}).to_string(),
    );
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);

    let status = fixture.harness.run(&[CMD_STATUS]);
    let check = fixture.harness.run(&[CMD_CHECK]);
    let diff = fixture.harness.run(&[CMD_DIFF]);
    let quiet_diff = fixture.harness.run(&[CMD_DIFF, "-q"]);
    let diff_lines: Vec<&str> = diff.stdout.lines().collect();
    let expected_add = format!("  ignored /allow: + \"{long_temp}\"");
    assert_eq!(status.stdout, "cfg.json: clean (2 ignored)\n");
    assert_eq!(check.stdout, "");
    assert_eq!(
        diff_lines,
        vec![
            "cfg.json: clean (2 ignored)",
            expected_add.as_str(),
            "  ignored /allow: - \"b\"",
        ]
    );
    assert_eq!(quiet_diff.stdout, "");
}

#[test]
fn ignore_only_diff_and_check_exit_zero_and_root_pointer_works() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"["a"]"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "setPaths": [""],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", r#"["a","temp"]"#);
    harness.must_run(&[CMD_IGNORE, "-k", "cfg", "-p", ""]);
    let diff = harness.run(&[CMD_DIFF]);
    let check = harness.run(&[CMD_CHECK]);
    let unmatched = harness.run(&[CMD_IGNORE, "-k", "cfg", "-p", "", FLAG_FORMAT, FORMAT_JSON]);

    assert_eq!(diff.exit_code, 0);
    assert_eq!(check.exit_code, 0);
    assert_eq!(unmatched.exit_code, 2);
}

#[test]
fn ignore_auto_retires_when_promoted_without_rewriting_target() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a","b"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"dark"}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);

    overwrite_desired(&fixture.desired, r#"{"allow":["a","temp"],"theme":"dark"}"#);
    let target = fixture.harness.home_path("cfg.json");
    let before = set_past_mtime(&target);
    let retired = fixture.harness.run(&[CMD_APPLY]);
    let after = file_identity(&target);
    let baseline = read_json(&fixture.harness.state_path("baselines/cfg.json"));

    assert_eq!(retired.exit_code, 0);
    assert_eq!(retired.stdout, "All 1 target clean.\n");
    assert_eq!(after.mtime, before.mtime);
    assert_eq!(baseline["ignores"], json!([]));
}

#[test]
fn ignore_update_keeps_desired_base_and_reports_active_ignores_json() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a","b"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"dark"}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);

    overwrite_desired(
        &fixture.desired,
        r#"{"allow":["a","b","c"],"theme":"light"}"#,
    );
    let updated = fixture.harness.run(&[CMD_APPLY]);
    let written = read_json(&fixture.harness.home_path("cfg.json"));
    let baseline = read_json(&fixture.harness.state_path("baselines/cfg.json"));
    let status_json: JsonValue = serde_json::from_str(
        &fixture
            .harness
            .run(&[CMD_STATUS, FLAG_FORMAT, FORMAT_JSON])
            .stdout,
    )
    .unwrap();

    assert_eq!(updated.stdout, "cfg.json: updated (2 ignored)\n");
    assert_eq!(
        written,
        json!({"allow": ["a", "c", "temp"], "theme": "light"})
    );
    assert_eq!(baseline["base"]["allow"], json!(["a", "b", "c"]));
    assert_eq!(
        status_json["entries"][0]["active_ignores"],
        json!([
            {"kind": "set_add", "pointer": "/allow", "value": "temp"},
            {"kind": "set_remove", "pointer": "/allow", "value": "b"},
        ])
    );
}

#[test]
fn ignore_new_extra_still_halts_and_preserves_base_during_pending_update() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"dark"}"#);
    overwrite_desired(&fixture.desired, r#"{"allow":["a"],"theme":"light"}"#);
    let check_json: JsonValue = serde_json::from_str(
        &fixture
            .harness
            .run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON])
            .stdout,
    )
    .unwrap();
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    let baseline_after_ignore = read_json(&fixture.harness.state_path("baselines/cfg.json"));

    fixture.harness.write_home_file(
        "cfg.json",
        r#"{"allow":["a","temp","sneaky"],"theme":"dark"}"#,
    );
    let halted = fixture.harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let halted_json: JsonValue = serde_json::from_str(&halted.stdout).unwrap();

    assert_eq!(check_json["next_steps"][1]["action"], "ignore");
    assert_eq!(baseline_after_ignore["base"]["theme"], "dark");
    assert_eq!(halted.exit_code, 1);
    assert_eq!(
        halted_json["entries"][0]["condition"]["drift"]["conflicts"][0]["extra"],
        json!(["sneaky"])
    );
}

#[test]
fn ignore_value_pin_survives_sibling_update_and_invalidates_on_change() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "cfg.json",
        r#"{"userSettings":{"allow":["a"],"themeMode":"dark","items":[{"name":"v1"}],"hole":"seed"}}"#,
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "aliasMode": "protojson",
            "guardedPaths": ["/userSettings"],
            "runtimePaths": ["/userSettings/hole"],
            "setPaths": ["/userSettings/allow"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file(
        "cfg.json",
        r#"{"user_settings":{"allow":["a","temp"],"theme_mode":"light","items":[{"name":"local"}],"hole":"live-secret"}}"#,
    );
    harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);

    overwrite_desired(
        &desired,
        r#"{"userSettings":{"allow":["a"],"themeMode":"dark","fontSize":14,"items":[{"name":"v1"}],"hole":"seed"}}"#,
    );
    let sibling_apply = harness.run(&[CMD_APPLY]);
    let after_sibling = read_json(&harness.home_path("cfg.json"));

    overwrite_desired(
        &desired,
        r#"{"userSettings":{"allow":["a"],"themeMode":"solarized","fontSize":14,"items":[{"name":"v1"}],"hole":"seed"}}"#,
    );
    let invalidated = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let parsed: JsonValue = serde_json::from_str(&invalidated.stdout).unwrap();

    assert_eq!(sibling_apply.exit_code, 0);
    assert_eq!(
        after_sibling["userSettings"],
        json!({"allow": ["a", "temp"], "fontSize": 14, "hole": "live-secret", "items": [{"name": "local"}], "themeMode": "light"})
    );
    assert_eq!(invalidated.exit_code, 1);
    assert_eq!(
        parsed["entries"][0]["condition"]["drift"]["conflicts"][0]["pointer"],
        "/userSettings/themeMode"
    );
}

#[test]
fn ignore_pointer_filter_clear_and_dry_run_preserve_unselected_entries() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"light"}"#);

    fixture
        .harness
        .must_run(&[CMD_IGNORE, FLAG_DRY_RUN, "-k", "cfg"]);
    let after_dry = fixture.harness.run(&[CMD_CHECK]);
    fixture
        .harness
        .must_run(&[CMD_IGNORE, "-k", "cfg", "-p", "/theme"]);
    let partial_json: JsonValue = serde_json::from_str(
        &fixture
            .harness
            .run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON])
            .stdout,
    )
    .unwrap();
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    fixture
        .harness
        .must_run(&[CMD_IGNORE, "--clear", "-k", "cfg", "-p", "/theme"]);
    let after_clear_json: JsonValue = serde_json::from_str(
        &fixture
            .harness
            .run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON])
            .stdout,
    )
    .unwrap();

    assert_eq!(after_dry.exit_code, 1);
    assert_eq!(
        partial_json["entries"][0]["condition"]["drift"]["conflicts"][0]["pointer"],
        "/allow"
    );
    assert_eq!(
        after_clear_json["entries"][0]["condition"]["drift"]["conflicts"][0]["pointer"],
        "/theme"
    );
    assert_eq!(
        after_clear_json["entries"][0]["active_ignores"],
        json!([{"kind": "set_add", "pointer": "/allow", "value": "temp"}])
    );
}

#[test]
fn ignore_reset_writes_0600_backup_and_restores_desired() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"theme":"dark"}"#);
    let drifted_body = r#"{"allow":["a","temp"],"theme":"light"}"#;
    fixture.harness.write_home_file("cfg.json", drifted_body);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    fixture.harness.must_run(&[CMD_RESET, "-k", "cfg"]);
    let backup = fixture
        .harness
        .home_path(&format!("cfg.json{BACKUP_SUFFIX}"));
    let backup_body = fs::read_to_string(&backup).unwrap();
    let backup_mode = file_identity(&backup).mode;
    let restored = read_json(&fixture.harness.home_path("cfg.json"));
    let baseline = read_json(&fixture.harness.state_path("baselines/cfg.json"));

    assert_eq!(backup_mode, 0o600);
    assert_eq!(backup_body, drifted_body);
    assert_eq!(restored, json!({"allow": ["a"], "theme": "dark"}));
    assert_eq!(baseline["ignores"], json!([]));
}

#[test]
fn ignore_rejects_missing_baseline_unmatched_pointer_null_item_and_parse_error() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"allow":["a"]}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "setPaths": ["/allow"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file("cfg.json", r#"{"allow":["a","x"]}"#);
    let no_baseline = harness.run(&[CMD_IGNORE, "-k", "cfg", FLAG_FORMAT, FORMAT_JSON]);
    harness.must_run(&[CMD_RESET, "-k", "cfg"]);
    let unmatched = harness.run(&[
        CMD_IGNORE,
        "-k",
        "cfg",
        "-p",
        "/nope",
        FLAG_FORMAT,
        FORMAT_JSON,
    ]);
    harness.write_home_file("cfg.json", r#"{"allow":["a",null]}"#);
    let live_null = harness.run(&[CMD_IGNORE, "-k", "cfg", FLAG_FORMAT, FORMAT_JSON]);
    harness.write_home_file("cfg.json", "{broken");
    let parse_error = harness.run(&[CMD_IGNORE, "-k", "cfg", FLAG_FORMAT, FORMAT_JSON]);
    let code_of = |output: &support::CommandResult| {
        let parsed: JsonValue = serde_json::from_str(&output.stdout).unwrap();
        (
            output.exit_code,
            parsed["diagnostics"][0]["code"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    };

    assert_eq!(code_of(&no_baseline), (2, "selector_ineligible".to_owned()));
    assert_eq!(code_of(&unmatched), (2, "selector_unmatched".to_owned()));
    assert_eq!(code_of(&live_null), (2, "selector_ineligible".to_owned()));
    assert_eq!(code_of(&parse_error), (2, "selector_ineligible".to_owned()));
}

#[test]
fn ignore_reset_clears_stale_ignore_without_backup() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"dark"}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a"],"theme":"dark"}"#);
    fixture.harness.must_run(&[CMD_RESET, "-k", "cfg"]);
    let backup = fixture
        .harness
        .home_path(&format!("cfg.json{BACKUP_SUFFIX}"));
    let baseline = read_json(&fixture.harness.state_path("baselines/cfg.json"));

    assert!(!backup.exists());
    assert_eq!(baseline["ignores"], json!([]));
}

#[test]
fn ignore_rejects_codec_mismatch_non_mapping_and_ambiguous_alias() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"userSettings":{"themeMode":"dark"}}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/userSettings"],
            "aliasMode": "protojson",
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", "42");
    let non_mapping = harness.run(&[CMD_IGNORE, "-k", "cfg"]);
    harness.write_home_file(
        "cfg.json",
        r#"{"userSettings":{"themeMode":"dark","theme_mode":"light"}}"#,
    );
    let ambiguous = harness.run(&[CMD_IGNORE, "-k", "cfg"]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/userSettings"],
            "aliasMode": "none",
            "desiredSourcePath": desired,
        }]
    }));
    let alias_mismatch = harness.run(&[CMD_IGNORE, "-k", "cfg"]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/userSettings"],
            "aliasMode": "protojson",
            "format": "jsonc",
            "desiredSourcePath": desired,
        }]
    }));
    let format_mismatch = harness.run(&[CMD_IGNORE, "-k", "cfg"]);

    assert_eq!(non_mapping.exit_code, 2);
    assert_eq!(ambiguous.exit_code, 2);
    assert_eq!(alias_mismatch.exit_code, 2);
    assert_eq!(format_mismatch.exit_code, 2);
}

#[test]
fn ignore_partial_clear_on_broken_file_keeps_other_and_full_clear_preserves_bytes() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"light"}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    fixture.harness.write_home_file("cfg.json", "{broken");
    let partial_clear = fixture
        .harness
        .run(&[CMD_IGNORE, "--clear", "-k", "cfg", "-p", "/theme"]);
    let full_clear = fixture.harness.run(&[CMD_IGNORE, "--clear", "-k", "cfg"]);
    let baseline_cleared = read_json(&fixture.harness.state_path("baselines/cfg.json"));
    let broken_body = fs::read_to_string(fixture.harness.home_path("cfg.json")).unwrap();

    assert!(
        partial_clear
            .stdout
            .contains("cfg.json: ignores updated (1 stored)\n")
    );
    assert_eq!(full_clear.exit_code, 0);
    assert_eq!(baseline_cleared["ignores"], json!([]));
    assert_eq!(broken_body, "{broken");
}

#[test]
fn ignore_rejects_retired_orphan_and_orphan_apply_disregards_waiver() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"theme":"dark"}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme":"dark"}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    fixture
        .harness
        .write_manifest(&json!({"version": 2, "files": []}));
    let orphan_ignore = fixture
        .harness
        .run(&[CMD_IGNORE, "-k", "cfg", FLAG_FORMAT, FORMAT_JSON]);
    let orphan_apply = fixture.harness.run(&[CMD_APPLY]);

    assert_eq!(orphan_ignore.exit_code, 2);
    assert!(orphan_ignore.stdout.contains("selector_ineligible"));
    assert_eq!(orphan_apply.exit_code, 1);
    assert!(fixture.harness.home_path("cfg.json").exists());
}

#[test]
fn ignore_array_unaligned_shift_replaces_active_child_and_pins_desired() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"arr":[1,2,3,4]}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a"],"arr":[9,2,3,4]}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);

    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a"],"arr":[9,3,4,2]}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    let status = fixture.harness.run(&[CMD_CHECK]);
    let baseline = read_json(&fixture.harness.state_path("baselines/cfg.json"));

    assert_eq!(status.exit_code, 0);
    assert_eq!(
        baseline["ignores"],
        json!([
            {"kind": "value", "pointer": "/arr", "desired": [1, 2, 3, 4], "live": [9, 3, 4, 2]},
        ])
    );
}

#[test]
fn ignore_map_parent_deletion_supersedes_child_ignore_cleanly() {
    let fixture = AllowFixture::seeded(r#"{"allow":["a"],"parent":{"child":1}}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a"],"parent":{"child":2}}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);

    fixture
        .harness
        .write_home_file("cfg.json", r#"{"allow":["a"]}"#);
    fixture.harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    let status = fixture.harness.run(&[CMD_CHECK]);
    let baseline = read_json(&fixture.harness.state_path("baselines/cfg.json"));

    assert_eq!(status.exit_code, 0);
    assert_eq!(
        baseline["ignores"],
        json!([
            {"kind": "value", "pointer": "/parent", "desired": {"child": 1}},
        ])
    );
}

#[test]
fn ignore_rejects_widened_routing_to_guarded_absent_parent_and_omits_next_step() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"a":{"b":1}}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/a/b"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/a"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.write_home_file("cfg.json", "{}");
    let check = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let check_json: JsonValue = serde_json::from_str(&check.stdout).unwrap();
    let ignored = harness.run(&[CMD_IGNORE, "-k", "cfg", FLAG_FORMAT, FORMAT_JSON]);
    let ignored_json: JsonValue = serde_json::from_str(&ignored.stdout).unwrap();
    let baseline = read_json(&harness.state_path("baselines/cfg.json"));

    let actions: Vec<&str> = check_json["next_steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["action"].as_str().unwrap())
        .collect();

    assert_eq!(actions, vec!["reset"]);
    assert_eq!(ignored.exit_code, 2);
    assert_eq!(
        ignored_json["diagnostics"][0]["code"],
        "selector_ineligible"
    );
    assert_eq!(baseline["ignores"], json!([]));
}

#[test]
fn ignore_set_path_does_not_alias_live_array_element() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"arr":{"0":["a"]}}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": [""],
            "setPaths": ["/arr/0"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", r#"{"arr":{"0":["a","x"]}}"#);
    harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    harness.write_home_file("cfg.json", r#"{"arr":[["a","x"]]}"#);
    let check = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let check_json: JsonValue = serde_json::from_str(&check.stdout).unwrap();
    let entry = &check_json["entries"][0];

    assert_eq!(check.exit_code, 1);
    assert!(entry.get("active_ignores").is_none());
    assert_eq!(
        entry["condition"]["drift"]["conflicts"][0]["pointer"],
        "/arr"
    );
    assert_eq!(
        entry["condition"]["drift"]["conflicts"][0]["desired"],
        json!({"0": ["a"]})
    );
}

#[test]
fn ignore_deleted_multi_segment_guarded_leaf_is_zero_write_when_routing_absent() {
    let harness = Harness::new();
    let desired = harness.write_desired("cfg.json", r#"{"a":{"b":1,"skeleton":true},"x":1}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "guardedPaths": ["/a/b", "/x"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", r#"{"keep":true,"x":1}"#);
    harness.must_run(&[CMD_IGNORE, "-k", "cfg"]);
    let diff = harness.run(&[CMD_DIFF]);

    overwrite_desired(&desired, r#"{"a":{"b":1,"skeleton":true},"x":2}"#);
    harness.must_run(&[CMD_APPLY]);
    let on_disk = read_json(&harness.home_path("cfg.json"));

    assert_eq!(diff.exit_code, 0);
    assert_eq!(on_disk, json!({"keep": true, "x": 2}));
}

#[test]
fn ignore_rejects_top_level_empty_key_and_omits_from_next_steps() {
    let fixture = AllowFixture::seeded(r#"{"":1,"allow":["a"]}"#);
    fixture
        .harness
        .write_home_file("cfg.json", r#"{"":2,"allow":["a"]}"#);
    let check = fixture.harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    let check_json: JsonValue = serde_json::from_str(&check.stdout).unwrap();
    let ignored = fixture
        .harness
        .run(&[CMD_IGNORE, "-k", "cfg", FLAG_FORMAT, FORMAT_JSON]);
    let ignored_json: JsonValue = serde_json::from_str(&ignored.stdout).unwrap();
    let actions: Vec<&str> = check_json["next_steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["action"].as_str().unwrap())
        .collect();

    assert_eq!(check.exit_code, 1);
    assert_eq!(actions, vec!["reset"]);
    assert_eq!(ignored.exit_code, 2);
    assert_eq!(
        ignored_json["diagnostics"][0]["code"],
        "selector_ineligible"
    );
}

#[test]
fn ignore_updates_renamed_state_key_in_place_without_scope_collision() {
    let harness = Harness::new();
    let desired_a = harness.write_desired("a.json", r#"{"k":1}"#);
    let desired_b = harness.write_desired("b.json", r#"{"m":1}"#);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            {"relPath": "a.json", "stateKey": "alpha", "desiredSourcePath": desired_a},
            {"relPath": "b.json", "stateKey": "beta", "desiredSourcePath": desired_b},
        ]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_manifest(&json!({
        "version": 2,
        "files": [
            {"relPath": "a.json", "stateKey": "beta", "desiredSourcePath": desired_a},
            {"relPath": "b.json", "stateKey": "gamma", "desiredSourcePath": desired_b},
        ]
    }));
    harness.write_home_file("a.json", r#"{"k":2}"#);
    let ignored = harness.run(&[CMD_IGNORE, "-k", "beta"]);
    let alpha_baseline = read_json(&harness.state_path("baselines/alpha.json"));
    let beta_baseline = read_json(&harness.state_path("baselines/beta.json"));

    assert_eq!(ignored.exit_code, 0);
    assert_eq!(alpha_baseline["state_key"], "alpha");
    assert_eq!(alpha_baseline["ignores"].as_array().unwrap().len(), 1);
    assert_eq!(beta_baseline["rel_path"], "b.json");
}

#[test]
fn ignore_handles_protojson_snake_pointer_escaped_pointer_live_invalidation_and_revert() {
    let harness = Harness::new();
    let desired = harness.write_desired(
        "cfg.json",
        r#"{"allow":["a"],"themeMode":"dark","a/b~c":null}"#,
    );
    harness.write_manifest(&json!({
        "version": 2,
        "files": [{
            "relPath": "cfg.json",
            "stateKey": "cfg",
            "aliasMode": "protojson",
            "setPaths": ["/allow"],
            "desiredSourcePath": desired,
        }]
    }));
    harness.must_run(&[CMD_APPLY]);
    harness.write_home_file("cfg.json", r#"{"allow":["a","temp"],"theme_mode":"light"}"#);
    harness.must_run(&[
        CMD_IGNORE,
        "-k",
        "cfg",
        "-p",
        "/theme_mode",
        "-p",
        "/a~1b~0c",
    ]);
    let after_partial = harness.run(&[CMD_CHECK, FLAG_FORMAT, FORMAT_JSON]);
    harness.must_run(&[CMD_IGNORE, "-k", "cfg", "-p", "/allow"]);

    harness.write_home_file("cfg.json", r#"{"allow":["a"],"theme_mode":"light"}"#);
    harness.must_run(&[CMD_APPLY]);
    let after_revert = read_json(&harness.state_path("baselines/cfg.json"));

    harness.write_home_file("cfg.json", r#"{"allow":["a"],"theme_mode":"nord"}"#);
    let after_live_change = harness.run(&[CMD_CHECK]);

    assert_eq!(after_partial.exit_code, 1);
    assert_eq!(after_revert["ignores"].as_array().unwrap().len(), 2);
    assert_eq!(after_live_change.exit_code, 1);
}

#[cfg(test)]
mod support {
    use std::ffi::OsString;
    use std::fs::{self, File};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant, SystemTime};

    use rustix::fs::{FlockOperation, flock};
    use rustix::process::{Pid, Signal, kill_process};
    use serde_json::{Value as JsonValue, json};
    use tempfile::TempDir;

    pub const COHABITY_BIN: &str = env!("CARGO_BIN_EXE_cohabity");
    pub const CMD_STATUS: &str = "status";
    pub const CMD_DIFF: &str = "diff";
    pub const CMD_CHECK: &str = "check";
    pub const CMD_APPLY: &str = "apply";
    pub const CMD_RESET: &str = "reset";
    pub const CMD_IGNORE: &str = "ignore";
    pub const CMD_INFO: &str = "info";
    pub const CMD_VALIDATE: &str = "validate";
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

    pub struct AllowFixture {
        pub harness: Harness,
        pub desired: PathBuf,
    }

    impl AllowFixture {
        pub fn seeded(initial_desired: &str) -> Self {
            let harness = Harness::new();
            let desired = harness.write_desired("cfg.json", initial_desired);
            harness.write_manifest(&json!({
                "version": 2,
                "files": [{
                    "relPath": "cfg.json",
                    "stateKey": "cfg",
                    "setPaths": ["/allow"],
                    "desiredSourcePath": desired,
                }]
            }));
            harness.must_run(&[CMD_APPLY]);
            Self { harness, desired }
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
            self.cmd(args).run()
        }

        pub fn must_run(&self, args: &[&str]) {
            let outcome = self.run(args);
            assert_eq!(
                outcome.exit_code, 0,
                "setup run {args:?} failed (stdout={:?}, stderr={:?})",
                outcome.stdout, outcome.stderr
            );
        }

        pub fn cmd<'a>(&'a self, args: &'a [&'a str]) -> CmdBuilder<'a> {
            CmdBuilder {
                args,
                cwd: &self.home,
                home: &self.home,
                home_flag: true,
                home_env: false,
                manifest_flag: Some(&self.manifest),
                state_dir_flag: Some(&self.state),
                extra_env: Vec::new(),
            }
        }
    }

    pub struct CmdBuilder<'a> {
        args: &'a [&'a str],
        cwd: &'a Path,
        home: &'a Path,
        home_flag: bool,
        home_env: bool,
        manifest_flag: Option<&'a Path>,
        state_dir_flag: Option<&'a Path>,
        extra_env: Vec<(&'a str, &'a str)>,
    }

    impl<'a> CmdBuilder<'a> {
        pub const fn cwd(mut self, dir: &'a Path) -> Self {
            self.cwd = dir;
            self
        }

        pub const fn state_dir(mut self, dir: &'a Path) -> Self {
            self.state_dir_flag = Some(dir);
            self
        }

        pub const fn no_state_dir(mut self) -> Self {
            self.state_dir_flag = None;
            self
        }

        pub const fn no_manifest(mut self) -> Self {
            self.manifest_flag = None;
            self
        }

        pub const fn home_env(mut self) -> Self {
            self.home_flag = false;
            self.home_env = true;
            self
        }

        pub fn env(mut self, key: &'a str, value: &'a str) -> Self {
            self.extra_env.push((key, value));
            self
        }

        pub fn run(self) -> CommandResult {
            let mut cmd = Command::new(COHABITY_BIN);
            cmd.env_clear();
            cmd.current_dir(self.cwd);
            if self.home_env {
                cmd.env("HOME", self.home);
            }
            for (key, value) in self.extra_env {
                cmd.env(key, value);
            }
            let mut host_flags = Vec::new();
            if self.home_flag {
                host_flags.push(OsString::from("--home"));
                host_flags.push(self.home.as_os_str().to_os_string());
            }
            if let Some(manifest) = self.manifest_flag {
                host_flags.push(OsString::from("--manifest"));
                host_flags.push(manifest.as_os_str().to_os_string());
            }
            if let Some(state_dir) = self.state_dir_flag {
                host_flags.push(OsString::from("--state-dir"));
                host_flags.push(state_dir.as_os_str().to_os_string());
            }
            append_args_with_host_flags(&mut cmd, &host_flags, self.args);
            exec_clean(&mut cmd)
        }
    }

    fn append_args_with_host_flags(cmd: &mut Command, host_flags: &[OsString], args: &[&str]) {
        let mut index = 0usize;
        while index < args.len() {
            let token = args[index];
            if token == FLAG_FORMAT {
                cmd.arg(token);
                if let Some(value) = args.get(index + 1) {
                    cmd.arg(value);
                }
                index += 2;
                continue;
            }
            if token.starts_with("--format=")
                || matches!(token, "-q" | "--quiet" | "-v" | "--verbose")
            {
                cmd.arg(token);
                index += 1;
                continue;
            }
            cmd.arg(token);
            cmd.args(host_flags);
            cmd.args(&args[index + 1..]);
            return;
        }
        cmd.args(host_flags);
    }

    pub fn setup_ab_pair(
        rel_a: &str,
        body_a: &str,
        rel_b: &str,
        body_b: &str,
        remediation_command: Option<&[&str]>,
    ) -> Harness {
        let harness = Harness::new();
        let desired_a = harness.write_desired("a.json", body_a);
        let desired_b = harness.write_desired("b.json", body_b);
        let remediation: Vec<&str> =
            remediation_command.map_or_else(|| vec!["cohabity", "reset"], <[&str]>::to_vec);
        harness.write_manifest(&json!({
            "version": 2,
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
            "version": 2,
            "files": [{
                "relPath": rel_path,
                "stateKey": rel_path.replace('.', "_"),
                "desiredSourcePath": desired_path,
            }]
        });
        fs::write(manifest_path, serde_json::to_vec_pretty(&payload).unwrap()).unwrap();
    }

    pub fn run_contended_flock_sigint(extra_args: &[&str]) -> CommandResult {
        let harness = Harness::new();
        let desired = harness.write_desired("app.json", "{\"theme\":\"dark\"}\n");
        harness.write_manifest(&json!({
            "version": 2,
            "files": [{ "relPath": "app.json", "stateKey": "app", "desiredSourcePath": desired }]
        }));
        fs::create_dir_all(&harness.state).unwrap();
        fs::set_permissions(&harness.state, fs::Permissions::from_mode(0o700)).unwrap();
        let lock_path = harness.state.join("lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        flock(&lock_file, FlockOperation::NonBlockingLockExclusive).unwrap();

        let mut cmd = Command::new(COHABITY_BIN);
        cmd.env_clear()
            .current_dir(&harness.home)
            .args(extra_args)
            .arg(CMD_APPLY)
            .arg("--home")
            .arg(&harness.home)
            .arg("--manifest")
            .arg(&harness.manifest)
            .arg("--state-dir")
            .arg(&harness.state)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while (fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777) != 0o600 {
            assert!(
                child.try_wait().unwrap().is_none(),
                "child exited unexpectedly before lock chmod"
            );
            assert!(
                Instant::now() < deadline,
                "timed out waiting for child to chmod contended lock file"
            );
            std::thread::sleep(Duration::from_millis(10)); // omni:ignore [sleep-in-tests] -- polling external child lock fchmod before blocking flock wait
        }
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        kill_process(pid, Signal::INT).unwrap();
        let output = child.wait_with_output().unwrap();
        drop(lock_file);
        CommandResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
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
