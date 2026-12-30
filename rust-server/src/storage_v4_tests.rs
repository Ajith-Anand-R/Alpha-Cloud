#[cfg(test)]
mod v4_integration_tests {
    use crate::config::{AppConfig, StorageRootCfg};
    use crate::db::Database;
    use crate::storage::StorageManager;
    use rusqlite::params;
    use std::fs;
    use uuid::Uuid;

    fn make_temp_storage() -> (std::path::PathBuf, Database, StorageManager) {
        let dir = std::env::temp_dir().join(format!("ac_v4_test_{}", Uuid::new_v4().simple()));
        let root_a = dir.join("internal");
        let root_sd = dir.join("sdcard_offline");
        fs::create_dir_all(&root_a).unwrap();
        let db = Database::open(&dir.join("test.db")).unwrap();
        // Create two users: Alpha (admin id=1) and Ajith (user id=2)
        db.lock().execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('Alpha', 'h', 'admin', 0)", []).unwrap();
        db.lock().execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('Ajith', 'h', 'user', 0)", []).unwrap();

        let mut cfg = AppConfig::default();
        cfg.paths.uploads_tmp = dir.join("tmp");
        fs::create_dir_all(&cfg.paths.uploads_tmp).unwrap();
        cfg.storage.auto_discover_external = false;
        cfg.storage.roots = vec![
            StorageRootCfg {
                id: "internal".into(),
                label: "Internal".into(),
                path: root_a.to_string_lossy().into(),
                priority: 1,
                min_free_mb: 0,
                max_file_size_bytes: 0,
                role: "hot".into(),
            },
            StorageRootCfg {
                id: "sdcard0".into(),
                label: "Offline SD".into(),
                path: root_sd.join("nonexistent_parent").join("CloudHub").to_string_lossy().into(),
                priority: 2,
                min_free_mb: 0,
                max_file_size_bytes: 0,
                role: "archive".into(),
            },
        ];
        let mgr = StorageManager::new(db.clone(), cfg);
        (dir, db, mgr)
    }

    #[test]
    fn versioning_acl_fts_and_offline_sd_work() {
        let (dir, db, mgr) = make_temp_storage();

        // 1. Offline SD card gracefully reports unavailable error
        let sd_err = mgr.resolve_physical_path("sdcard0", "movie.mp4");
        assert!(sd_err.is_err());

        // 2. Upload v1
        let src1 = dir.join("v1.txt");
        fs::write(&src1, "version one alpha notes").unwrap();
        let rec1 = mgr.save_uploaded_stream("/Docs", "notes.txt", &src1, "internal", None).unwrap();
        let fid = rec1["id"].as_str().unwrap().to_string();
        assert_eq!(rec1["version_num"], 1);

        // 3. Default visibility is 'shared' -> Ajith (id=2) can read
        mgr.set_owner_and_visibility(&fid, Some(1), "shared").unwrap();
        assert!(mgr.can_access(&fid, 2, false, false));

        // 4. Switch to 'private' -> Ajith blocked, Alpha (admin) allowed, grant read -> Ajith reads only
        mgr.set_owner_and_visibility(&fid, Some(1), "private").unwrap();
        assert!(!mgr.can_access(&fid, 2, false, false));
        assert!(mgr.can_access(&fid, 1, true, true));
        mgr.grant_permission(&fid, 2, "read").unwrap();
        assert!(mgr.can_access(&fid, 2, false, false));
        assert!(!mgr.can_access(&fid, 2, false, true));
        mgr.grant_permission(&fid, 2, "write").unwrap();
        assert!(mgr.can_access(&fid, 2, false, true));
        mgr.revoke_permission(&fid, 2).unwrap();
        assert!(!mgr.can_access(&fid, 2, false, false));

        // 5. Overwrite with v2 -> v1 preserved in version history & restorable
        let src2 = dir.join("v2.txt");
        fs::write(&src2, "version two updated content").unwrap();
        let rec2 = mgr.save_uploaded_stream("/Docs", "notes.txt", &src2, "internal", None).unwrap();
        assert_eq!(rec2["version_num"], 2);
        let vers = mgr.list_versions(&fid);
        assert_eq!(vers.len(), 1);
        assert_eq!(vers[0]["version_num"], 1);
        let vid1 = vers[0]["id"].as_str().unwrap().to_string();

        let restored = mgr.restore_version(&fid, &vid1).unwrap();
        assert_eq!(restored["version_num"], 3);
        let phys = mgr.resolve_physical_path("internal", restored["rel_path"].as_str().unwrap()).unwrap();
        assert_eq!(fs::read_to_string(phys).unwrap(), "version one alpha notes");

        // 6. FTS5 search finds notes.txt instantly
        let hits = mgr.fts_search("note", 10);
        assert!(hits.iter().any(|h| h["id"] == fid));

        // 7. Integrity verify passes
        let ver_res = mgr.verify_integrity(&fid).unwrap();
        assert_eq!(ver_res["ok"], true);

        // 7b. scan_existing_files MUST skip _vault, _versions, _backups, _replicas, .alpha_uploads
        let vol_root = dir.join("internal");
        for sys in ["_vault", "_backups", "_trash", ".alpha_uploads"] {
            fs::create_dir_all(vol_root.join(sys)).unwrap();
            fs::write(vol_root.join(sys).join("secret.bin"), b"sensitive").unwrap();
        }
        let scan_res = mgr.scan_existing_files();
        assert_eq!(scan_res["added"], 0, "System dirs must never be indexed into shared Drive");

        // 7c. post_process_file populates fast BLAKE3 checksum & verify_integrity uses blake3
        mgr.post_process_file(&fid).unwrap();
        let ver_b3 = mgr.verify_integrity(&fid).unwrap();
        assert_eq!(ver_b3["ok"], true);
        assert_eq!(ver_b3["algorithm"], "blake3");

        // 8. Delete file removes it from FTS5 too
        mgr.purge_file(&fid).unwrap();
        let hits_after = mgr.fts_search("note", 10);
        assert!(!hits_after.iter().any(|h| h["id"] == fid));
        let _ = db.lock().execute("DELETE FROM files WHERE 1=0", params![]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_diff_batch_mkdir_and_parallel_scan_work() {
        use crate::storage::CheckFileEntry;
        let (dir, _db, mgr) = make_temp_storage();

        // 1. Batch mkdir creates nested hierarchy + ignores duplicates
        let batch = mgr
            .ensure_dirs_batch(
                &[
                    "/Trips/2026/Goa/Photos".into(),
                    "/Trips/2026/Goa/Videos".into(),
                    "/Trips/2026/EmptySub".into(),
                    "/Trips/2026/Goa/Photos".into(),
                ],
                "internal",
            )
            .unwrap();
        assert_eq!(batch["created"], 6);
        let batch2 = mgr.ensure_dirs_batch(&["/Trips/2026/Goa/Photos".into()], "internal").unwrap();
        assert_eq!(batch2["created"], 0);
        assert_eq!(batch2["existing"], 4);

        // 2. Upload two files (one shared, one private owned by Alpha)
        let f1_src = dir.join("a.txt");
        let f2_src = dir.join("b.txt");
        fs::write(&f1_src, b"hello alpha").unwrap();
        fs::write(&f2_src, b"secret owner").unwrap();
        let r1 = mgr.finalize_staged_file("/Trips/2026/Goa/Photos", "a.txt", &f1_src, "internal", Some(1), "shared", None, false).unwrap();
        let _r2 = mgr.finalize_staged_file("/Trips/2026/Goa/Photos", "b.txt", &f2_src, "internal", Some(1), "private", None, false).unwrap();

        // 3. Diff check as Alpha (admin): a.txt exists, b.txt changed size, c.txt missing
        let diff = mgr
            .check_existing_files(
                "/Trips/2026",
                &[
                    CheckFileEntry { rel_path: "Goa/Photos/a.txt".into(), size: 11, mtime_ms: None, blake3: None },
                    CheckFileEntry { rel_path: "Goa/Photos/b.txt".into(), size: 999, mtime_ms: None, blake3: None },
                    CheckFileEntry { rel_path: "Goa/Photos/c.txt".into(), size: 42, mtime_ms: None, blake3: None },
                ],
                1,
                true,
                true,
            )
            .unwrap();
        assert_eq!(diff["exists_count"], 1);
        assert_eq!(diff["changed_indices"], serde_json::json!([1]));
        assert_eq!(diff["missing_indices"], serde_json::json!([2]));
        assert_eq!(diff["forbidden_count"], 0);
        assert_eq!(diff["skip_bytes"], 11);

        // 4. Diff check as Ajith (non-admin): b.txt is forbidden (private)
        let diff_u = mgr
            .check_existing_files(
                "/Trips/2026",
                &[
                    CheckFileEntry { rel_path: "Goa/Photos/a.txt".into(), size: 11, mtime_ms: None, blake3: None },
                    CheckFileEntry { rel_path: "Goa/Photos/b.txt".into(), size: 12, mtime_ms: None, blake3: None },
                ],
                2,
                false,
                true,
            )
            .unwrap();
        assert_eq!(diff_u["exists_count"], 1);
        assert_eq!(diff_u["forbidden_count"], 1);

        // 5. Physically delete a.txt -> verify_disk catches missing file on disk!
        let a_phys = mgr.resolve_physical_path("internal", r1["rel_path"].as_str().unwrap()).unwrap();
        fs::remove_file(&a_phys).unwrap();
        let diff_missing_disk = mgr
            .check_existing_files(
                "/Trips/2026",
                &[CheckFileEntry { rel_path: "Goa/Photos/a.txt".into(), size: 11, mtime_ms: None, blake3: None }],
                1,
                true,
                true,
            )
            .unwrap();
        assert_eq!(diff_missing_disk["missing_count"], 1);
        assert_eq!(diff_missing_disk["exists_count"], 0);

        // 6. Parallel scan indexes external files + computes both SHA-256 & BLAKE3 + skips on rescan
        let ext_dir = dir.join("internal").join("Imported");
        fs::create_dir_all(&ext_dir).unwrap();
        for i in 0..12 {
            fs::write(ext_dir.join(format!("item_{i}.txt")), format!("payload {i}")).unwrap();
        }
        let s1 = mgr.scan_existing_files();
        assert_eq!(s1["added"], 12);
        assert_eq!(s1["dirs_added"], 1);
        let s2 = mgr.scan_existing_files();
        assert_eq!(s2["added"], 0);
        assert_eq!(s2["updated"], 0);
        assert!(s2["skipped"].as_i64().unwrap_or(0) >= 12);

        let _ = fs::remove_dir_all(&dir);
    }
}
