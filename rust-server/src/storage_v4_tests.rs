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
}
