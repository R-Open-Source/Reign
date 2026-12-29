//! Exercise the real command path that establishes the initial Route identity.
//! Old HTTP-only grants must not survive, but users and module data must.
use rusqlite::Connection;
use std::process::Command;

#[test]
fn v1_upgrade_preserves_accounts_and_data_and_invalidates_legacy_grants() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("reign.toml"),
        include_bytes!("../reign.toml"),
    )
    .unwrap();
    let data = home.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let path = data.join("reign.sqlite3");
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch(include_str!("../src/schema.sql")).unwrap();
        db.execute_batch(
            "INSERT INTO users(id, username, display_name, password_hash,admin)
                 VALUES ('u','admin','owner','old-password-hash',1);
             INSERT INTO module_data(module_id,user_id,version,data)
                 VALUES ('preferences','u',12,'{\"theme\":\"day\"}');
             INSERT INTO sessions VALUES ('session','u',unixepoch()+100);
             INSERT INTO pending VALUES ('pending','session','{}',unixepoch()+100);
             INSERT INTO grants(id,user_id,client_id,scope,access_hash,access_expires,expires)
                 VALUES ('g','u','reign-cli','profile','old-hash',unixepoch()+100,unixepoch()+100);
             INSERT INTO refresh_tokens VALUES ('token','g',0);",
        )
        .unwrap();
    }
    for name in ["first", "second"] {
        let result = Command::new(env!("CARGO_BIN_EXE_reign"))
            .current_dir(home.path())
            .env_clear()
            .args(["portal-create", name, "--address", "127.0.0.1:8788"])
            .output()
            .unwrap();
        assert!(result.status.success());
        let profile: reign_portal::Profile = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(profile.issuer, "http://localhost:8780");
        let db = Connection::open(&path).unwrap();
        let number = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(number("PRAGMA user_version"), 2);
        assert_eq!(
            number(
                "SELECT count(*) FROM users WHERE admin=1 AND password_hash='old-password-hash'"
            ),
            1
        );
        assert_eq!(
            number("SELECT version FROM module_data WHERE json_extract(data,'$.theme')='day'"),
            12
        );
        for table in ["pending", "grants", "refresh_tokens", "codes", "devices"] {
            assert_eq!(number(&format!("SELECT COUNT(*) FROM {table}")), 0);
        }
        if name == "first" {
            assert_eq!(number("SELECT count(*) FROM sessions"), 0);
            db.execute(
                "INSERT INTO sessions VALUES ('new-session','u',unixepoch()+100)",
                [],
            )
            .unwrap();
        } else {
            assert_eq!(number("SELECT count(*) FROM sessions"), 1);
            assert_eq!(number("SELECT count(*) FROM portals"), 2);
        }
    }
}
