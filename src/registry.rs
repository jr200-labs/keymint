//! Registration stores only age ciphertext and verified public identifiers.
//! Registration authority never grants token issuance.
use crate::config::Key;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default)]
    pub grants: Vec<crate::config::AllowEntry>,
    pub database: PathBuf,
    pub identity_file: PathBuf,
    #[serde(default)]
    pub administrators: BTreeSet<String>,
    pub apps: BTreeMap<String, App>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    owner: String,
    permissions: BTreeMap<String, String>,
    #[serde(default)]
    selected: BTreeSet<String>,
    #[serde(default)]
    events: BTreeSet<String>,
    app_id: Option<i64>,
    #[serde(default)]
    pub registrars: BTreeSet<String>,
    // Organisation to pre-approved token alias.
    installations: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Status,
    Register {
        bundle: String,
    },
    Refresh,
    Backup,
    Rekey {
        recipient: String,
        applications: BTreeSet<String>,
    },
    Rotate {
        bundle: String,
        revision: i64,
    },
    Revoke {
        revision: i64,
    },
}
#[derive(Deserialize)]
struct Secret {
    id: i64,
    slug: String,
    owner: String,
    pem: String,
    client_id: String,
}
impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pem.zeroize()
    }
}
struct Record {
    revision: i64,
    sealed: Vec<u8>,
    metadata: Value,
}
fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
impl Registry {
    pub fn validate(&self, keys: &BTreeMap<String, Key>) -> Result<()> {
        ensure!(
            self.database.is_absolute()
                && self.identity_file.is_absolute()
                && self.database != self.identity_file,
            "registry paths must be distinct and absolute"
        );
        let mut aliases = BTreeSet::new();
        for (slug, a) in &self.apps {
            ensure!(
                name(slug)
                    && name(&a.owner)
                    && a.app_id.is_none_or(|id| id > 0)
                    && !a.permissions.is_empty()
                    && a.selected
                        .iter()
                        .all(|org| a.installations.contains_key(org))
                    && !a.installations.is_empty(),
                "invalid registry application"
            );
            for (org, alias) in &a.installations {
                ensure!(
                    name(org) && name(alias) && !keys.contains_key(alias) && aliases.insert(alias),
                    "invalid or conflicting binding"
                )
            }
        }
        ensure!(
            self.administrators
                .iter()
                .chain(self.apps.values().flat_map(|a| &a.registrars))
                .all(|s| s.starts_with("system:serviceaccount:") && s.split(':').count() == 4),
            "expected workload identity"
        );
        Ok(())
    }
    pub fn binding(&self, alias: &str) -> Option<(&str, &str)> {
        self.apps.iter().find_map(|(slug, a)| {
            a.installations
                .iter()
                .find(|(_, k)| k.as_str() == alias)
                .map(|(org, _)| (slug.as_str(), org.as_str()))
        })
    }
    fn open(&self) -> Result<Connection> {
        let c = Connection::open(&self.database)?;
        c.busy_timeout(Duration::from_secs(2))?;
        c.execute_batch("CREATE TABLE IF NOT EXISTS registrations(slug TEXT PRIMARY KEY,revision INTEGER NOT NULL,sealed BLOB NOT NULL,metadata TEXT NOT NULL)")?;
        Ok(c)
    }
    fn load(&self, slug: &str) -> Result<Option<Record>> {
        let row = self
            .open()?
            .query_row(
                "SELECT revision,sealed,metadata FROM registrations WHERE slug=?",
                [slug],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?;
        row.map(|(revision, sealed, data)| {
            Ok(Record {
                revision,
                sealed,
                metadata: serde_json::from_str(&data)?,
            })
        })
        .transpose()
    }
    fn commit(&self, slug: &str, revision: i64, sealed: &[u8], metadata: &Value) -> Result<()> {
        let mut db = self.open()?;
        let c = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if !sealed.is_empty() {
            // Check the active recipient under the same lock as rekey.
            let keys = self.identities()?;
            ensure!(keys.len() == 1, "registry rotation in progress");
            let _verified = Zeroizing::new(age::decrypt(&keys[0], sealed)?);
        }
        let changed = if revision == 0 {
            c.execute(
                "INSERT OR IGNORE INTO registrations VALUES(?,1,?,?)",
                params![slug, sealed, metadata.to_string()],
            )?
        } else {
            c.execute("UPDATE registrations SET revision=revision+1,sealed=?,metadata=? WHERE slug=? AND revision=?",params![sealed,metadata.to_string(),slug,revision])?
        };
        ensure!(changed == 1, "concurrent registration change");
        c.commit()?;
        Ok(())
    }
    fn identities(&self) -> Result<Vec<age::pq::Identity>> {
        let text = Zeroizing::new(std::fs::read_to_string(&self.identity_file)?);
        let keys = text
            .lines()
            .map(|s| {
                s.trim()
                    .parse::<age::pq::Identity>()
                    .map_err(|_| anyhow::anyhow!("invalid registry identity"))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            (1..=2).contains(&keys.len()),
            "expected a primary and optional retiring identity"
        );
        Ok(keys)
    }
    fn decrypt(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.identities()?
            .iter()
            .find_map(|k| age::decrypt(k, sealed).ok().map(Zeroizing::new))
            .context("unreadable registration")
    }
    // Only the mounted primary can be selected. Never accept a wrapping key from an API caller.
    fn rekey(&self, recipient: &str, applications: BTreeSet<String>) -> Result<Value> {
        let keys = self.identities()?;
        let primary = keys[0].to_public();
        ensure!(
            keys.len() == 2
                && primary.to_string() == recipient
                && keys[1].to_public().to_string() != recipient,
            "identity transition not mounted"
        );
        let mut db = self.open()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut seen = BTreeSet::new();
        let mut stmt =
            tx.prepare("SELECT slug,sealed,metadata FROM registrations WHERE length(sealed)>0")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for (name, sealed, meta) in rows {
            ensure!(self.apps.contains_key(&name), "unmanaged registration");
            seen.insert(name.clone());
            if age::decrypt(&keys[0], &sealed).map(Zeroizing::new).is_ok() {
                continue;
            }
            let clear = Zeroizing::new(age::decrypt(&keys[1], &sealed)?);
            let next = age::encrypt(&primary, &clear)?;
            ensure!(
                Zeroizing::new(age::decrypt(&keys[0], &next)?) == clear,
                "rekey verification failed"
            );
            let mut meta: Value = serde_json::from_str(&meta)?;
            meta["revision"] = json!(meta["revision"].as_i64().context("revision")? + 1);
            tx.execute(
                "UPDATE registrations SET sealed=?,revision=revision+1,metadata=? WHERE slug=?",
                params![next, meta.to_string(), name],
            )?;
        }
        ensure!(seen == applications, "back up all registrations first");
        tx.commit()?;
        Ok(json!({"recipient":recipient,"applications":seen}))
    }
    fn decode(&self, slug: &str, sealed: &[u8]) -> Result<Secret> {
        let spec = self.apps.get(slug).context("undeclared application")?;
        let clear = self.decrypt(sealed)?;
        let secret: Secret = serde_json::from_slice(&clear)?;
        ensure!(
            secret.id > 0
                && secret.owner == spec.owner
                && secret.slug == slug
                && spec.app_id.is_none_or(|id| id == secret.id),
            "wrong application"
        );
        Ok(secret)
    }
    pub fn credential(&self, alias: &str) -> Result<(Key, Zeroizing<Vec<u8>>)> {
        let (slug, org) = self.binding(alias).context("unknown binding")?;
        let record = self.load(slug)?.context("unregistered")?;
        let secret = self.decode(slug, &record.sealed)?;
        let id = record.metadata["installations"][org]
            .as_i64()
            .context("installation pending")?;
        ensure!(
            id > 0 && record.metadata["app_id"] == secret.id,
            "identity mismatch"
        );
        Ok((
            Key {
                app_id: secret.id,
                install_id: id,
                github_owner: org.into(),
                private_key_file: Default::default(),
                private_key_sops: Default::default(),
                api_base_url: String::new(),
            },
            Zeroizing::new(secret.pem.as_bytes().to_vec()),
        ))
    }
    pub async fn handle(&self, slug: &str, op: Operation, admin: bool) -> Result<Value> {
        let spec = self.apps.get(slug).context("unknown application")?;
        let old = self.load(slug)?;
        let rev = old.as_ref().map_or(0, |r| r.revision);
        let sealed = match op {
            Operation::Rekey {
                recipient,
                applications,
            } if admin => return self.rekey(&recipient, applications),
            Operation::Status => return Ok(old.map_or(json!({"registered":false}), |r| r.metadata)),
            Operation::Backup if admin => {
                return Ok(
                    json!({"bundle":STANDARD.encode(old.context("missing registration")?.sealed)}),
                );
            }
            Operation::Register { bundle } => {
                let bytes = STANDARD.decode(bundle)?;
                if let Some(r) = old {
                    ensure!(r.sealed == bytes, "already registered");
                    return Ok(r.metadata);
                }
                bytes
            }
            Operation::Refresh => old.as_ref().context("missing registration")?.sealed.clone(),
            Operation::Rotate { bundle, revision } if admin && rev > 0 && rev == revision => {
                STANDARD.decode(bundle)?
            }
            Operation::Revoke { revision } if admin && rev > 0 && rev == revision => {
                let meta = json!({"registered":false,"revoked":true,"revision":rev+1,"app_id":old.context("missing registration")?.metadata["app_id"]});
                self.commit(slug, rev, &[], &meta)?;
                return Ok(meta);
            }
            _ => bail!("denied"),
        };
        let secret = self.decode(slug, &sealed)?;
        ensure!(
            old.is_none_or(|r| r.metadata["app_id"] == secret.id),
            "replacement changed app identity"
        );
        let meta = verify(&secret, spec, rev + 1).await?;
        self.commit(slug, rev, &sealed, &meta)?;
        Ok(meta)
    }
}
// The policy uses "variables" for repository-scoped Actions variables.
fn policy_permissions(value: &Value) -> Result<Value> {
    let mut permissions = value
        .as_object()
        .context("GitHub omitted app permissions")?
        .clone();
    if let Some(level) = permissions.remove("actions_variables") {
        ensure!(
            permissions.get("variables").is_none_or(|old| old == &level),
            "conflicting repository Variables permissions from GitHub"
        );
        permissions.insert("variables".into(), level);
    }
    Ok(Value::Object(permissions))
}

async fn verify(secret: &Secret, spec: &App, revision: i64) -> Result<Value> {
    let now = chrono::Utc::now().timestamp();
    let jwt = Zeroizing::new(encode(
        &Header::new(Algorithm::RS256),
        &json!({"iat":now-60,"exp":now+480,"iss":secret.id}),
        &EncodingKey::from_rsa_pem(secret.pem.as_bytes())?,
    )?);
    let client = reqwest::Client::builder()
        .user_agent("credential-registry")
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let get = |path: &str| {
        client
            .get(format!("https://api.github.com{path}"))
            .bearer_auth(jwt.as_str())
            .send()
    };
    let app: Value = get("/app").await?.error_for_status()?.json().await?;
    let permissions = policy_permissions(&app["permissions"])?;
    ensure!(
        permissions == json!(spec.permissions)
            && app["id"] == secret.id
            && app["slug"] == secret.slug
            && app["client_id"] == secret.client_id
            && app["owner"]["login"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case(&spec.owner)),
        "registration mismatch"
    );
    let mut ids = BTreeMap::new();
    for org in spec.installations.keys() {
        let r = get(&format!("/orgs/{org}/installation")).await?;
        if r.status() == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        let v: Value = r.error_for_status()?.json().await?;
        if v["suspended_at"].is_null()
            && v["app_id"] == secret.id
            && v["account"]["login"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(org))
            && v["id"].as_i64().is_some_and(|n| n > 0)
            && v["repository_selection"]
                == if spec.selected.contains(org) {
                    "selected"
                } else {
                    "all"
                }
            && serde_json::from_value::<BTreeSet<String>>(v["events"].clone())
                .is_ok_and(|e| e == spec.events)
            && policy_permissions(&v["permissions"])? == permissions
        {
            ids.insert(org, v["id"].clone());
        }
    }
    Ok(
        json!({"registered":true,"revision":revision,"app_id":secret.id,"client_id":secret.client_id,"installations":ids}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    #[tokio::test]
    async fn encrypted_restart_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let identity = age::pq::Identity::generate();
        let path = dir.path().join("identity");
        std::fs::write(&path, identity.to_string().expose_secret()).unwrap();
        let cfg = json!({"database":dir.path().join("registry"),"identity_file":path,"apps":{"example":{"owner":"sample","permissions":{"metadata":"read"},"installations":{"org":"token-one"}}}});
        let r: Registry = serde_json::from_value(cfg.clone()).unwrap();
        r.validate(&BTreeMap::new()).unwrap();
        let clear = json!({"id":1,"slug":"example","owner":"sample","pem":"test-private-material","client_id":"abc"});
        let sealed = age::encrypt(&identity.to_public(), clear.to_string().as_bytes()).unwrap();
        assert!(r.decode("different", &sealed).is_err());
        assert!(r.decode("example", b"invalid").is_err());
        let meta = json!({"app_id":1,"revision":1,"installations":{"org":123}});
        r.commit("example", 0, &sealed, &meta).unwrap();
        assert!(r.commit("example", 0, &sealed, &meta).is_err());
        let reopened: Registry = serde_json::from_value(cfg).unwrap();
        assert_eq!(reopened.credential("token-one").unwrap().0.install_id, 123);
        assert!(reopened.credential("other").is_err());
        assert!(
            !String::from_utf8_lossy(&std::fs::read(&r.database).unwrap())
                .contains("test-private-material")
        );
        assert!(r.handle("example", Operation::Backup, false).await.is_err());
        assert!(
            r.handle("example", Operation::Revoke { revision: 1 }, false)
                .await
                .is_err()
        );
        assert!(
            r.handle("example", Operation::Revoke { revision: 2 }, true)
                .await
                .is_err()
        );
        r.handle("example", Operation::Revoke { revision: 1 }, true)
            .await
            .unwrap();
        assert!(reopened.credential("token-one").is_err());
        assert!(
            reopened
                .handle(
                    "example",
                    Operation::Register {
                        bundle: STANDARD.encode(sealed)
                    },
                    true
                )
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn rekey_requires_mounted_recipient_and_complete_inventory() {
        let d = tempfile::tempdir().unwrap();
        let old = age::pq::Identity::generate();
        let new = age::pq::Identity::generate();
        let path = d.path().join("identity");
        std::fs::write(&path, old.to_string().expose_secret()).unwrap();
        let r:Registry=serde_json::from_value(json!({"database":d.path().join("db"),"identity_file":path,"apps":{"example":{"owner":"sample","permissions":{"metadata":"read"},"installations":{"org":"example"}}}})).unwrap();
        let sealed = age::encrypt(&old.to_public(), b"payload").unwrap();
        r.commit("example", 0, &sealed, &json!({"revision":1}))
            .unwrap();
        std::fs::write(
            &path,
            format!(
                "{}\n{}",
                new.to_string().expose_secret(),
                old.to_string().expose_secret()
            ),
        )
        .unwrap();
        let recipient = new.to_public().to_string();
        let op = || Operation::Rekey {
            recipient: recipient.clone(),
            applications: BTreeSet::from(["example".into()]),
        };
        assert!(r.handle("example", op(), false).await.is_err());
        assert!(
            r.rekey(&old.to_public().to_string(), BTreeSet::new())
                .is_err()
        );
        assert!(r.rekey(&recipient, BTreeSet::new()).is_err());
        assert_eq!(r.load("example").unwrap().unwrap().sealed, sealed);
        for _ in 0..2 {
            r.handle("example", op(), true).await.unwrap();
        }
        let row = r.load("example").unwrap().unwrap();
        assert_eq!(row.revision, 2);
        assert_eq!(age::decrypt(&new, &row.sealed).unwrap(), b"payload");
        assert!(age::decrypt(&old, &row.sealed).is_err());
    }
    #[test]
    fn scoped_registry_grants() {
        let yaml = r#"expected_audiences: [broker]
registry:
  database: /data/db
  identity_file: /keys/identity
  administrators: [system:serviceaccount:setup:installer]
  apps:
    sample:
      owner: example
      permissions: {metadata: read}
      installations: {example: sample-example}
  grants:
    - subject: system:serviceaccount:example:reader
      keys: [sample-example]
      permissions: {metadata: read}
"#;
        let c = crate::config::Config::parse(yaml.as_bytes()).unwrap();
        assert_eq!(c.allowlist.len(), 1);
        assert_eq!(
            c.allowlist[0].subject,
            "system:serviceaccount:example:reader"
        );
        for bad in [
            yaml.replace("[sample-example]", "[unknown]"),
            yaml.trim_end_matches("      permissions: {metadata: read}\n")
                .to_string(),
        ] {
            assert!(crate::config::Config::parse(bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn empty_does_not_grant_access() {
        let c = crate::config::Config::parse(b"expected_audiences: [broker]").unwrap();
        assert!(c.keys.is_empty() && c.allowlist.is_empty());
        assert!(
            crate::config::Config::parse(b"allowlist: [{subject: sample, keys: [unknown]}]")
                .is_err()
        );
    }
}

#[test]
fn repository_variables_match_registry_policy() {
    let actual = json!({"metadata":"read","actions_variables":"write"});
    assert_eq!(
        policy_permissions(&actual).unwrap(),
        json!({"metadata":"read","variables":"write"})
    );
    assert!(policy_permissions(&json!({"actions_variables":"read","variables":"write"})).is_err());
}
