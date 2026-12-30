//! The admins' records in the object store: `admins/<id>.json`.
//!
//! [`Admins`] creates, lists and removes them, and only `nauth admins` uses it, with the store's credentials and
//! `NAUTH_SECRET`. The admin API has no such operation. It only reads the record of its caller, with [`find`].

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::admin::signing::PublicKey;
use crate::clock::now;
use crate::crypto::Secrets;
use crate::gateway::manage::OpError;
use crate::store::{Store, StoreError};

/// The directory of the records.
pub const ADMINS: &str = "admins";

/// The kind that the tag of an admin's id is made for (`Secrets::new_id`).
pub const ID_KIND: &str = "admin";

/// What an admin may do, which is fixed when it is created.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    /// only `GET`
    ReadOnly,
    /// every operation of the admin API
    ReadWrite,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Admin {
    pub id: String,
    /// unique among the admins when it was created
    pub name: String,
    pub access: Access,
    /// verifies the JWTs that the admin signs
    pub public_key: PublicKey,
    pub created: i64,
}

impl Admin {
    /// The store path of an admin's record.
    pub fn path(id: &str) -> String {
        format!("{ADMINS}/{id}.json")
    }
}

/// The admin with this id, which may be as old as the store's cache. `None` if there is none, and without a request to
/// the store if this `NAUTH_SECRET` did not issue the id.
pub async fn find(store: &Store, secrets: &Secrets, id: &str) -> Result<Option<Admin>, StoreError> {
    if secrets.id_issued(ID_KIND, id) { store.get(&Admin::path(id)).await } else { Ok(None) }
}

/// Creates, lists and removes admins, for `nauth admins`.
pub struct Admins {
    store: Store,
    secrets: Arc<Secrets>,
}

impl Admins {
    /// The admins in `store`, whose ids are tagged with `secrets`.
    pub fn new(store: Store, secrets: Arc<Secrets>) -> Self {
        Self { store, secrets }
    }

    /// Creates an admin that signs with the private half of `public_key`. `Conflict` if another has the name.
    pub async fn add(&self, name: &str, access: Access, public_key: PublicKey) -> Result<Admin, OpError> {
        let name = name.trim();
        if name.is_empty() {
            Err(OpError::Invalid("an admin needs a name".into()))
        } else if self.list().await?.iter().any(|admin| admin.name == name) {
            Err(OpError::Conflict(format!("an admin named {name} already exists")))
        } else {
            let id = self.secrets.new_id(ID_KIND)?;
            let admin = Admin { id, name: name.to_string(), access, public_key, created: now() };
            self.store.create(&Admin::path(&admin.id), &admin).await?;
            Ok(admin)
        }
    }

    /// Every admin, oldest first.
    pub async fn list(&self) -> Result<Vec<Admin>, OpError> {
        let mut admins: Vec<Admin> = self.store.list_records(ADMINS).await?;
        admins.sort_by_key(|admin| admin.created);
        Ok(admins)
    }

    /// Removes the admin with that id or name, and returns its record. A running nauth refuses it once the record that
    /// it has cached is older than `lifetimes.cache`. What the admin created stays. `Conflict` if several have the name,
    /// which two [`Admins::add`] at the same time can cause: removing one would leave a key that still works.
    pub async fn remove(&self, name: &str) -> Result<Admin, OpError> {
        let all = self.list().await?;
        let (by_id, others): (Vec<_>, Vec<_>) = all.into_iter().partition(|admin| admin.id == name);
        let mut found = by_id;
        if found.is_empty() {
            found.extend(others.into_iter().filter(|admin| admin.name == name));
        }
        let admin = match found.as_slice() {
            [] => return Err(OpError::NotFound(format!("admin {name}"))),
            [admin] => admin.clone(),
            several => {
                let ids: Vec<&str> = several.iter().map(|admin| admin.id.as_str()).collect();
                return Err(OpError::Conflict(format!(
                    "{} admins are named {name}; remove each by its id: {}",
                    ids.len(),
                    ids.join(", ")
                )));
            }
        };
        self.store.delete(&Admin::path(&admin.id)).await?;
        Ok(admin)
    }
}
