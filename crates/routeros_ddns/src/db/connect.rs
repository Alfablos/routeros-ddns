//! SurrealDB connection setup, authentication, server version validation, and
//! read-only catalog checks for `open` and `open_preview`.

use super::rows::take;
use super::{
  AuthScope, DatabaseOptions, Error, ExternalDatabase, MINIMUM_SERVER_VERSION, MigrationPolicy,
  Result, SurrealStore,
};
use crate::transport::TransportError;
use secrecy::ExposeSecret;
use std::collections::BTreeMap;
use std::sync::Arc;
use surrealdb::engine::any::{self, Any};
use surrealdb::opt::auth::{Database, Namespace, Root, Token};
use surrealdb::{Connection, Surreal};

/// Whether a server release `(major, minor)` is at least [`MINIMUM_SERVER_VERSION`].
fn supported_server(major: u64, minor: u64) -> bool {
  (major, minor) >= MINIMUM_SERVER_VERSION
}

/// SurrealDB login scope paired with the credentials needed to sign in.
#[derive(Clone)]
enum DBAuthType {
  /// Server-level credentials; namespace and database selection happen afterward.
  Root(Root),
  /// Credentials scoped to a database within a namespace.
  Database(Database),
  /// Credentials scoped to a namespace, not a particular database.
  Namespace(Namespace),
}

impl DBAuthType {
  /// Build the SurrealDB authentication payload matching `external.scope`.
  fn from_external(external: &ExternalDatabase) -> Self {
    let username = external.username.clone();
    let password = external.password.expose_secret().to_owned();
    let namespace = external.namespace.as_str();
    let database = external.database.as_str();
    match external.scope {
      AuthScope::Root => Self::Root(Root { username, password }),
      AuthScope::Namespace => Self::Namespace(Namespace {
        namespace: namespace.to_owned(),
        username,
        password,
      }),
      AuthScope::Database => Self::Database(Database {
        namespace: namespace.to_owned(),
        database: database.to_owned(),
        username,
        password,
      }),
    }
  }

  /// Sign in using this scope. Namespace and database are selected separately
  /// by [`connect`].
  async fn authenticate<C: Connection>(self, db: Arc<Surreal<C>>) -> surrealdb::Result<Token> {
    match self {
      Self::Root(auth) => db.signin(auth).await,
      Self::Namespace(auth) => db.signin(auth).await,
      Self::Database(auth) => db.signin(auth).await,
    }
  }
}

/// Open the configured store.
///
/// [`DatabaseOptions::Memory`] creates an isolated embedded store; `policy` has
/// no effect on it. [`DatabaseOptions::External`] signs in at the selected
/// scope, selects the namespace and database, then applies the
/// [`SurrealStore::open_with`] schema gate with `policy`.
///
/// This does not check the stored DNS provider: startup must separately call
/// [`super::Store::check_provider`] before the first provider observation.
/// Connection and login failures are returned without retrying or exiting the
/// process. Before connecting, [`ExternalDatabase::transport`] is checked
/// against the endpoint and its CA file is loaded; a problem is
/// [`Error::Transport`].
pub async fn open(options: &DatabaseOptions, policy: MigrationPolicy) -> Result<SurrealStore> {
  match options {
    DatabaseOptions::Memory => SurrealStore::memory().await,
    DatabaseOptions::External(external) => match connect(external, false).await? {
      Some(db) => SurrealStore::open_with(db, policy).await,
      None => unreachable!("a writable connection always selects its location"),
    },
  }
}

/// Create an isolated preview store from the configured source.
///
/// Compatible persisted state and provider metadata seed the returned
/// in-memory store, migrated there when the source uses an older schema
/// version; an empty or absent source stays unmodified. Root logins
/// inspect namespace and database catalogs before selecting them, and namespace
/// logins inspect the database catalog. Database-scoped login already requires
/// both locations to exist. Missing locations yield an empty preview only when
/// catalog introspection positively confirms absence; permission, connection,
/// authentication and malformed-introspection failures propagate.
///
/// No schema initialization, snapshot save or provider metadata update is issued
/// against the configured source. Call [`super::Store::check_provider`] on the
/// result before observing providers; its metadata update remains isolated.
pub async fn open_preview(options: &DatabaseOptions) -> Result<SurrealStore> {
  match options {
    DatabaseOptions::Memory => SurrealStore::memory().await,
    DatabaseOptions::External(external) => match connect(external, true).await? {
      Some(db) => SurrealStore::preview(db).await,
      None => SurrealStore::memory().await,
    },
  }
}

/// Connect, refuse a server older than [`MINIMUM_SERVER_VERSION`], authenticate
/// once, and select the namespace and database (guarding against implicit
/// creation when `read_only` is true).
///
/// Returns `Ok(None)` only for a read-only source whose namespace or database
/// positively does not exist in the server catalog.
async fn connect(
  external: &ExternalDatabase,
  read_only: bool,
) -> Result<Option<Arc<Surreal<Any>>>> {
  // 1. Validate the endpoint URL and TLS transport policy before opening any
  //    network socket so invalid schemes or unreadable CA files fail fast.
  let auth = DBAuthType::from_external(external);
  let endpoint =
    url::Url::parse(&external.endpoint).map_err(|_| TransportError::InvalidWebSocketEndpoint)?;
  external.transport.validate_websocket_endpoint(&endpoint)?;

  // 2. Open the WebSocket connection using the validated TLS configuration
  //    (or plain WebSocket when explicitly allowed by the transport policy).
  let db = Arc::new(match external.transport.rustls_config()? {
    Some(tls) => {
      any::connect((
        external.endpoint.as_str(),
        surrealdb::opt::Config::new().rustls(tls),
      ))
      .await?
    }
    None => any::connect(external.endpoint.as_str()).await?,
  });

  // 3. Check the server version BEFORE signing in or selecting a location so
  //    older releases (such as SurrealDB 3.0, which rejects delete-then-create
  //    inside one snapshot transaction) fail immediately with a clear error.
  let version = db.version().await?;
  if !supported_server(version.major, version.minor) {
    return Err(Error::UnsupportedServer(version.to_string()));
  }

  // 4. Authenticate once at the configured scope.
  auth.authenticate(Arc::clone(&db)).await?;

  // 5. In read-only preview mode, inspect catalogs with `INFO FOR ROOT` and
  //    `INFO FOR NS` BEFORE calling `use_ns` / `use_db`: selecting a missing
  //    namespace or database in SurrealDB can leave uncreated locations
  //    unguarded or trigger side effects on write-capable logins. Database-
  //    scoped logins already require both locations to exist to authenticate.
  let namespace = external.namespace.as_str();
  let database = external.database.as_str();
  if read_only && !location_exists(&db, external.scope, namespace, database).await? {
    return Ok(None);
  }

  // 6. Select the target namespace and database for all subsequent queries.
  db.use_ns(namespace).use_db(database).await?;
  Ok(Some(db))
}

/// Confirm via catalog introspection that the target namespace and database
/// already exist before a read-only preview selects them.
async fn location_exists(
  db: &Surreal<Any>,
  scope: AuthScope,
  namespace: &str,
  database: &str,
) -> Result<bool> {
  if scope == AuthScope::Root {
    if !has_definition(db, "INFO FOR ROOT;", "namespaces", namespace).await? {
      return Ok(false);
    }
    db.use_ns(namespace).await?;
  }
  if scope != AuthScope::Database
    && !has_definition(db, "INFO FOR NS;", "databases", database).await?
  {
    return Ok(false);
  }
  Ok(true)
}

/// Inspect a catalog without treating missing metadata or query errors as empty.
async fn has_definition(
  db: &Surreal<Any>,
  query: &str,
  category: &str,
  name: &str,
) -> Result<bool> {
  let mut response = db.query(query).await?.check()?;
  let definitions: Option<BTreeMap<String, String>> = take(&mut response, (0, category))?;
  let definitions = definitions.ok_or_else(|| {
    Error::IncompatibleSchema(format!("{category} introspection returned no result"))
  })?;
  Ok(definitions.contains_key(name))
}

#[cfg(test)]
mod server_version_tests {
  use super::supported_server;

  #[test]
  fn servers_older_than_3_3_are_refused() {
    assert!(!supported_server(2, 7));
    assert!(!supported_server(3, 0));
    assert!(!supported_server(3, 2));
    assert!(supported_server(3, 3));
    assert!(supported_server(3, 10));
    assert!(supported_server(4, 0));
  }
}
