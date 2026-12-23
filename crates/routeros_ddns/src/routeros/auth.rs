use std::fmt::{Debug, Formatter};

/// RouterOS endpoint and login for [`super::ROSClient::new`].
///
/// `Debug` shows the redacted endpoint (without credentials, query, or
/// fragment) and the user, and never shows the password.
pub struct ROSAuth {
  endpoint: String,
  username: String,
  password: String,
}

impl ROSAuth {
  /// Endpoint URL (`https://router.example` or, with permission, `http://...`),
  /// RouterOS user and password. Nothing is checked here; the client checks the
  /// endpoint against its transport policy.
  pub fn new(endpoint: String, username: String, password: String) -> ROSAuth {
    ROSAuth {
      endpoint,
      username,
      password,
    }
  }
  /// The endpoint URL as given.
  pub fn endpoint(&self) -> &str {
    &self.endpoint
  }
  /// The RouterOS user.
  pub fn username(&self) -> &str {
    &self.username
  }
  /// The RouterOS password. Do not print or log it.
  pub fn password(&self) -> &str {
    &self.password
  }
}

/// Strip credentials, query, and fragment from an endpoint URL for `Debug`
/// output. Unparseable or hostless values fail closed to `<redacted>`.
fn redacted_endpoint(value: &str) -> String {
  match url::Url::parse(value) {
    Ok(mut endpoint) if endpoint.has_host() => {
      if endpoint.set_username("").is_err() || endpoint.set_password(None).is_err() {
        return "<redacted>".to_owned();
      }
      endpoint.set_query(None);
      endpoint.set_fragment(None);
      endpoint.into()
    }
    _ => "<redacted>".to_owned(),
  }
}

impl Debug for ROSAuth {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ROSAuth")
      .field("endpoint", &redacted_endpoint(&self.endpoint))
      .field("username", &self.username)
      .field("password", &"<redacted>")
      .finish()
  }
}

#[cfg(test)]
mod tests {
  use super::ROSAuth;

  #[test]
  fn debug_output_hides_the_password() {
    let auth = ROSAuth::new(
      "https://router.test".into(),
      "admin".into(),
      "s3cret".into(),
    );
    let shown = format!("{auth:?}");
    assert!(shown.contains("router.test"), "{shown}");
    assert!(
      shown.contains("admin") && !shown.contains("s3cret"),
      "{shown}"
    );
  }

  #[test]
  fn debug_output_redacts_endpoint_credentials_query_fragment_and_malformed_values() {
    for endpoint in [
      "https://url-user:url-secret@192.168.88.1/rest?token=url-token#url-frag",
      "url-user:url-secret@192.168.88.1",
      "not a url url-secret",
    ] {
      let auth = ROSAuth::new(endpoint.into(), "admin".into(), "pass-secret".into());
      let shown = format!("{auth:?}");
      for sensitive in [
        "url-user",
        "url-secret",
        "url-token",
        "url-frag",
        "pass-secret",
      ] {
        assert!(
          !shown.contains(sensitive),
          "ROSAuth Debug for {endpoint} leaked {sensitive}: {shown}"
        );
      }
    }
  }
}
