use std::fmt::{Debug, Formatter};

/// RouterOS endpoint and login for [`super::ROSClient::new`].
///
/// `Debug` shows the endpoint and the user but never the password.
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

impl Debug for ROSAuth {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ROSAuth")
      .field("endpoint", &self.endpoint)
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
    assert!(shown.contains("admin") && !shown.contains("s3cret"));
  }
}
