//  Copyright (c) 2026 Metaform Systems, Inc
//
//  This program and the accompanying materials are made available under the
//  terms of the Apache License, Version 2.0 which is available at
//  https://www.apache.org/licenses/LICENSE-2.0
//
//  SPDX-License-Identifier: Apache-2.0
//
//  Contributors:
//       Metaform Systems, Inc. - initial API and implementation
//

use axum::{Json, extract::State, response::IntoResponse};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize, Clone)]
pub struct AuthorizationServerMetadata {
    issuer: String,
    token_endpoint: String,
    jwks_uri: String,
    grant_types_supported: Vec<&'static str>,
    token_endpoint_auth_methods_supported: Vec<&'static str>,
}

/// The well-known URI suffix of the authorization server metadata (RFC 8414, section 3).
pub const WELL_KNOWN_METADATA: &str = "/.well-known/oauth-authorization-server";

impl AuthorizationServerMetadata {
    /// `base_path` is the path prefix the token exchange API is served under (empty for the root).
    pub fn new(issuer: impl Into<String>, base_path: &str) -> Self {
        let issuer = issuer.into();
        let base = format!("{}{base_path}", issuer.trim_end_matches('/'));
        let token_endpoint = format!("{base}/token");
        let jwks_uri = format!("{base}/.well-known/jwks.json");
        Self {
            issuer,
            token_endpoint,
            jwks_uri,
            grant_types_supported: vec!["urn:ietf:params:oauth:grant-type:token-exchange"],
            token_endpoint_auth_methods_supported: vec!["none"],
        }
    }

    /// Where this document is served (RFC 8414, section 3): the well-known suffix at the root of the host,
    /// followed by the path of the issuer, e.g. `/.well-known/oauth-authorization-server/api/auth` for the
    /// issuer `https://example.com/api/auth`. It does not depend on the path of the token exchange API.
    pub fn well_known_path(&self) -> String {
        let issuer_path = reqwest::Url::parse(&self.issuer)
            .map(|url| url.path().trim_end_matches('/').to_string())
            .unwrap_or_default();
        format!("{WELL_KNOWN_METADATA}{issuer_path}")
    }
}

pub async fn get_authorization_server_metadata(
    State(meta): State<Arc<AuthorizationServerMetadata>>,
) -> impl IntoResponse {
    Json(meta.as_ref().clone())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::AuthorizationServerMetadata;

    #[test]
    fn advertises_the_endpoints_at_the_issuer_without_base_path() {
        let meta = AuthorizationServerMetadata::new("https://jwtlet.example.com", "");
        assert_eq!(meta.issuer, "https://jwtlet.example.com");
        assert_eq!(meta.token_endpoint, "https://jwtlet.example.com/token");
        assert_eq!(meta.jwks_uri, "https://jwtlet.example.com/.well-known/jwks.json");
    }

    #[test]
    fn is_served_at_the_well_known_uri_of_the_issuer() {
        let at = |issuer| AuthorizationServerMetadata::new(issuer, "/api/auth").well_known_path();
        assert_eq!(
            at("https://jwtlet.example.com"),
            "/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            at("https://jwtlet.example.com/"),
            "/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            at("https://example.com/api/auth/"),
            "/.well-known/oauth-authorization-server/api/auth"
        );
    }

    #[test]
    fn advertises_the_endpoints_under_the_base_path_and_keeps_the_issuer() {
        let meta = AuthorizationServerMetadata::new("https://example.com/", "/api/auth");
        assert_eq!(meta.issuer, "https://example.com/");
        assert_eq!(meta.token_endpoint, "https://example.com/api/auth/token");
        assert_eq!(meta.jwks_uri, "https://example.com/api/auth/.well-known/jwks.json");
    }
}
