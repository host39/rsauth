//! `MicrosoftConfig`: the settings of Microsoft sign-in (Microsoft Entra ID access tokens checked
//! on every request), read from the `AUTH_MICROSOFT_*` variables only while `microsoft` is in
//! `AUTH_METHODS`.

use std::fmt;
use std::str::FromStr;

use uuid::Uuid;

use crate::config::{ConfigError, Reader};

pub(crate) const TENANT_ID: &str = "AUTH_MICROSOFT_TENANT_ID";
pub(crate) const CLIENT_ID: &str = "AUTH_MICROSOFT_CLIENT_ID";
pub(crate) const CLOUD: &str = "AUTH_MICROSOFT_CLOUD";
pub(crate) const AUDIENCES: &str = "AUTH_MICROSOFT_AUDIENCES";
pub(crate) const CLIENTS: &str = "AUTH_MICROSOFT_CLIENTS";
pub(crate) const SCOPE: &str = "AUTH_MICROSOFT_SCOPE";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_MICROSOFT_NEW_ACCOUNTS";

/// The scope an access token must carry by default: the API scope the application registration
/// exposes (`api://<client-id>/access_as_user`), as `scp` lists it.
const DEFAULT_SCOPE: &str = "access_as_user";
/// Longest scope or audience accepted.
const MAX_VALUE_CHARS: usize = 256;

/// The Microsoft cloud whose sign-in service issues the tokens. Each has its own host, and the
/// library only ever fetches signing keys from that host.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum MicrosoftCloud {
    /// `login.microsoftonline.com` (`global`).
    #[default]
    Global,
    /// Azure Government, `login.microsoftonline.us` (`us-government`).
    UsGovernment,
    /// Azure operated by 21Vianet, `login.partner.microsoftonline.cn` (`china`).
    China,
}

impl MicrosoftCloud {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::UsGovernment => "us-government",
            Self::China => "china",
        }
    }

    /// The host of the cloud's sign-in service.
    pub fn host(&self) -> &'static str {
        match self {
            Self::Global => "login.microsoftonline.com",
            Self::UsGovernment => "login.microsoftonline.us",
            Self::China => "login.partner.microsoftonline.cn",
        }
    }
}

impl fmt::Display for MicrosoftCloud {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for MicrosoftCloud {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "us-government" => Ok(Self::UsGovernment),
            "china" => Ok(Self::China),
            _ => Err(ConfigError {
                fields: vec![CLOUD],
            }),
        }
    }
}

/// What the first sign-in of someone without an account creates.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum NewAccounts {
    /// A tentative account that waits for approval (`pending`, the default): the guard refuses
    /// it except on routes that admit pending accounts, so the application decides what happens
    /// next (show a notice, collect more details, or wait for an administrator).
    #[default]
    Pending,
    /// An account that can use the application at once (`active`).
    Active,
}

impl NewAccounts {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }
}

impl fmt::Display for NewAccounts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for NewAccounts {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "active" => Ok(Self::Active),
            _ => Err(ConfigError {
                fields: vec![NEW_ACCOUNTS],
            }),
        }
    }
}

/// Settings of Microsoft sign-in: which application registration's access tokens are accepted.
/// Only single-tenant registrations are supported: the tenant id is a GUID, never `common` or
/// `organizations`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MicrosoftConfig {
    tenant_id: String,
    client_id: String,
    cloud: MicrosoftCloud,
    audiences: Vec<String>,
    clients: Vec<String>,
    scope: String,
    new_accounts: NewAccounts,
}

impl MicrosoftConfig {
    /// Starts from the defaults for the registration with this Directory (tenant) id and
    /// Application (client) id.
    pub fn builder(tenant_id: impl Into<String>, client_id: impl Into<String>) -> MicrosoftBuilder {
        MicrosoftBuilder {
            tenant_id: tenant_id.into(),
            client_id: client_id.into(),
            cloud: MicrosoftCloud::default(),
            audiences: Vec::new(),
            clients: Vec::new(),
            scope: DEFAULT_SCOPE.to_owned(),
            new_accounts: NewAccounts::default(),
        }
    }

    /// The Directory (tenant) id, as a lowercase GUID.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// The Application (client) id of the API's registration, as a lowercase GUID.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn cloud(&self) -> MicrosoftCloud {
        self.cloud
    }

    /// Every accepted `aud` value: the client id, `api://<client-id>`, and the extra audiences
    /// (`AUTH_MICROSOFT_AUDIENCES`).
    pub fn audiences(&self) -> Vec<String> {
        let mut audiences = vec![self.client_id.clone(), format!("api://{}", self.client_id)];
        for audience in &self.audiences {
            if !audiences.contains(audience) {
                audiences.push(audience.clone());
            }
        }
        audiences
    }

    /// The Application (client) ids of the apps allowed to call the API (the token's `azp`), as
    /// lowercase GUIDs. Empty (the default) allows every app the tenant consented to.
    pub fn clients(&self) -> &[String] {
        &self.clients
    }

    /// The scope every token must list in `scp`. Default `access_as_user`.
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// What the first sign-in of someone without an account creates. Default
    /// [`NewAccounts::Pending`].
    pub fn new_accounts(&self) -> NewAccounts {
        self.new_accounts
    }

    /// The `iss` of v2.0 access tokens: `https://<host>/<tenant-id>/v2.0`.
    pub fn issuer(&self) -> String {
        format!("https://{}/{}/v2.0", self.cloud.host(), self.tenant_id)
    }

    /// Where the tenant's signing keys are published (JSON Web Key Set).
    pub fn keys_url(&self) -> String {
        format!(
            "https://{}/{}/discovery/v2.0/keys",
            self.cloud.host(),
            self.tenant_id
        )
    }

    /// Reads the `AUTH_MICROSOFT_*` variables; `None` when any is invalid (each is reported to
    /// `reader`).
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let tenant_id = reader.text(TENANT_ID);
        let client_id = reader.text(CLIENT_ID);
        if tenant_id.is_none() {
            reader.reject(TENANT_ID);
        }
        if client_id.is_none() {
            reader.reject(CLIENT_ID);
        }
        let cloud = reader.choice(CLOUD, MicrosoftCloud::default());
        let audiences = reader.list::<String>(AUDIENCES);
        let clients = reader.list::<String>(CLIENTS);
        let scope = reader.text(SCOPE);
        let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
        let mut builder = Self::builder(tenant_id?, client_id?)
            .cloud(cloud)
            .audiences(audiences)
            .clients(clients)
            .new_accounts(new_accounts);
        if let Some(scope) = scope {
            builder = builder.scope(scope);
        }
        match builder.build() {
            Ok(config) => Some(config),
            Err(error) => {
                for field in error.fields {
                    reader.reject(field);
                }
                None
            }
        }
    }
}

/// Builds a [`MicrosoftConfig`]; [`MicrosoftBuilder::build`] validates it, and its errors name
/// the matching `AUTH_MICROSOFT_*` variables.
#[derive(Clone, Debug)]
pub struct MicrosoftBuilder {
    tenant_id: String,
    client_id: String,
    cloud: MicrosoftCloud,
    audiences: Vec<String>,
    clients: Vec<String>,
    scope: String,
    new_accounts: NewAccounts,
}

impl MicrosoftBuilder {
    #[must_use]
    pub fn cloud(mut self, cloud: MicrosoftCloud) -> Self {
        self.cloud = cloud;
        self
    }

    /// Extra accepted `aud` values besides the client id and `api://<client-id>` (for example a
    /// custom Application ID URI).
    #[must_use]
    pub fn audiences(mut self, audiences: Vec<String>) -> Self {
        self.audiences = audiences;
        self
    }

    /// Only tokens these apps requested (`azp`, Application (client) ids) are accepted, for
    /// example the web app's own registration. Empty allows every app the tenant consented to.
    #[must_use]
    pub fn clients(mut self, clients: Vec<String>) -> Self {
        self.clients = clients;
        self
    }

    /// The scope every token must list in `scp`.
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = scope.into();
        self
    }

    #[must_use]
    pub fn new_accounts(mut self, new_accounts: NewAccounts) -> Self {
        self.new_accounts = new_accounts;
        self
    }

    pub fn build(self) -> Result<MicrosoftConfig, ConfigError> {
        let tenant_id = guid(&self.tenant_id);
        let client_id = guid(&self.client_id);
        let clients: Option<Vec<String>> = self.clients.iter().map(|client| guid(client)).collect();
        let plain = |value: &str| {
            !value.is_empty()
                && value.chars().count() <= MAX_VALUE_CHARS
                && !value
                    .chars()
                    .any(|char| char.is_whitespace() || char.is_control() || char == ',')
        };
        let checks = [
            (TENANT_ID, tenant_id.is_some()),
            (CLIENT_ID, client_id.is_some()),
            (AUDIENCES, self.audiences.iter().all(|value| plain(value))),
            (CLIENTS, clients.is_some()),
            (SCOPE, plain(&self.scope)),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(field, _)| field)
            .collect();
        match (tenant_id, client_id, clients) {
            (Some(tenant_id), Some(client_id), Some(clients)) if fields.is_empty() => {
                Ok(MicrosoftConfig {
                    tenant_id,
                    client_id,
                    cloud: self.cloud,
                    audiences: self.audiences,
                    clients,
                    scope: self.scope,
                    new_accounts: self.new_accounts,
                })
            }
            _ => Err(ConfigError { fields }),
        }
    }
}

/// A GUID other than the nil one, as lowercase hyphenated text (the form Microsoft's tokens
/// use), or `None`.
fn guid(value: &str) -> Option<String> {
    Uuid::try_parse(value.trim())
        .ok()
        .filter(|id| !id.is_nil())
        .map(|id| id.hyphenated().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const CLIENT: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";

    #[test]
    fn normalizes_ids_and_derives_the_endpoints() {
        let config = MicrosoftConfig::builder(TENANT, CLIENT)
            .build()
            .expect("valid");
        assert_eq!(config.client_id(), "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert_eq!(
            config.issuer(),
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
        );
        assert_eq!(
            config.keys_url(),
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/discovery/v2.0/keys"
        );
        assert_eq!(config.scope(), "access_as_user");
        assert_eq!(config.new_accounts(), NewAccounts::Pending);
        assert_eq!(
            config.audiences(),
            [
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "api://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            ]
        );
    }

    #[test]
    fn other_clouds_use_their_own_host() {
        let config = MicrosoftConfig::builder(TENANT, CLIENT)
            .cloud(MicrosoftCloud::UsGovernment)
            .build()
            .expect("valid");
        assert!(
            config
                .issuer()
                .starts_with("https://login.microsoftonline.us/")
        );
        assert_eq!(
            "US-Government".parse::<MicrosoftCloud>(),
            Ok(config.cloud())
        );
        assert!("azure".parse::<MicrosoftCloud>().is_err());
    }

    #[test]
    fn extra_audiences_follow_the_defaults_once() {
        let config = MicrosoftConfig::builder(TENANT, CLIENT)
            .audiences(vec![
                "api://my-app".to_owned(),
                "api://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned(),
            ])
            .build()
            .expect("valid");
        assert_eq!(config.audiences().len(), 3);
        assert_eq!(config.audiences()[2], "api://my-app");
    }

    #[test]
    fn rejects_tenants_that_are_not_guids() {
        for tenant in [
            "common",
            "organizations",
            "",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let error = MicrosoftConfig::builder(tenant, CLIENT)
                .build()
                .expect_err("invalid");
            assert_eq!(error.fields, [TENANT_ID]);
        }
    }

    #[test]
    fn rejects_blank_or_spaced_scopes_and_audiences() {
        let error = MicrosoftConfig::builder(TENANT, "not-a-guid")
            .scope("a b")
            .audiences(vec![String::new()])
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [CLIENT_ID, AUDIENCES, SCOPE]);
    }

    #[test]
    fn client_apps_are_guids() {
        let config = MicrosoftConfig::builder(TENANT, CLIENT)
            .clients(vec!["BBBBBBBB-0000-4000-8000-000000000001".to_owned()])
            .build()
            .expect("valid");
        assert_eq!(config.clients(), ["bbbbbbbb-0000-4000-8000-000000000001"]);
        assert!(
            MicrosoftConfig::builder(TENANT, CLIENT)
                .build()
                .expect("valid")
                .clients()
                .is_empty()
        );
        let error = MicrosoftConfig::builder(TENANT, CLIENT)
            .clients(vec!["web-app".to_owned()])
            .build()
            .expect_err("not a GUID");
        assert_eq!(error.fields, [CLIENTS]);
    }

    #[test]
    fn new_accounts_read_in_any_case() {
        assert_eq!("ACTIVE".parse::<NewAccounts>(), Ok(NewAccounts::Active));
        assert_eq!("pending".parse::<NewAccounts>(), Ok(NewAccounts::Pending));
        assert!("open".parse::<NewAccounts>().is_err());
    }
}
