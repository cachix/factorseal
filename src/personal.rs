//! Versioned personal items, independent of password-manager transfer formats.
#[cfg(feature = "transfer")]
use anyhow::anyhow;
use anyhow::{Context as _, bail};
#[cfg(feature = "transfer")]
use legacy::LegacyField;
use legacy::{LegacyFieldSection, LegacySecret};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PersonalFieldType {
    Text,
    Concealed,
    Url,
    Email,
    Phone,
    Date,
    MonthYear,
    Totp,
    Multiline,
    Boolean,
    CardNumber,
    SshKey,
    Address,
    Reference,
    /// Retains the source type without interpreting its value.
    Unknown(String),
}

impl PersonalFieldType {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::Concealed => "Password",
            Self::Url => "Website",
            Self::Email => "Email",
            Self::Phone => "Phone",
            Self::Date => "Date",
            Self::MonthYear => "Month and year",
            Self::Totp => "One-time password",
            Self::Multiline => "Multiline text",
            Self::Boolean => "Boolean",
            Self::CardNumber => "Card number",
            Self::SshKey => "SSH key",
            Self::Address => "Address",
            Self::Reference => "Reference",
            Self::Unknown(_) => "Imported field",
        }
    }
    #[must_use]
    pub fn concealed(&self) -> bool {
        matches!(
            self,
            Self::Concealed | Self::Totp | Self::CardNumber | Self::SshKey | Self::Unknown(_)
        )
    }
}

#[derive(Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalField {
    pub id: String,
    pub label: String,
    pub field_type: PersonalFieldType,
    pub concealed: bool,
    /// JSON accommodates structured addresses, references, and unknown source types.
    pub value: serde_json::Value,
}

impl std::fmt::Debug for PersonalField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonalField([REDACTED])")
    }
}

impl PersonalField {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        field_type: PersonalFieldType,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            concealed: field_type.concealed(),
            field_type,
            value: value.into(),
        }
    }

    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.value.as_str()
    }

    #[must_use]
    pub fn is_concealed(&self) -> bool {
        self.concealed || self.field_type.concealed()
    }

    #[must_use]
    pub fn card_ending(&self) -> Option<String> {
        let number = self
            .text()
            .filter(|_| self.field_type == PersonalFieldType::CardNumber)?;
        let digits = || number.chars().filter(char::is_ascii_digit);
        let count = digits().count();
        let valid = number
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-'));
        (valid && count > 4).then(|| digits().skip(count - 4).collect())
    }
}

impl Drop for PersonalField {
    fn drop(&mut self) {
        self.label.zeroize();
        zeroize_json_strings(&mut self.value);
    }
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalSection {
    pub id: String,
    pub label: String,
    pub fields: Vec<PersonalField>,
}

impl Drop for PersonalSection {
    fn drop(&mut self) {
        self.label.zeroize();
    }
}

#[derive(Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalSecret {
    format: String,
    version: u16,
    pub id: String,
    pub kind: PersonalSecretKind,
    pub title: String,
    pub sections: Vec<PersonalSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) passkeys: Vec<passkey::Passkey>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub archived: bool,
    /// Original source properties that have no native equivalent, encrypted with the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<serde_json::Value>,
}

impl std::fmt::Debug for PersonalSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonalSecret([REDACTED])")
    }
}

impl Drop for PersonalSecret {
    fn drop(&mut self) {
        self.title.zeroize();
        self.notes.zeroize();
        self.folder.zeroize();
        self.tags.zeroize();
        if let Some(source) = &mut self.source {
            zeroize_json_strings(source);
        }
    }
}

impl PersonalSecretKind {
    pub const ALL: [Self; 10] = [
        Self::Login,
        Self::SecureNote,
        Self::Card,
        Self::Identity,
        Self::SshKey,
        Self::ApiCredential,
        Self::Passport,
        Self::BankAccount,
        Self::Document,
        Self::Generic,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::SecureNote => "Secure note",
            Self::Card => "Card",
            Self::Identity => "Identity",
            Self::SshKey => "SSH key",
            Self::ApiCredential => "API credential",
            Self::Passport => "Passport",
            Self::BankAccount => "Bank account",
            Self::Document => "Document",
            Self::Generic => "Other",
        }
    }
}

impl PersonalSecret {
    #[must_use]
    pub fn new(kind: PersonalSecretKind, title: String) -> Self {
        Self {
            format: PERSONAL_FORMAT.into(),
            version: 2,
            id: uuid::Uuid::new_v4().to_string(),
            kind,
            title,
            sections: Vec::new(),
            passkeys: Vec::new(),
            notes: None,
            folder: None,
            tags: Vec::new(),
            favorite: false,
            archived: false,
            source: None,
        }
    }

    #[must_use]
    pub fn template(kind: PersonalSecretKind, title: String) -> Self {
        use PersonalFieldType as T;
        let fields: &[(&str, &str, T)] = match kind {
            PersonalSecretKind::Login => &[
                ("username", "Username", T::Text),
                ("password", "Password", T::Concealed),
                ("url-0", "Website", T::Url),
                ("totp", "One-time password", T::Totp),
            ],
            PersonalSecretKind::SecureNote => &[("note", "Note", T::Multiline)],
            PersonalSecretKind::Card => &[
                ("cardholderName", "Cardholder", T::Text),
                ("number", "Card number", T::CardNumber),
                ("expMonth", "Expiry month", T::Text),
                ("expYear", "Expiry year", T::Text),
                ("code", "Security code", T::Concealed),
            ],
            PersonalSecretKind::Identity => &[
                ("firstName", "First name", T::Text),
                ("lastName", "Last name", T::Text),
                ("email", "Email", T::Email),
                ("phone", "Phone", T::Phone),
            ],
            PersonalSecretKind::SshKey => &[
                ("private-key", "Private key", T::SshKey),
                ("public-key", "Public key", T::Multiline),
                ("passphrase", "Passphrase", T::Concealed),
            ],
            PersonalSecretKind::ApiCredential => &[
                ("username", "Account", T::Text),
                ("token", "Token", T::Concealed),
                ("url", "Endpoint", T::Url),
            ],
            PersonalSecretKind::Passport => &[
                ("name", "Full name", T::Text),
                ("number", "Passport number", T::Concealed),
                ("country", "Issuing country", T::Text),
                ("expiry", "Expiry date", T::Date),
            ],
            PersonalSecretKind::BankAccount => &[
                ("bank", "Bank", T::Text),
                ("account", "Account number", T::Concealed),
                ("routing", "Routing number", T::Text),
                ("iban", "IBAN", T::Concealed),
            ],
            PersonalSecretKind::Document => &[("description", "Description", T::Multiline)],
            PersonalSecretKind::Generic => &[("password", "Secret value", T::Concealed)],
        };
        let mut item = Self::new(kind, title);
        item.sections.push(PersonalSection {
            id: section_id(kind).into(),
            label: kind.label().into(),
            fields: fields
                .iter()
                .map(|(id, label, ty)| PersonalField::new(*id, *label, ty.clone(), ""))
                .collect(),
        });
        item
    }

    #[must_use]
    pub fn generic(title: String, value: String) -> Self {
        let mut item = Self::template(PersonalSecretKind::Generic, title);
        item.sections[0].fields[0].value = value.into();
        item
    }

    #[must_use]
    pub fn login(title: String, website: &str, username: &str) -> Self {
        let mut item = Self::template(PersonalSecretKind::Login, title);
        for field in &mut item.sections[0].fields {
            match field.id.as_str() {
                "username" => field.value = username.into(),
                "url-0" => field.value = website.into(),
                _ => {}
            }
        }
        item
    }

    pub fn set_password(&mut self, password: &str) {
        for field in self
            .sections
            .iter_mut()
            .flat_map(|section| &mut section.fields)
            .filter(|field| field.id == "password")
        {
            field.value = password.into();
        }
    }

    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.sections
            .iter()
            .flat_map(|section| &section.fields)
            .find(|field| field.id == "username")
            .filter(|field| !field.is_concealed())
            .and_then(PersonalField::text)
            .filter(|username| !username.is_empty())
    }

    /// Relying-party IDs for display. The website field can be edited independently.
    pub fn passkey_sites(&self) -> impl Iterator<Item = &str> {
        self.passkeys.iter().map(|passkey| passkey.rp_id.as_str())
    }

    /// Site, credential ID and account label for displaying or removing a passkey.
    pub fn website_passkeys(&self) -> impl Iterator<Item = (&str, [u8; 32], Option<&str>)> {
        self.passkeys.iter().map(|passkey| {
            (
                passkey.rp_id.as_str(),
                passkey.credential_id,
                passkey.account.as_deref(),
            )
        })
    }

    #[must_use]
    pub fn website_host(&self) -> Option<String> {
        self.sections
            .iter()
            .flat_map(|section| &section.fields)
            .filter(|field| field.field_type == PersonalFieldType::Url && !field.concealed)
            .filter_map(PersonalField::text)
            .find_map(website::host)
    }

    #[must_use]
    pub fn login_credentials(&self) -> Option<(&str, &str)> {
        Some((self.only_text("username")?, self.only_text("password")?))
    }

    fn only_text(&self, id: &str) -> Option<&str> {
        let mut fields = self
            .sections
            .iter()
            .flat_map(|section| &section.fields)
            .filter(|field| field.id == id);
        match (fields.next(), fields.next()) {
            (Some(field), None) => field.text(),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_fillable_login(&self) -> bool {
        self.kind == PersonalSecretKind::Login
            && !self.archived
            && self.login_credentials().is_some()
    }

    #[must_use]
    pub fn is_login_for(&self, origin: &str) -> bool {
        self.is_fillable_login() && self.has_website_origin(origin)
    }

    pub(crate) fn has_website_origin(&self, origin: &str) -> bool {
        self.sections
            .iter()
            .flat_map(|section| &section.fields)
            .filter(|field| field.field_type == PersonalFieldType::Url)
            .filter_map(PersonalField::text)
            .any(|value| website::origin(value).as_deref() == Some(origin))
    }

    #[must_use]
    pub fn one_time_password(&self) -> Option<&str> {
        self.sections
            .iter()
            .flat_map(|section| &section.fields)
            .find(|field| field.field_type == PersonalFieldType::Totp)
            .and_then(PersonalField::text)
    }

    pub fn set_one_time_password(&mut self, link: &str) {
        if let Some(field) = self
            .sections
            .iter_mut()
            .flat_map(|section| &mut section.fields)
            .find(|field| field.field_type == PersonalFieldType::Totp)
        {
            field.value = link.into();
            return;
        }
        let fields = || self.sections.iter().flat_map(|section| &section.fields);
        let id = (0..=fields().count())
            .map(|number| format!("custom-{number}"))
            .find(|id| !fields().any(|field| field.id == *id))
            .unwrap_or_default();
        let field = PersonalField::new(
            id,
            PersonalFieldType::Totp.label(),
            PersonalFieldType::Totp,
            link,
        );
        match self
            .sections
            .iter_mut()
            .find(|section| section.id == CUSTOM_SECTION)
        {
            Some(section) => section.fields.push(field),
            None => self.sections.push(PersonalSection {
                id: CUSTOM_SECTION.into(),
                label: CUSTOM_SECTION_LABEL.into(),
                fields: vec![field],
            }),
        }
    }

    pub fn encode(&self) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map(Zeroizing::new)
            .context("could not encode personal item")?;
        // Leave room for base64 and request metadata inside the 1 MiB IPC envelope.
        if bytes.len() > 512 * 1024 {
            bail!("personal item exceeds the 512 KiB storage limit");
        }
        Ok(bytes)
    }

    pub fn decode(title: &str, bytes: &[u8]) -> anyhow::Result<Self> {
        if let Ok(header) = serde_json::from_slice::<PersonalHeader<'_>>(bytes)
            && header.format == Some(PERSONAL_FORMAT)
        {
            return match header.version {
                Some(1) => Self::from_legacy(LegacySecret::decode(title, bytes)?),
                Some(2) => {
                    let item: Self =
                        serde_json::from_slice(bytes).context("invalid personal item")?;
                    item.validate()?;
                    Ok(item)
                }
                _ => bail!("unsupported FactorSeal personal-secret version"),
            };
        }
        Self::from_legacy(LegacySecret::decode(title, bytes)?)
    }

    /// Decode the current storage format without interpreting malformed data as a legacy password.
    pub fn decode_current(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() > 512 * 1024 {
            bail!("personal item exceeds the 512 KiB storage limit");
        }
        let item: Self = serde_json::from_slice(bytes).context("invalid personal item")?;
        item.validate()?;
        if !item.has_storage_id() {
            bail!("personal item ID cannot be used as a storage address");
        }
        Ok(item)
    }

    pub(crate) fn has_storage_id(&self) -> bool {
        !self.id.is_empty() && self.id.len() <= 1024 && !self.id.chars().any(char::is_control)
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.format != PERSONAL_FORMAT || self.version != 2 || self.id.is_empty() {
            bail!("invalid personal-item format, version or ID");
        }
        if !self.passkeys.is_empty() {
            let mut ids = HashSet::new();
            if self.kind != PersonalSecretKind::Login
                || !self.passkeys.iter().all(|passkey| {
                    passkey.valid() && ids.insert((&passkey.rp_id, passkey.credential_id))
                })
            {
                bail!("invalid passkeys on personal item");
            }
        }
        let mut sections = HashSet::new();
        for section in &self.sections {
            if section.id.is_empty() || !sections.insert(&section.id) {
                bail!("duplicate or empty section ID");
            }
            let mut fields = HashSet::new();
            for field in &section.fields {
                if field.id.is_empty() || !fields.insert(&field.id) {
                    bail!("duplicate or empty field ID");
                }
                let valid = match field.field_type {
                    PersonalFieldType::Unknown(_)
                    | PersonalFieldType::SshKey
                    | PersonalFieldType::Email
                    | PersonalFieldType::Address
                    | PersonalFieldType::Reference => true,
                    PersonalFieldType::Boolean => {
                        field.value.is_boolean()
                            || matches!(field.text(), Some("true" | "false" | ""))
                    }
                    PersonalFieldType::Date | PersonalFieldType::MonthYear => {
                        field.value.is_string() || field.value.is_number()
                    }
                    _ => field.value.is_string(),
                };
                if !valid {
                    bail!("field value does not match its type");
                }
                if field.field_type.concealed() && !field.concealed {
                    bail!("sensitive field must be concealed");
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn from_legacy(mut old: LegacySecret) -> anyhow::Result<Self> {
        let bytes = old.encode()?;
        let mut item = Self::new(old.kind, std::mem::take(&mut old.title));
        item.id = format!("legacy-{}", hex::encode(Sha256::digest(&*bytes)));
        item.notes = old.notes.take();
        item.folder = old.folder.take();
        item.tags = std::mem::take(&mut old.tags);
        item.favorite = old.favorite;
        item.archived = old.archived;
        let mut account = PersonalSection {
            id: "account".into(),
            label: "Account".into(),
            fields: Vec::new(),
        };
        for (id, label, ty, value) in [
            (
                "username",
                "Username",
                PersonalFieldType::Text,
                old.username.take(),
            ),
            (
                "password",
                "Password",
                PersonalFieldType::Concealed,
                old.password.take(),
            ),
            (
                "totp",
                "One-time password",
                PersonalFieldType::Totp,
                old.totp.take(),
            ),
        ] {
            if let Some(value) = value {
                account
                    .fields
                    .push(PersonalField::new(id, label, ty, value));
            }
        }
        for (index, url) in old.urls.drain(..).enumerate() {
            account.fields.push(PersonalField::new(
                format!("url-{index}"),
                "Website",
                PersonalFieldType::Url,
                url,
            ));
        }
        if !account.fields.is_empty() {
            item.sections.push(account);
        }
        for section in [
            LegacyFieldSection::Card,
            LegacyFieldSection::Identity,
            LegacyFieldSection::Custom,
        ] {
            let id = match section {
                LegacyFieldSection::Card => "card",
                LegacyFieldSection::Identity => "identity",
                LegacyFieldSection::Custom => "custom",
            };
            let mut group = PersonalSection {
                id: id.into(),
                label: id.into(),
                fields: Vec::new(),
            };
            for (index, field) in old
                .custom_fields
                .iter_mut()
                .enumerate()
                .filter(|(_, f)| f.section == section)
            {
                let ty = if section == LegacyFieldSection::Custom {
                    match field.field_type {
                        0 => PersonalFieldType::Text,
                        1 => PersonalFieldType::Concealed,
                        2 => PersonalFieldType::Boolean,
                        3 => PersonalFieldType::Reference,
                        n => PersonalFieldType::Unknown(format!("bitwarden-{n}")),
                    }
                } else if field.name == "number" && section == LegacyFieldSection::Card {
                    PersonalFieldType::CardNumber
                } else if matches!(
                    field.name.as_str(),
                    "code" | "ssn" | "passportNumber" | "licenseNumber"
                ) {
                    PersonalFieldType::Concealed
                } else {
                    PersonalFieldType::Text
                };
                let value = if let Some(linked) = field.linked_id {
                    serde_json::json!({"linkedId": linked, "value": field.value})
                } else {
                    serde_json::Value::String(std::mem::take(&mut field.value))
                };
                group.fields.push(PersonalField::new(
                    if section == LegacyFieldSection::Custom {
                        format!("custom-{index}")
                    } else {
                        field.name.clone()
                    },
                    field.name.clone(),
                    ty,
                    value,
                ));
            }
            if !group.fields.is_empty() {
                item.sections.push(group);
            }
        }
        item.validate()?;
        Ok(item)
    }

    #[allow(clippy::too_many_lines)]
    #[cfg(feature = "transfer")]
    pub(crate) fn to_legacy(&self) -> anyhow::Result<LegacySecret> {
        self.validate()?;
        let loss = || {
            anyhow!(
                "this transfer format cannot preserve all fields or metadata; use an encrypted FactorSeal archive for a lossless export"
            )
        };
        if self.source.is_some()
            || !matches!(
                self.kind,
                PersonalSecretKind::Login
                    | PersonalSecretKind::Generic
                    | PersonalSecretKind::SecureNote
                    | PersonalSecretKind::Card
                    | PersonalSecretKind::Identity
            )
        {
            return Err(loss());
        }
        let mut old = LegacySecret::new(self.kind, self.title.clone());
        let template = Self::template(self.kind, String::new());
        old.notes.clone_from(&self.notes);
        old.folder.clone_from(&self.folder);
        old.tags.clone_from(&self.tags);
        old.favorite = self.favorite;
        old.archived = self.archived;
        for section in &self.sections {
            if ![section.id.as_str(), "Account", self.kind.label()]
                .contains(&section.label.as_str())
            {
                return Err(loss());
            }
            for field in &section.fields {
                if section.id == "account" {
                    let text = field.text().ok_or_else(loss)?.to_owned();
                    let expected_label = match field.id.as_str() {
                        "username" => "Username",
                        "password" if self.kind == PersonalSecretKind::Generic => "Secret value",
                        "password" => "Password",
                        "totp" => "One-time password",
                        _ => "Website",
                    };
                    if field.label != expected_label
                        && !(field.id == "password" && field.label == "Password")
                    {
                        return Err(loss());
                    }
                    match (field.id.as_str(), &field.field_type) {
                        ("username", PersonalFieldType::Text) if !field.concealed => {
                            old.username = nonempty(text);
                        }
                        ("password", PersonalFieldType::Concealed) => old.password = nonempty(text),
                        ("totp", PersonalFieldType::Totp) => old.totp = nonempty(text),
                        (id, PersonalFieldType::Url)
                            if id.starts_with("url-") && !field.concealed =>
                        {
                            if !text.is_empty() {
                                old.urls.push(text);
                            }
                        }
                        _ => return Err(loss()),
                    }
                } else {
                    let legacy_section = match section.id.as_str() {
                        "card" if self.kind == PersonalSecretKind::Card => LegacyFieldSection::Card,
                        "identity" if self.kind == PersonalSecretKind::Identity => {
                            LegacyFieldSection::Identity
                        }
                        "custom" => LegacyFieldSection::Custom,
                        _ => return Err(loss()),
                    };
                    if legacy_section != LegacyFieldSection::Custom
                        && field.label != field.id
                        && !template
                            .sections
                            .iter()
                            .flat_map(|section| &section.fields)
                            .any(|standard| {
                                standard.id == field.id && standard.label == field.label
                            })
                    {
                        return Err(loss());
                    }
                    if field.field_type == PersonalFieldType::Reference
                        && field.value.as_object().is_some_and(|object| {
                            object
                                .keys()
                                .any(|key| !["linkedId", "value"].contains(&key.as_str()))
                        })
                    {
                        return Err(loss());
                    }
                    let (ty, linked_id, value) = match &field.field_type {
                        PersonalFieldType::Text if !field.concealed => {
                            (0, None, field.text().ok_or_else(loss)?.to_owned())
                        }
                        PersonalFieldType::Concealed => {
                            (1, None, field.text().ok_or_else(loss)?.to_owned())
                        }
                        PersonalFieldType::CardNumber
                            if legacy_section == LegacyFieldSection::Card =>
                        {
                            (0, None, field.text().ok_or_else(loss)?.to_owned())
                        }
                        PersonalFieldType::Boolean => (
                            2,
                            None,
                            field
                                .text()
                                .map_or_else(|| field.value.to_string(), str::to_owned),
                        ),
                        PersonalFieldType::Reference => (
                            3,
                            field
                                .value
                                .get("linkedId")
                                .and_then(serde_json::Value::as_u64),
                            field
                                .value
                                .get("value")
                                .and_then(serde_json::Value::as_str)
                                .or_else(|| field.text())
                                .unwrap_or_default()
                                .to_owned(),
                        ),
                        PersonalFieldType::Unknown(t) if t.starts_with("bitwarden-") => (
                            t[10..].parse::<u64>()?,
                            None,
                            field.text().ok_or_else(loss)?.to_owned(),
                        ),
                        _ => return Err(loss()),
                    };
                    old.custom_fields.push(LegacyField {
                        name: if legacy_section == LegacyFieldSection::Custom {
                            field.label.clone()
                        } else {
                            field.id.clone()
                        },
                        value,
                        section: legacy_section,
                        field_type: if legacy_section == LegacyFieldSection::Custom {
                            ty
                        } else {
                            0
                        },
                        linked_id,
                    });
                }
            }
        }
        Ok(old)
    }
}

fn section_id(kind: PersonalSecretKind) -> &'static str {
    match kind {
        PersonalSecretKind::Login | PersonalSecretKind::Generic => "account",
        PersonalSecretKind::Card => "card",
        PersonalSecretKind::Identity => "identity",
        _ => "details",
    }
}

#[cfg(all(test, feature = "transfer"))]
mod tests {
    use super::*;
    use crate::transfer::{TransferFormat, export_manager, import_manager};

    #[test]
    fn rejects_oversized_items_and_redacts_debug_output() {
        let mut item = PersonalSecret::generic("Example".into(), "do-not-log".into());
        item.notes = Some("do-not-log".into());
        item.source = Some(serde_json::json!({"private":"do-not-log"}));
        assert!(!format!("{item:?}").contains("do-not-log"));
        assert!(!format!("{:?}", item.sections[0].fields[0]).contains("do-not-log"));
        item.sections[0].fields[0].value = "x".repeat(512 * 1024).into();
        assert!(item.encode().unwrap_err().to_string().contains("512 KiB"));
        assert!(PersonalSecret::decode("binary", &[255]).is_err());
    }

    #[test]
    fn username_is_the_filled_username_field() {
        let mut login = PersonalSecret::template(PersonalSecretKind::Login, "Login".into());
        assert_eq!(login.username(), None);
        login.sections[0].fields[0].value = "alice".into();
        assert_eq!(login.username(), Some("alice"));
        let card = PersonalSecret::template(PersonalSecretKind::Card, "Card".into());
        assert_eq!(card.username(), None);
    }

    #[test]
    fn card_endings_are_the_last_four_digits_of_a_card_number() {
        let number = |value: &str| {
            PersonalField::new(
                "number",
                "Card number",
                PersonalFieldType::CardNumber,
                value,
            )
        };
        assert_eq!(
            number("4111111111114242").card_ending().as_deref(),
            Some("4242")
        );
        assert_eq!(
            number("4111 1111-1111 4242").card_ending().as_deref(),
            Some("4242")
        );
        assert_eq!(number("4242").card_ending(), None);
        assert_eq!(number("4111 1111 1111 424x").card_ending(), None);
        assert_eq!(number("").card_ending(), None);
        let code = PersonalField::new("code", "Code", PersonalFieldType::Concealed, "41114242");
        assert_eq!(code.card_ending(), None);
    }

    #[test]
    fn one_time_passwords_replace_the_first_one_or_become_a_custom_field() {
        let mut login = PersonalSecret::template(PersonalSecretKind::Login, "GitHub".into());
        login.set_one_time_password("JBSWY3DPEHPK3PXP");
        login.set_one_time_password("GEZDGNBVGY3TQOJQ");
        assert_eq!(login.one_time_password(), Some("GEZDGNBVGY3TQOJQ"));
        assert_eq!(login.sections.len(), 1);
        let mut key = PersonalSecret::template(PersonalSecretKind::ApiCredential, "Hetzner".into());
        assert_eq!(key.one_time_password(), None);
        key.set_one_time_password("JBSWY3DPEHPK3PXP");
        let custom = key.sections.last().unwrap();
        assert_eq!(
            (
                custom.id.as_str(),
                custom.fields[0].id.as_str(),
                custom.fields[0].label.as_str()
            ),
            (CUSTOM_SECTION, "custom-0", "One-time password")
        );
        assert_eq!(key.one_time_password(), Some("JBSWY3DPEHPK3PXP"));
        let mut pin = PersonalSecret::template(PersonalSecretKind::ApiCredential, "Bank".into());
        pin.sections.push(PersonalSection {
            id: CUSTOM_SECTION.into(),
            label: CUSTOM_SECTION_LABEL.into(),
            fields: vec![PersonalField::new(
                "custom-0",
                "PIN",
                PersonalFieldType::Concealed,
                "1234",
            )],
        });
        pin.set_one_time_password("JBSWY3DPEHPK3PXP");
        let fields = &pin.sections.last().unwrap().fields;
        assert_eq!(
            fields
                .iter()
                .map(|field| field.id.as_str())
                .collect::<Vec<_>>(),
            ["custom-0", "custom-1"]
        );
    }

    #[test]
    fn concealed_usernames_are_not_shown() {
        let mut login = PersonalSecret::template(PersonalSecretKind::Login, "Login".into());
        login.sections[0].fields[0].value = "alice".into();
        login.sections[0].fields[0].concealed = true;
        let decoded = PersonalSecret::decode_current(&login.encode().unwrap()).unwrap();
        assert_eq!(decoded.username(), None);
        login.sections[0].fields[0].concealed = false;
        login.sections[0].fields[0].field_type = PersonalFieldType::Concealed;
        assert_eq!(login.username(), None);
    }

    #[test]
    fn website_host_is_the_first_public_website_field() {
        let mut login = PersonalSecret::template(PersonalSecretKind::Login, "Login".into());
        assert_eq!(login.website_host(), None);
        login.sections[0].fields[2].value = "http://router.local".into();
        assert_eq!(login.website_host(), None);
        login.sections[0].fields.push(PersonalField::new(
            "url-1",
            "Website",
            PersonalFieldType::Url,
            "https://GitHub.com/login",
        ));
        assert_eq!(login.website_host().as_deref(), Some("github.com"));
        let mut note = PersonalSecret::template(PersonalSecretKind::SecureNote, "Note".into());
        note.sections[0].fields[0].value = "github.com".into();
        assert_eq!(note.website_host(), None);
    }

    #[test]
    fn a_login_is_for_the_exact_origin_of_one_of_its_websites() {
        let mut login = PersonalSecret::template(PersonalSecretKind::Login, "Login".into());
        login.sections[0].fields[0].value = "alice".into();
        login.sections[0].fields[1].value = "secret".into();
        login.sections[0].fields[2].value = "https://Example.com/sign-in".into();
        login.sections[0].fields.push(PersonalField::new(
            "url-1",
            "Website",
            PersonalFieldType::Url,
            "https://accounts.example.org",
        ));
        assert_eq!(login.login_credentials(), Some(("alice", "secret")));
        assert!(login.is_login_for("https://example.com"));
        assert!(login.is_login_for("https://accounts.example.org"));
        assert!(!login.is_login_for("https://login.example.com"));
        assert!(!login.is_login_for("http://example.com"));
        login.archived = true;
        assert!(!login.is_login_for("https://example.com"));
        login.archived = false;
        login.sections[0].fields.push(PersonalField::new(
            "password",
            "Password",
            PersonalFieldType::Concealed,
            "other",
        ));
        assert_eq!(login.login_credentials(), None);
        assert!(!login.is_login_for("https://example.com"));
        login.sections[0].fields.pop();
        login.kind = PersonalSecretKind::Generic;
        assert!(!login.is_login_for("https://example.com"));
    }

    #[test]
    fn card_templates_export_by_field_id_and_renamed_login_fields_are_not_lost() {
        let mut card = PersonalSecret::template(PersonalSecretKind::Card, "Card".into());
        card.sections[0].fields[1].value = "001234".into();
        let output = export_manager(TransferFormat::BitwardenJson, &[card]).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["items"][0]["card"]["number"], "001234");
        assert!(json["items"][0]["card"].get("Card number").is_none());
        let mut login = PersonalSecret::generic("Account".into(), "p".into());
        login.sections[0].fields[0].label = "Recovery password".into();
        assert!(export_manager(TransferFormat::OnePasswordCsv, &[login]).is_err());
    }

    #[test]
    fn migrates_v1_and_plaintext_without_changing_values() {
        let v1 = br#"{"format":"factorseal-personal-secret","version":1,"kind":"card","title":"Card","username":"u","password":"p","urls":["https://one","https://two"],"totp":"otp","notes":"line 1\nline 2","folder":"Home","tags":["a"],"favorite":true,"archived":true,"custom_fields":[{"name":"number","value":"0123","section":"card"},{"name":"code","value":"009","section":"card"},{"name":"recovery","value":"abc"}]}"#;
        let item = PersonalSecret::decode("ignored", v1).unwrap();
        assert_eq!(item.version, 2);
        assert_eq!(item.title, "Card");
        assert_eq!(item.sections[0].fields.len(), 5);
        assert_eq!(item.sections[1].fields[0].text(), Some("0123"));
        assert_eq!(
            item.sections[1].fields[0].field_type,
            PersonalFieldType::CardNumber
        );
        assert!(item.sections[1].fields[1].concealed);
        assert_eq!(item.sections[2].fields[0].text(), Some("abc"));
        assert_eq!(
            item,
            PersonalSecret::decode("ignored", &item.encode().unwrap()).unwrap()
        );
        assert_eq!(item.id, PersonalSecret::decode("ignored", v1).unwrap().id);
        let plain = PersonalSecret::decode("Legacy", b"a\nb\n").unwrap();
        assert_eq!(plain.sections[0].fields[0].text(), Some("a\nb\n"));
    }

    #[test]
    fn every_template_round_trips_with_unique_ids_and_sensitive_fields_masked() {
        let mut ids = HashSet::new();
        for kind in PersonalSecretKind::ALL {
            let item = PersonalSecret::template(kind, kind.label().into());
            assert!(ids.insert(item.id.clone()));
            assert_ne!(
                item.sections[0].fields,
                [] as [crate::personal::PersonalField; 0]
            );
            assert_eq!(
                item,
                PersonalSecret::decode("", &item.encode().unwrap()).unwrap()
            );
            for field in &item.sections[0].fields {
                if field.field_type.concealed() {
                    assert!(field.concealed);
                }
            }
        }
    }

    #[test]
    fn preserves_duplicate_labels_structured_values_and_unknown_types() {
        let mut item = PersonalSecret::new(PersonalSecretKind::Passport, "Travel".into());
        item.sections.push(PersonalSection {
            id: "recovery".into(),
            label: "Recovery".into(),
            fields: vec![
                PersonalField::new("one", "Code", PersonalFieldType::Concealed, "001"),
                PersonalField::new(
                    "two",
                    "Code",
                    PersonalFieldType::Unknown("future-type".into()),
                    serde_json::json!({"nested":["secret", true, 123]}),
                ),
            ],
        });
        let decoded = PersonalSecret::decode("", &item.encode().unwrap()).unwrap();
        assert_eq!(decoded, item);
        assert_eq!(decoded.sections[0].fields[1].value["nested"][0], "secret");
        assert!(
            export_manager(TransferFormat::BitwardenJson, &[item])
                .unwrap_err()
                .to_string()
                .contains("lossless")
        );
    }

    #[test]
    fn rejects_future_versions_duplicate_ids_and_wrong_value_types() {
        let mut item = PersonalSecret::generic("Example".into(), "secret".into());
        let mut value: serde_json::Value = serde_json::from_slice(&item.encode().unwrap()).unwrap();
        value["version"] = 99.into();
        assert!(PersonalSecret::decode("", &serde_json::to_vec(&value).unwrap()).is_err());
        item.sections[0].fields.push(PersonalField::new(
            "password",
            "Another",
            PersonalFieldType::Text,
            "x",
        ));
        assert!(item.encode().is_err());
        item.sections[0].fields.pop();
        item.sections[0].fields[0].value = serde_json::json!({"unexpected":"secret"});
        assert!(item.encode().is_err());
        item.sections[0].fields[0].value = "x".into();
        item.sections[0].fields[0].concealed = false;
        assert!(item.encode().is_err());
    }

    #[test]
    fn bitwarden_preserves_field_types_links_and_unmapped_data() {
        let bytes = br#"{"items":[{"id":"stable","type":1,"name":"Login","login":{"password":"p"},"fields":[{"name":"PIN","value":"001","type":1},{"name":"Flag","value":"false","type":2},{"name":"Linked","value":null,"type":3,"linkedId":100},{"name":"Future","value":"raw","type":9}]}]}"#;
        let items = import_manager(TransferFormat::BitwardenJson, bytes).unwrap();
        assert_eq!(items[0].id, "bitwarden-stable");
        let fields = &items[0].sections[1].fields;
        assert_eq!(fields[0].field_type, PersonalFieldType::Concealed);
        assert_eq!(fields[1].field_type, PersonalFieldType::Boolean);
        assert_eq!(fields[2].value["linkedId"], 100);
        assert_eq!(
            fields[3].field_type,
            PersonalFieldType::Unknown("bitwarden-9".into())
        );
        let exported = export_manager(TransferFormat::BitwardenJson, &items).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&exported).unwrap();
        assert_eq!(json["items"][0]["fields"][0]["type"], 1);
        assert_eq!(json["items"][0]["fields"][2]["linkedId"], 100);
        assert_eq!(json["items"][0]["fields"][3]["type"], 9);
        let passkey = br#"{"items":[{"type":1,"name":"Passkey","login":{"fido2Credentials":[{"keyValue":"private-key"}]}}]}"#;
        let items = import_manager(TransferFormat::BitwardenJson, passkey).unwrap();
        assert!(
            items[0]
                .source
                .as_ref()
                .unwrap()
                .to_string()
                .contains("private-key")
        );
        assert!(export_manager(TransferFormat::BitwardenJson, &items).is_err());
        assert_eq!(
            items[0],
            PersonalSecret::decode("", &items[0].encode().unwrap()).unwrap()
        );
    }

    #[test]
    fn csv_unknown_columns_preserve_values_and_block_lossy_export() {
        let bytes = b"Title,Password,Recovery code,Security question\nExample,p,001,First pet?\n";
        let items = import_manager(TransferFormat::OnePasswordCsv, bytes).unwrap();
        assert_eq!(items[0].sections[1].fields[0].text(), Some("001"));
        assert!(items[0].sections[1].fields[0].concealed);
        assert_eq!(items[0].sections[1].fields[1].label, "Security question");
        assert!(export_manager(TransferFormat::OnePasswordCsv, &items).is_err());
        assert!(
            import_manager(
                TransferFormat::OnePasswordCsv,
                b"Title,Password,Password\nExample,p,q\n"
            )
            .is_err()
        );
        assert!(
            import_manager(
                TransferFormat::OnePasswordCsv,
                b"Title,Password\nExample,p,extra\n"
            )
            .is_err()
        );
    }

    #[test]
    fn real_fixtures_survive_native_storage() {
        for (format, bytes) in [
            (
                TransferFormat::BitwardenJson,
                include_bytes!("../tests/fixtures/transfer/keepassxc/bitwarden_export.json")
                    .as_slice(),
            ),
            (
                TransferFormat::OnePasswordCsv,
                include_bytes!("../tests/fixtures/transfer/onepassword8.csv").as_slice(),
            ),
            (
                TransferFormat::KeePassCsv,
                include_bytes!("../tests/fixtures/transfer/keepass-official.csv").as_slice(),
            ),
        ] {
            for item in import_manager(format, bytes).unwrap() {
                assert_eq!(
                    item,
                    PersonalSecret::decode("", &item.encode().unwrap()).unwrap()
                );
            }
        }
    }
}

#[cfg(any(feature = "browser", feature = "personal-tools"))]
pub mod fill;
#[cfg(feature = "personal-tools")]
pub mod generator;
pub(crate) mod legacy;
#[cfg(feature = "vault-store")]
pub(crate) mod legacy_revision;
pub(crate) mod passkey;
#[cfg(feature = "personal-qr")]
pub mod qr;
#[cfg(feature = "vault-store")]
pub mod replica;
#[cfg(feature = "personal-sync")]
pub mod sync;
pub mod templates;
#[cfg(any(feature = "browser", feature = "personal-tools"))]
pub mod totp;
pub mod website;

/// Legacy namespace reserved for personal items.
pub const PERSONAL_SECRET_NAMESPACE: &[u8] = b"factorseal/personal-secrets/v1";

pub const CUSTOM_SECTION: &str = "custom";
pub const CUSTOM_SECTION_LABEL: &str = "Custom fields";

const PERSONAL_FORMAT: &str = "factorseal-personal-secret";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PersonalSecretKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    ApiCredential,
    Passport,
    BankAccount,
    Document,
    #[default]
    Generic,
}

#[derive(Deserialize)]
struct PersonalHeader<'a> {
    #[serde(borrow)]
    format: Option<&'a str>,
    version: Option<u16>,
}

pub fn zeroize_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(value) => value.zeroize(),
        serde_json::Value::Array(values) => {
            for value in values {
                zeroize_json_strings(value);
            }
        }
        serde_json::Value::Object(values) => {
            for value in values.values_mut() {
                zeroize_json_strings(value);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}
