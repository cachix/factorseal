use crate::api::{Access, ErrorCode, Login, Requester, SaveTarget, Site};
use crate::core::{Failure, Outcome};
use factorseal::DocumentKind;
use factorseal::personal::{
    PERSONAL_SECRET_NAMESPACE, PersonalField, PersonalFieldType, PersonalSecret, website,
};
use factorseal::vault::{AccessOutcome, AccessRecord, AccessRequester};

const APP_SCHEME: &str = "androidapp://";
const MAX_PACKAGE: usize = 255;

pub(crate) enum Target {
    Origin(String),
    App(String),
}

impl Target {
    pub(crate) fn of(site: &Site) -> Outcome<Self> {
        match site {
            Site::Web(address) => website::origin(address).map(Self::Origin).ok_or_else(|| {
                Failure::new(
                    ErrorCode::Invalid,
                    "autofill only fills websites that use https",
                )
            }),
            Site::App(package) if is_package(package) => {
                Ok(Self::App(format!("{APP_SCHEME}{package}")))
            }
            Site::App(_) => Err(Failure::new(
                ErrorCode::Invalid,
                "the app name is not valid",
            )),
        }
    }

    pub(crate) fn links(&self, item: &PersonalSecret) -> bool {
        match self {
            Self::Origin(origin) => item.is_login_for(origin),
            Self::App(address) => {
                item.is_fillable_login() && websites(item).any(|website| website.trim() == address)
            }
        }
    }

    // A parent or child hostname is a hint for the picker, never a grant.
    // Only expose unconcealed, canonical HTTPS origins on the same port.
    pub(crate) fn related_origin(&self, item: &PersonalSecret) -> Option<String> {
        let Self::Origin(requested) = self else {
            return None;
        };
        let requested = requested.strip_prefix("https://")?;
        fields(item)
            .filter(|field| field.field_type == PersonalFieldType::Url && !field.concealed)
            .filter_map(PersonalField::text)
            .filter_map(website::origin)
            .find(|origin| {
                origin.strip_prefix("https://").is_some_and(|saved| {
                    is_subdomain(requested, saved) || is_subdomain(saved, requested)
                })
            })
    }

    pub(crate) fn requester(&self) -> AccessRequester {
        match self {
            Self::Origin(origin) => AccessRequester::Website {
                origin: origin.clone(),
            },
            Self::App(address) => AccessRequester::App {
                package: address.trim_start_matches(APP_SCHEME).to_owned(),
            },
        }
    }

    fn address(&self) -> &str {
        match self {
            Self::Origin(address) | Self::App(address) => address,
        }
    }
}

fn is_subdomain(child: &str, parent: &str) -> bool {
    child.strip_suffix(parent).is_some_and(|prefix| {
        prefix.ends_with('.')
            && website::is_public_host(parent.split(':').next().unwrap_or_default())
            && website::is_public_host(child.split(':').next().unwrap_or_default())
    })
}

pub(crate) fn access(record: AccessRecord) -> Access {
    let item = (record.scope == DocumentKind::LocalKeyring
        && record.namespace == PERSONAL_SECRET_NAMESPACE)
        .then(|| {
            record
                .address
                .and_then(|address| address.as_local().map(|(id, _)| id.to_owned()))
        })
        .flatten();
    let (requester, name) = match record.requester {
        AccessRequester::App { package } => (Requester::App, package),
        AccessRequester::Website { origin } => (Requester::Website, origin),
        AccessRequester::Browser { origin } => (Requester::Browser, origin),
        AccessRequester::Program { principal, .. } => {
            (Requester::Program, principal.application_id)
        }
    };
    Access {
        at: record.at,
        count: record.count,
        allowed: record.outcome == AccessOutcome::Allowed,
        requester,
        name,
        item,
    }
}

/// A login that holds only passkeys has no password to fill.
pub(crate) fn fillable(item: &PersonalSecret) -> bool {
    item.is_fillable_login()
        && (item.passkey_sites().next().is_none()
            || item
                .login_credentials()
                .is_some_and(|(_, password)| !password.is_empty()))
}

/// Whether a submitted password belongs to this login. A form that only changes
/// a password names no account, so there the user reviews one exact login.
pub(crate) fn receives(
    item: &PersonalSecret,
    version: [u8; 32],
    username: &str,
    expected: Option<SaveTarget>,
) -> bool {
    item.login_credentials().is_some_and(|(name, _)| {
        name == username || (username.is_empty() && expected == Some(SaveTarget::Update(version)))
    })
}

/// Whether the logins a password would go to are still the ones reviewed.
pub(crate) fn as_reviewed(
    saved: &[(PersonalSecret, [u8; 32])],
    expected: Option<SaveTarget>,
) -> bool {
    match (saved, expected) {
        (_, None) | ([], Some(SaveTarget::New)) => true,
        // A login with only a passkey is not listed, and has no password to lose.
        ([(item, _)], Some(SaveTarget::New)) => !fillable(item),
        ([(_, version)], Some(SaveTarget::Update(reviewed))) => *version == reviewed,
        _ => false,
    }
}

pub(crate) fn login(
    item: &PersonalSecret,
    version: [u8; 32],
    related_origin: Option<String>,
) -> Login {
    Login {
        version,
        id: item.id.clone(),
        title: item.title.clone(),
        username: item.username().unwrap_or_default().to_owned(),
        related_origin,
    }
}

pub(crate) fn link(item: &mut PersonalSecret, target: &Target) {
    let ids: Vec<String> = fields(item).map(|field| field.id.clone()).collect();
    let id = (0..=ids.len())
        .map(|number| format!("url-{number}"))
        .find(|id| !ids.contains(id))
        .unwrap_or_default();
    let field = PersonalField::new(
        id,
        PersonalFieldType::Url.label(),
        PersonalFieldType::Url,
        target.address(),
    );
    let home = item
        .sections
        .iter()
        .rposition(|section| {
            section
                .fields
                .iter()
                .any(|field| field.field_type == PersonalFieldType::Url)
        })
        .or_else(|| {
            item.sections
                .iter()
                .position(|section| section.fields.iter().any(|field| field.id == "username"))
        })
        .unwrap_or_default();
    if let Some(section) = item.sections.get_mut(home) {
        let at = section
            .fields
            .iter()
            .rposition(|field| field.field_type == PersonalFieldType::Url)
            .map_or(section.fields.len(), |index| index + 1);
        section.fields.insert(at, field);
    }
}

pub(crate) fn new_login(
    target: &Target,
    title: &str,
    username: &str,
    password: &str,
) -> PersonalSecret {
    let title = match title.trim() {
        "" => target.address(),
        title => title,
    };
    let mut item = PersonalSecret::login(title.to_owned(), target.address(), username);
    item.set_password(password);
    item
}

fn fields(item: &PersonalSecret) -> impl Iterator<Item = &PersonalField> {
    item.sections.iter().flat_map(|section| &section.fields)
}

fn websites(item: &PersonalSecret) -> impl Iterator<Item = &str> {
    fields(item)
        .filter(|field| field.field_type == PersonalFieldType::Url)
        .filter_map(PersonalField::text)
}

// This is the address an edited Website would grant to Autofill, not a
// display URL. Never put the path, query or fragment in a link decision.
#[cfg(feature = "gpui")]
pub(crate) fn linked_destination(address: &str) -> Option<String> {
    let trimmed = address.trim();
    if let Some(package) = trimmed.strip_prefix(APP_SCHEME) {
        is_package(package).then(|| trimmed.to_owned())
    } else {
        website::origin(address)
    }
}

fn is_package(name: &str) -> bool {
    name.len() <= MAX_PACKAGE
        && name.split('.').count() >= 2
        && name.split('.').all(|segment| {
            segment
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic())
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}
