//! Only these template fields may cross into a browser. Never look up an
//! arbitrary field ID supplied by a page, or send an OTP seed to the client.
use crate::personal::{
    PersonalField, PersonalFieldType as Type, PersonalSecret, PersonalSecretKind as Kind,
    fill::{Field, Task},
    totp::Totp,
};
use crate::{VaultResult, WireSecret};
use zeroize::Zeroizing;

fn unique<'a>(item: &'a PersonalSecret, id: &str) -> Option<&'a PersonalField> {
    let mut matches = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.id == id);
    let field = matches.next()?;
    matches.next().is_none().then_some(field)
}

fn expiry(item: &PersonalSecret) -> Option<(u8, u16)> {
    let combined = unique(item, "expiry").or_else(|| unique(item, "expiryDate"));
    let numeric;
    let (month, year) = if let Some(expiry) = combined {
        if expiry.field_type != Type::MonthYear || expiry.is_concealed() {
            return None;
        }
        // Imported month/year fields can be numeric YYYYMM, as in the card editor.
        let raw = if let Some(raw) = expiry.value.as_u64() {
            numeric = Zeroizing::new(raw.to_string());
            numeric.as_str()
        } else {
            expiry.text()?.trim()
        };
        if let Some((year, month)) = raw.split_once('-') {
            (month, year)
        } else if raw.len() == 6 && raw.bytes().all(|b| b.is_ascii_digit()) {
            (&raw[4..], &raw[..4])
        } else {
            raw.split_once('/')?
        }
    } else {
        let part = |id| {
            unique(item, id)
                .filter(|f| f.field_type == Type::Text && !f.is_concealed())?
                .text()
        };
        (part("expMonth")?, part("expYear")?)
    };
    let (month, year) = (month.trim(), year.trim());
    if !matches!(year.len(), 2 | 4)
        || month.len() > 2
        || !year
            .bytes()
            .chain(month.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let month: u8 = month.parse().ok()?;
    let year = year
        .parse::<u16>()
        .ok()?
        .checked_add(if year.len() == 2 { 2000 } else { 0 })?;
    ((1..=12).contains(&month) && (2000..=9999).contains(&year)).then_some((month, year))
}

fn code(item: &PersonalSecret) -> Option<Totp> {
    let mut seeds = item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == Type::Totp);
    let seed = seeds.next()?.text()?;
    if seeds.next().is_some() {
        return None;
    }
    Totp::parse(seed)
}

fn value(item: &PersonalSecret, field: Field, now: Option<u64>) -> Option<Zeroizing<String>> {
    let text = |id: &str, kind: Type| {
        let field = unique(item, id)?;
        (field.field_type == kind
            && (!field.is_concealed() || matches!(kind, Type::Concealed | Type::CardNumber)))
        .then(|| field.text())?
        .filter(|s| !s.trim().is_empty())
    };
    // Bitwarden imports store these contacts as plain text in the identity
    // section, with the original field name as both the ID and label.
    let imported_contact = |id: &str| {
        let section = item.sections.iter().find(|s| s.id == "identity")?;
        section
            .fields
            .iter()
            .find(|f| f.id == id && f.label == id)?;
        text(id, Type::Text)
    };
    let bounded = |s: Zeroizing<String>| (s.len() <= 4096).then_some(s);
    let raw = match field {
        Field::Username => item.login_credentials()?.0,
        Field::CurrentPassword => item.login_credentials()?.1,
        Field::OneTimeCode => return Some(code(item)?.code(now?)),
        Field::NewPassword => return None,
        Field::CcName => text("cardholderName", Type::Text)?,
        Field::CcNumber => {
            let number = text("number", Type::CardNumber)?;
            unique(item, "number")?.card_ending()?;
            return bounded(Zeroizing::new(
                number.chars().filter(char::is_ascii_digit).collect(),
            ));
        }
        Field::CcCsc => {
            let digits = text("code", Type::Concealed)?;
            if !(3..=4).contains(&digits.len()) || !digits.bytes().all(|d| d.is_ascii_digit()) {
                return None;
            }
            digits
        }
        Field::CcExp | Field::CcExpMonth | Field::CcExpYear => {
            let (month, year) = expiry(item)?;
            return Some(Zeroizing::new(match field {
                Field::CcExpMonth => format!("{month:02}"),
                Field::CcExpYear => format!("{year:04}"),
                _ => format!("{month:02}/{:02}", year % 100),
            }));
        }
        Field::Name => {
            return bounded(Zeroizing::new(format!(
                "{} {}",
                text("firstName", Type::Text)?,
                text("lastName", Type::Text)?
            )));
        }
        Field::GivenName => text("firstName", Type::Text)?,
        Field::FamilyName => text("lastName", Type::Text)?,
        Field::Organization => text("company", Type::Text)?,
        Field::Email => text("email", Type::Email).or_else(|| imported_contact("email"))?,
        Field::Tel => text("defphone", Type::Phone)
            .or_else(|| text("phone", Type::Phone))
            .or_else(|| imported_contact("phone"))?,
        Field::StreetAddress => text("address", Type::Address)?,
    };
    (!raw.is_empty() && raw.len() <= 4096).then(|| Zeroizing::new(raw.to_owned()))
}

pub(super) fn matches(item: &PersonalSecret, site: &str, fields: &[Field]) -> bool {
    if item.archived {
        return false;
    }
    // Editing a field can change its type without changing its template ID.
    let login = || {
        item.is_login_for(site)
            && unique(item, "username")
                .is_some_and(|f| matches!(f.field_type, Type::Text | Type::Email | Type::Phone))
            && unique(item, "password").is_some_and(|f| f.field_type == Type::Concealed)
    };
    let eligible = match Task::for_fields(fields) {
        None => return fields.is_empty() && login(),
        Some(Task::Username | Task::Password) => login(),
        Some(Task::Code) => {
            return item.kind == Kind::Login
                && item.has_website_origin(site)
                && code(item).is_some();
        }
        Some(Task::Card) => item.kind == Kind::Card,
        Some(Task::Identity) => item.kind == Kind::Identity,
        Some(Task::Login | Task::Generate) => false,
    };
    eligible
        && fields
            .iter()
            .all(|field| value(item, *field, None).is_some())
}

pub(super) fn hint(item: &PersonalSecret) -> String {
    match item.kind {
        Kind::Card => unique(item, "number")
            .and_then(PersonalField::card_ending)
            .map(|digits| format!("Ending in {digits}"))
            .unwrap_or_default(),
        // Tell apart identities that share a title.
        Kind::Identity => [Field::Email, Field::Name, Field::Tel]
            .into_iter()
            .find_map(|field| value(item, field, None))
            .map(|text| text.to_string())
            .unwrap_or_default(),
        _ => item.username().unwrap_or_default().to_owned(),
    }
}

pub(super) fn release(
    item: &PersonalSecret,
    fields: &[Field],
    now: u64,
) -> VaultResult<Vec<(Field, WireSecret)>> {
    fields
        .iter()
        .map(|field| {
            let text = value(item, *field, Some(now)).ok_or_else(super::denied)?;
            Ok((*field, WireSecret::new(text.as_bytes().to_vec())?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(kind: Kind, values: &[(&str, &str)]) -> PersonalSecret {
        let mut item = crate::personal::templates::new_item(kind);
        for field in item.sections.iter_mut().flat_map(|s| &mut s.fields) {
            if let Some((_, value)) = values.iter().find(|(id, _)| *id == field.id) {
                field.value = (*value).into();
            }
        }
        item
    }

    #[test]
    fn only_reviewed_card_fields_are_returned() {
        let fields = [Field::CcNumber, Field::CcExp];
        let mut card = template(
            Kind::Card,
            &[
                ("number", "4111 1111 1111 1111"),
                ("expiry", "07/31"),
                ("code", "123"),
                ("pin", "4567"),
            ],
        );
        assert!(matches(&card, "https://example.com", &fields));
        assert_eq!(hint(&card), "Ending in 1111");
        let result = release(&card, &fields, 100).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].1.expose(), b"4111111111111111");
        assert_eq!(result[1].1.expose(), b"07/31");
        assert!(!matches(&card, "https://example.com", &[Field::Email]));
        card.archived = true;
        assert!(!matches(&card, "https://example.com", &fields));
    }

    #[test]
    fn imported_expiry_uses_the_expiry_field_not_valid_from() {
        let mut card = template(Kind::Card, &[("validFrom", "08/29")]);
        let set = |card: &mut PersonalSecret, raw: u32| {
            let field = card
                .sections
                .iter_mut()
                .flat_map(|s| &mut s.fields)
                .find(|f| matches!(f.id.as_str(), "expiry" | "expiryDate"))
                .unwrap();
            field.id = "expiryDate".into();
            field.value = raw.into();
        };
        set(&mut card, 203_107);
        assert_eq!(expiry(&card), Some((7, 2031)));
        set(&mut card, 203_113);
        assert_eq!(expiry(&card), None);
    }

    #[test]
    fn identity_requires_every_requested_field_and_never_the_reminder_answer() {
        let item = template(
            Kind::Identity,
            &[
                ("firstName", "Alex"),
                ("lastName", "Silva"),
                ("remindera", "private"),
            ],
        );
        assert!(!matches(
            &item,
            "https://example.com",
            &[Field::Name, Field::Email]
        ));
        assert!(matches(&item, "https://example.com", &[Field::Name]));
        assert_eq!(hint(&item), "Alex Silva");
        let values = release(&item, &[Field::Name], 100).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].1.expose(), b"Alex Silva");
    }

    #[cfg(feature = "transfer")]
    #[test]
    fn bitwarden_identity_fills_its_stored_contact_fields() {
        use crate::transfer::{TransferFormat, import_manager};

        let items = import_manager(
            TransferFormat::BitwardenJson,
            include_bytes!(
                "../../../../../tests/fixtures/transfer/keepassxc/bitwarden_export.json"
            ),
        )
        .unwrap();
        let imported = items
            .iter()
            .find(|item| item.kind == Kind::Identity)
            .unwrap();
        let mut item = PersonalSecret::decode_current(&imported.encode().unwrap()).unwrap();
        let fields = [Field::Name, Field::Email, Field::Tel];
        let site = "https://example.com";
        assert!(matches(&item, site, &fields));
        let values = release(&item, &fields, 100).unwrap();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0].1.expose(), b"Jane Doe");
        assert_eq!(values[1].1.expose(), b"myemail@gmail.com");
        assert_eq!(values[2].1.expose(), b"123-123-1234");

        let index = item
            .sections
            .iter()
            .position(|s| s.id == "identity")
            .unwrap();
        item.sections[index]
            .fields
            .iter_mut()
            .find(|f| f.id == "email")
            .unwrap()
            .concealed = true;
        assert!(!matches(&item, site, &[Field::Email]));
        item.sections[index].id = "other".into();
        assert!(!matches(&item, site, &[Field::Tel]));
    }

    #[test]
    fn retyped_login_fields_are_not_credentials() {
        let site = "https://example.com";
        for index in [0, 1] {
            let mut login = PersonalSecret::login("Login".into(), site, "alex");
            login.set_password("example");
            let field = &mut login.sections[0].fields[index];
            field.field_type = Type::Totp;
            field.concealed = true;
            let item = PersonalSecret::decode_current(&login.encode().unwrap()).unwrap();
            assert!(!matches(&item, site, &[]));
            assert!(!matches(&item, site, &[Field::Username]));
            assert!(!matches(&item, site, &[Field::CurrentPassword]));
        }
    }

    #[test]
    fn composed_values_must_fit_the_browser_field_limit() {
        let long = "a".repeat(4096);
        let item = template(Kind::Identity, &[("firstName", &long), ("lastName", "B")]);
        assert!(value(&item, Field::GivenName, None).is_some());
        assert!(value(&item, Field::Name, None).is_none());
        let card = template(Kind::Card, &[("number", &"1".repeat(4097))]);
        assert!(value(&card, Field::CcNumber, None).is_none());
    }

    #[test]
    fn code_is_computed_at_release_for_the_exact_origin_only() {
        let mut login = PersonalSecret::login("Account".into(), "https://example.com", "alex");
        login.set_password("never release");
        login.set_one_time_password(
            "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
        );
        let fields = [Field::OneTimeCode];
        assert!(!matches(&login, "https://other.example.com", &fields));
        assert!(matches(&login, "https://example.com", &fields));
        let values = release(&login, &fields, 59).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].1.expose(), b"94287082");
    }

    #[test]
    fn a_code_only_login_needs_a_matching_website_and_a_single_code() {
        let site = "https://example.com";
        let mut item = PersonalSecret::login("Account".into(), site, "alex");
        item.set_one_time_password("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        item.sections[0].fields.retain(|f| f.id != "password");
        let fields = [Field::OneTimeCode];
        assert!(matches(&item, site, &fields));
        assert!(!matches(&item, site, &[]));
        assert!(!matches(&item, site, &[Field::CurrentPassword]));
        item.sections[0].fields.retain(|f| f.id != "username");
        assert!(matches(&item, site, &fields));
        assert_eq!(
            release(&item, &fields, 59).unwrap()[0].1.expose(),
            b"287082"
        );
        assert!(!matches(&item, "https://example.com:8443", &fields));
        item.archived = true;
        assert!(!matches(&item, site, &fields));
        item.archived = false;
        item.kind = Kind::Identity;
        assert!(!matches(&item, site, &fields));
        item.kind = Kind::Login;
        item.sections[0].fields.push(PersonalField::new(
            "other",
            "Other",
            Type::Totp,
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ));
        assert!(!matches(&item, site, &fields));
    }
}
