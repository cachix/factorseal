//! Browser autofill scopes. A request describes one task, not a vault query
//! or a set of item field IDs provided by a website.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Field {
    Username,
    CurrentPassword,
    OneTimeCode,
    NewPassword,
    CcName,
    CcNumber,
    CcExp,
    CcExpMonth,
    CcExpYear,
    CcCsc,
    Name,
    GivenName,
    FamilyName,
    Organization,
    Email,
    Tel,
    StreetAddress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Task {
    Login,
    Username,
    Password,
    Code,
    Generate,
    Card,
    Identity,
}

impl Field {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Username => "Username",
            Self::CurrentPassword => "Password",
            Self::OneTimeCode => "Verification code",
            Self::NewPassword => "New password",
            Self::CcName => "Cardholder name",
            Self::CcNumber => "Card number",
            Self::CcExp => "Expiry date",
            Self::CcExpMonth => "Expiry month",
            Self::CcExpYear => "Expiry year",
            Self::CcCsc => "Security code",
            Self::Name => "Full name",
            Self::GivenName => "First name",
            Self::FamilyName => "Last name",
            Self::Organization => "Company",
            Self::Email => "Email",
            Self::Tel => "Phone number",
            Self::StreetAddress => "Street address",
        }
    }
    fn task(self) -> Task {
        match self {
            Self::Username => Task::Username,
            Self::CurrentPassword => Task::Password,
            Self::OneTimeCode => Task::Code,
            Self::NewPassword => Task::Generate,
            Self::CcName
            | Self::CcNumber
            | Self::CcExp
            | Self::CcExpMonth
            | Self::CcExpYear
            | Self::CcCsc => Task::Card,
            Self::Name
            | Self::GivenName
            | Self::FamilyName
            | Self::Organization
            | Self::Email
            | Self::Tel
            | Self::StreetAddress => Task::Identity,
        }
    }
}

impl Task {
    /// Plain login fills use the original Detect request, never an empty Fields request.
    #[must_use]
    pub fn for_fields(fields: &[Field]) -> Option<Self> {
        let task = fields.first()?.task();
        for (index, field) in fields.iter().enumerate() {
            if field.task() != task || fields[..index].contains(field) {
                return None;
            }
        }
        if fields.contains(&Field::CcExp)
            && (fields.contains(&Field::CcExpMonth) || fields.contains(&Field::CcExpYear))
        {
            return None;
        }
        Some(task)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_compound_or_duplicate_scopes() {
        use Field::*;
        for fields in [
            &[][..],
            &[Username, CurrentPassword],
            &[OneTimeCode, CurrentPassword],
            &[NewPassword, NewPassword],
            &[CcNumber, Email],
            &[CcExp, CcExpMonth],
        ] {
            assert_eq!(Task::for_fields(fields), None);
        }
        assert_eq!(
            Task::for_fields(&[CcName, CcNumber, CcExp]),
            Some(Task::Card)
        );
        assert_eq!(Task::for_fields(&[Name, Email]), Some(Task::Identity));
    }
}
