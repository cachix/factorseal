//! Only activate on the Apple sudo authentication stack. An extra required
//! check anywhere after the include could be skipped by a sufficient rule.

pub(super) const RULES: &str = include_str!("../sudo_local");

fn auth_lines(input: &str) -> impl Iterator<Item = Vec<&str>> {
    input.lines().filter_map(|line| {
        let fields: Vec<_> = line.split('#').next()?.split_whitespace().collect();
        fields
            .first()?
            .eq_ignore_ascii_case("auth")
            .then_some(fields)
    })
}

pub(super) fn stock(config: &str) -> bool {
    auth_lines(config).eq([
        ["auth", "include", "sudo_local"],
        ["auth", "sufficient", "pam_smartcard.so"],
        ["auth", "required", "pam_opendirectory.so"],
    ])
}

pub(super) fn configured(local: &str) -> bool {
    auth_lines(local).take(2).eq(auth_lines(RULES))
}

#[cfg(test)]
mod tests {
    use super::*;

    const APPLE: &str = "# sudo\nauth  include sudo_local\nauth sufficient pam_smartcard.so\nauth required pam_opendirectory.so\naccount required pam_permit.so\n";

    #[test]
    fn respect_custom_authentication() {
        assert!(stock(APPLE));
        assert!(!stock(&format!("{APPLE}AUTH required pam_custom.so")));
        assert!(!stock(&format!("auth requisite pam_custom.so\n{APPLE}")));
        assert!(!stock(&APPLE.replace("include", "optional")));
    }

    #[test]
    fn both_rules_must_precede_other_local_authentication() {
        let touch_id = "auth sufficient pam_tid.so\n";
        assert!(configured(&format!("# Local settings\n{RULES}{touch_id}")));
        assert!(!configured(&format!("{touch_id}{RULES}")));
        assert!(!configured(RULES.lines().next().unwrap()));
        assert!(!configured(&RULES.replace("requisite", "optional")));
    }
}
