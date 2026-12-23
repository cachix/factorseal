{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.factorseal;
  tpmGroup = config.security.tpm2.tssGroup;
  sudoEnrollment = cfg.sudo.enrollment.enable;
  sudoApprovalEnabled = sudoEnrollment || cfg.sudo.publicKeys != { };
  sudoMode =
    if sudoEnrollment then
      "interactive"
    else if sudoApprovalEnabled then
      "managed"
    else
      "disabled";
  sudoRsEnabled = config.security.sudo-rs.enable or false;
  hasSudo = config.security.sudo.enable || sudoRsEnabled;
  validUid = uid: builtins.match "[1-9][0-9]{0,9}" uid != null && builtins.fromJSON uid < 4294967295;
  sudoPamOrder =
    service:
    let
      auth = config.security.pam.services.${service}.rules.auth;
      # For enrolled users, offer Desktop before password prompts and known
      # alternative authenticators. Never jump over required MFA or custom policy.
      beforeUnix = lib.filterAttrs (_: rule: rule.enable && rule.order < auth.unix.order) (
        removeAttrs auth [ "factorseal" ]
      );
      alternatives = [
        "mysql"
        "ssh_agent_auth"
        "rssh"
        "p11"
        "u2f"
        "ussh"
        "yubico"
        "p9"
        "fprintd"
        "howdy"
        "systemd_home"
      ];
      alternative = name: rule: rule.control == "sufficient" && builtins.elem name alternatives;
      policy = lib.filterAttrs (
        name: rule: rule.control != "optional" && !(alternative name rule)
      ) beforeUnix;
      orders = rules: map (rule: rule.order) (builtins.attrValues rules);
      lastPolicy = lib.foldl' lib.max 0 (orders policy);
      prompts = lib.filterAttrs (
        name: rule:
        rule.order > lastPolicy
        && (
          alternative name rule
          || builtins.elem name [
            "systemd_home-early"
            "unix-early"
          ]
        )
      ) beforeUnix;
    in
    (lib.foldl' lib.min auth.unix.order (orders prompts)) - 1;
  sudoPamRule = service: {
    order = lib.mkDefault (sudoPamOrder service);
    control = "[success=done ignore=ignore default=die]";
    modulePath = "${cfg.package}/lib/security/pam_factorseal.so";
    settings.allow_enrollment = sudoEnrollment;
  };
  sudoEnrollmentPolicy = pkgs.runCommand "factorseal-sudo-enrollment-policy" { } ''
    install -Dm0644 ${../../packaging/linux/dev.factorseal.SudoEnrollment.conf} \
      "$out/share/dbus-1/system.d/dev.factorseal.SudoEnrollment.conf"
    install -Dm0644 ${../../packaging/linux/dev.factorseal.sudo.policy} \
      "$out/share/polkit-1/actions/dev.factorseal.sudo.policy"
  '';
  # D-Bus activation need not inherit environment.variables from a login shell.
  # Keep the CLI identity and lease policy on every desktop launch path.
  desktopPackage = pkgs.symlinkJoin {
    name = "factorseal-desktop-configured";
    paths = [ cfg.desktopPackage ];
    nativeBuildInputs = [ pkgs.makeWrapper ];
    postBuild = ''
      rm "$out/bin/factorseal-desktop"
      makeWrapper ${cfg.desktopPackage}/bin/factorseal-desktop "$out/bin/factorseal-desktop" \
        --set FACTORSEAL_CLI_EXECUTABLE ${cfg.package}/bin/factorseal \
        --set FACTORSEAL_SUDO_MODE ${sudoMode} \
        --set FACTORSEAL_IDLE_SECONDS ${toString cfg.idleSeconds} \
        --set FACTORSEAL_MAXIMUM_SECONDS ${toString cfg.maximumSeconds}
      for entry in share/applications/dev.factorseal.Desktop.desktop share/dbus-1/services/org.freedesktop.secrets.service; do
        rm "$out/$entry"
        substitute "${cfg.desktopPackage}/$entry" "$out/$entry" \
          --replace-fail "${cfg.desktopPackage}/bin/factorseal-desktop" "$out/bin/factorseal-desktop"
      done
      # dbus-broker starts the user service below instead of a bare process,
      # so the same instance serves the whole session and a failed start
      # fails queued callers instead of leaving them waiting.
      printf 'SystemdService=dev.factorseal.Desktop.service\n' \
        >> "$out/share/dbus-1/services/org.freedesktop.secrets.service"
    '';
    meta = cfg.desktopPackage.meta;
  };
in
{
  options.services.factorseal = {
    enable = lib.mkEnableOption "the per-user Factorseal vault";

    mode = lib.mkOption {
      type = lib.types.enum [
        "agent"
        "desktop"
      ];
      default = "agent";
      description = ''
        Process that hosts the vault. The agent mode installs the headless
        systemd user service; desktop mode starts the graphical application
        from the user's graphical session. The two modes are mutually
        exclusive because they own the same vault, endpoint, and D-Bus names.
      '';
    };

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./nix/package.nix { }";
      description = ''
        Factorseal package providing the vault and interactive starter. Sudo
        approval requires the PAM module and interactive enrollment also
        requires the enrollment service executable.
      '';
    };

    desktopPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../desktop-package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./nix/desktop-package.nix { }";
      description = "Factorseal Desktop package providing the graphical vault host.";
    };

    desktop.autostart = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Start Factorseal Desktop in the tray with each graphical session.";
    };

    sudo.enrollment.enable = lib.mkOption {
      type = lib.types.bool;
      default = cfg.mode == "desktop" && hasSudo;
      defaultText = lib.literalExpression ''
        config.services.factorseal.mode == "desktop"
        && (config.security.sudo.enable || (config.security.sudo-rs.enable or false))
      '';
      description = ''
        Allow users to enable, replace or disable FactorSeal sudo approvals
        from Desktop. Each change requires administrator authorization. Keys are stored
        in {file}`/var/lib/factorseal/sudo`.
        Accounts with declaratively configured sudo keys are managed through NixOS.
      '';
    };

    sudo.publicKeys = lib.mkOption {
      type = lib.types.addCheck (lib.types.attrsOf (lib.types.strMatching "[a-fA-F0-9]{3904}")) (
        keys: lib.all validUid (builtins.attrNames keys)
      );
      default = { };
      example = lib.literalExpression ''{ "1000" = "<public_signing_key>"; }'';
      description = ''
        Opt-in sudo approval using Factorseal Desktop. Map each enrolled non-root
        numeric UID to its hex-encoded vault public signing key from
        {command}`factorseal status`. When this set is nonempty, the module
        installs the public keys and adds the Factorseal rule to sudo's PAM
        authentication stack. Sudoers controls which accounts can run commands.
      '';
    };

    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "alice" ];
      description = ''
        Existing local users allowed to access the TPM resource-manager device.
        Startup integration is installed globally, but only listed users are
        added to the TPM access group by this module.
      '';
    };

    idleSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 300;
      description = "Idle seconds before the vault seals and discards unwrapped keys.";
    };

    maximumSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 28800;
      description = "Absolute maximum lifetime of one unsealed vault session.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.idleSeconds <= cfg.maximumSeconds;
        message = "services.factorseal.idleSeconds must not exceed maximumSeconds";
      }
      {
        assertion = config.security.tpm2.enable;
        message = "services.factorseal requires security.tpm2.enable";
      }
      {
        assertion = config.security.polkit.enable;
        message = "services.factorseal requires security.polkit.enable for logind delay inhibitors";
      }
      {
        assertion = tpmGroup != null || cfg.users == [ ];
        message = "services.factorseal.users requires security.tpm2.tssGroup to name a group";
      }
      {
        assertion = !sudoApprovalEnabled || cfg.mode == "desktop";
        message = "FactorSeal sudo approval requires services.factorseal.mode = \"desktop\"";
      }
      {
        assertion = !sudoApprovalEnabled || hasSudo;
        message = "FactorSeal sudo approval requires sudo or sudo-rs";
      }
    ];

    security.tpm2.enable = lib.mkDefault true;
    security.polkit.enable = lib.mkDefault true;
    services.gnome.gnome-keyring.enable = lib.mkForce false;
    environment.systemPackages = [
      cfg.package
    ]
    ++ lib.optional (cfg.mode == "desktop") desktopPackage
    ++ lib.optional sudoEnrollment sudoEnrollmentPolicy;
    services.dbus.packages =
      lib.optional (cfg.mode == "desktop") desktopPackage
      ++ lib.optional sudoEnrollment sudoEnrollmentPolicy;

    environment.etc = lib.mkIf sudoApprovalEnabled (
      lib.mapAttrs' (
        uid: key:
        lib.nameValuePair "factorseal/sudo/${uid}.pub" {
          text = "${key}\n";
          mode = "0444";
          user = "root";
          group = "root";
        }
      ) cfg.sudo.publicKeys
    );

    # A missing module triggers default=die even for unenrolled accounts.
    # Reject incompatible package overrides before activating the PAM stack.
    system.checks = lib.optional sudoApprovalEnabled (
      pkgs.runCommand "factorseal-sudo-package-check" { } ''
        module=${cfg.package}/lib/security/pam_factorseal.so
        if ! [ -f "$module" ] || ! [ -s "$module" ]; then
          echo "services.factorseal.package is missing $module" >&2
          exit 1
        fi
        ${lib.optionalString sudoEnrollment ''
          helper=${cfg.package}/libexec/factorseal-sudo-enrollment
          if ! [ -f "$helper" ] || ! [ -x "$helper" ]; then
            echo "services.factorseal.package must provide executable $helper" >&2
            exit 1
          fi
        ''}
        touch "$out"
      ''
    );

    security.pam.services = lib.mkIf sudoApprovalEnabled (
      lib.mkMerge [
        { sudo.rules.auth.factorseal = sudoPamRule "sudo"; }
        (lib.mkIf sudoRsEnabled { sudo-i.rules.auth.factorseal = sudoPamRule "sudo-i"; })
      ]
    );

    systemd.services.factorseal-sudo-enrollment = lib.mkIf sudoEnrollment {
      description = "FactorSeal sudo key enrollment";
      wantedBy = [ "multi-user.target" ];
      requires = [ "dbus.service" ];
      after = [ "dbus.service" ];
      serviceConfig = {
        Type = "dbus";
        BusName = "dev.factorseal.SudoEnrollment";
        ExecStart = "${cfg.package}/libexec/factorseal-sudo-enrollment";
        StateDirectory = "factorseal/sudo";
        StateDirectoryMode = "0700";
        UMask = "0077";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        Restart = "on-failure";
      };
    };

    environment.variables = lib.mkIf (cfg.mode == "desktop") {
      FACTORSEAL_DESKTOP_EXECUTABLE = "${desktopPackage}/bin/factorseal-desktop";
      FACTORSEAL_DESKTOP_IDENTITY = "${cfg.desktopPackage}/bin/.factorseal-desktop-wrapped";
      FACTORSEAL_CLI_EXECUTABLE = "${cfg.package}/bin/factorseal";
      FACTORSEAL_IDLE_SECONDS = toString cfg.idleSeconds;
      FACTORSEAL_MAXIMUM_SECONDS = toString cfg.maximumSeconds;
    };

    users.groups = lib.mkIf (tpmGroup != null) {
      "${tpmGroup}".members = cfg.users;
    };

    systemd.user.services.factorseal = lib.mkIf (cfg.mode == "agent") {
      description = "Factorseal per-user vault service";
      documentation = [ "https://github.com/domenkozar/factorseal" ];
      wantedBy = [ "default.target" ];
      wants = [ "dbus.socket" ];
      after = [ "dbus.socket" ];

      # A user manager does not necessarily inherit the graphical session's
      # environment. The broker needs this address to publish the standard
      # org.freedesktop.secrets service on the per-user bus.
      environment.DBUS_SESSION_BUS_ADDRESS = "unix:path=%t/bus";

      # Before initialization the agent remains active and logs an actionable
      # message. Once initialized, systemd's password agent passes the factor
      # to Factorseal over a pipe; it is never staged in the runtime directory.
      serviceConfig = {
        Type = "simple";
        ExecStart = lib.concatStringsSep " " [
          "${cfg.package}/bin/factorseal"
          "--askpass=${pkgs.systemd}/bin/systemd-ask-password"
          "agent"
          "--idle-seconds=${toString cfg.idleSeconds}"
          "--maximum-seconds=${toString cfg.maximumSeconds}"
        ];
        Restart = "no";
        UMask = "0077";
        LimitCORE = 0;
        NoNewPrivileges = true;
        # Do not add options which create a filesystem mount namespace here.
        # Linux authenticates clients by reading /proc/<SO_PEERCRED pid>/exe;
        # user-service mount namespaces make that ptrace-gated link unreadable.
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
      };
    };

    # The Desktop owns org.freedesktop.secrets for the whole graphical session:
    # it answers with a locked collection while the vault is sealed and asks
    # for the unseal through a prompt. Running it as a bus-activated user
    # service lets dbus-broker start this exact instance on demand and lets
    # systemd bring it back, sealed, if it exits.
    systemd.user.services."dev.factorseal.Desktop" = lib.mkIf (cfg.mode == "desktop") {
      description = "Factorseal Desktop";
      documentation = [ "https://github.com/domenkozar/factorseal" ];
      partOf = [ "graphical-session.target" ];
      after = [
        "graphical-session.target"
        "dbus.socket"
      ];
      wants = [ "dbus.socket" ];
      wantedBy = lib.optional cfg.desktop.autostart "graphical-session.target";
      environment.DBUS_SESSION_BUS_ADDRESS = "unix:path=%t/bus";
      serviceConfig = {
        Type = "dbus";
        BusName = "org.freedesktop.secrets";
        ExecStart = "${desktopPackage}/bin/factorseal-desktop --background";
        Restart = "on-failure";
        RestartSec = 2;
        Slice = "app.slice";
      };
    };
  };
}
