{ pkgs, module }:

let
  inherit (pkgs) lib;
  cliOnly = pkgs.writeShellScriptBin "factorseal" "exit 0";
  withPam = pkgs.runCommand "factorseal-pam-probe" { } ''
    mkdir -p "$out/lib/security"
    ln -s ${cliOnly}/bin "$out/bin"
    ln -s ${pkgs.linux-pam}/lib/security/pam_deny.so "$out/lib/security/pam_factorseal.so"
  '';
  package = pkgs.runCommand "factorseal-package-probe" { } ''
    mkdir -p "$out/libexec"
    ln -s ${withPam}/bin ${withPam}/lib "$out/"
    ln -s ${cliOnly}/bin/factorseal "$out/libexec/factorseal-sudo-enrollment"
  '';
  desktopPackage = import ./desktop-probe.nix { inherit pkgs; };
  system = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      module
      {
        security.polkit.enable = true;
        security.tpm2.enable = true;
        services.gnome.gnome-keyring.enable = true;
        services.factorseal = {
          enable = true;
          mode = "desktop";
          inherit package desktopPackage;
          users = [ ];
          idleSeconds = 45;
          maximumSeconds = 900;
        };
        system.stateVersion = "26.05";
      }
    ];
  };
  evaluated = system.config;
  packageCheck =
    cfg:
    lib.findFirst (check: check.name or "" == "factorseal-sudo-package-check") null cfg.system.checks;
  rejectedPackage =
    pkg:
    pkgs.testers.testBuildFailure (
      packageCheck
        (system.extendModules {
          modules = [ { services.factorseal.package = lib.mkForce pkg; } ];
        }).config
    );
  earlyAuth =
    (system.extendModules {
      modules = [ { security.pam.services.sudo.failDelay.enable = true; } ];
    }).config.security.pam.services.sudo.rules.auth;
  mfaAuth =
    (system.extendModules {
      modules = [ { security.pam.services.sudo.googleAuthenticator.enable = true; } ];
    }).config.security.pam.services.sudo.rules.auth;
  fingerprintAuth =
    (system.extendModules {
      modules = [ { services.fprintd.enable = true; } ];
    }).config.security.pam.services.sudo.rules.auth;
  homedAuth =
    (system.extendModules {
      modules = [ { services.homed.enable = true; } ];
    }).config.security.pam.services.sudo.rules.auth;
  requiredAuth =
    (system.extendModules {
      modules = [
        {
          services.fprintd.enable = true;
          security.pam.services.sudo.rules.auth.fprintd.control = lib.mkForce "required";
        }
      ];
    }).config.security.pam.services.sudo.rules.auth;
  key = lib.concatStrings (lib.replicate 1952 "ab");
  enrollmentDisabled = {
    services.factorseal.sudo.enrollment.enable = false;
  };
  optedOut = (system.extendModules { modules = [ enrollmentDisabled ]; }).config;
  agent =
    (system.extendModules {
      modules = [ { services.factorseal.mode = lib.mkForce "agent"; } ];
    }).config;
  noSudo =
    (system.extendModules {
      modules = [
        {
          security.sudo.enable = false;
          security.sudo-rs.enable = false;
        }
      ];
    }).config;
  enrolled =
    (system.extendModules {
      modules = [
        enrollmentDisabled
        { services.factorseal.sudo.publicKeys."1000" = key; }
      ];
    }).config;
  enrolledRs =
    (system.extendModules {
      modules = [
        enrollmentDisabled
        {
          services.factorseal.sudo.publicKeys."1000" = key;
          security.sudo.enable = false;
          security.sudo-rs.enable = true;
        }
      ];
    }).config;
  interactiveRs =
    (system.extendModules {
      modules = [
        {
          services.factorseal.sudo.publicKeys."1000" = key;
          security.sudo.enable = false;
          security.sudo-rs.enable = true;
        }
      ];
    }).config;
  rejectsEnrollment =
    publicKeys:
    !(builtins.tryEval (
      builtins.deepSeq
        (system.extendModules { modules = [ { services.factorseal.sudo = { inherit publicKeys; }; } ]; })
        .config.services.factorseal.sudo.publicKeys
        true
    )).success;
  pin = enrolled.environment.etc."factorseal/sudo/1000.pub";
  checkPam =
    cfg: name:
    let
      stack = cfg.security.pam.services.${name};
      rule = stack.rules.auth.factorseal;
    in
    rule.enable
    && rule.order < stack.rules.auth.unix.order
    && rule.control == "[success=done ignore=ignore default=die]"
    && rule.modulePath == "${package}/lib/security/pam_factorseal.so"
    && lib.hasInfix "/lib/security/pam_factorseal.so" stack.text;
  configuredDesktop =
    cfg:
    lib.findFirst (
      package: package.name == "factorseal-desktop-configured"
    ) (throw "configured desktop missing from D-Bus packages") cfg.services.dbus.packages;
  desktop = configuredDesktop evaluated;
  desktopUnit = evaluated.systemd.user.services."dev.factorseal.Desktop";
  enrollmentPolicy = lib.findFirst (
    package: package.name == "factorseal-sudo-enrollment-policy"
  ) (throw "sudo enrollment policy missing from D-Bus packages") evaluated.services.dbus.packages;
  enrollmentUnit = evaluated.systemd.services.factorseal-sudo-enrollment.serviceConfig;
  skipsEnrollment =
    cfg:
    !cfg.services.factorseal.sudo.enrollment.enable
    && packageCheck cfg == null
    && !(cfg.systemd.services ? factorseal-sudo-enrollment)
    && !(cfg.security.pam.services ? sudo.rules.auth.factorseal)
    && !(cfg.security.pam.services ? sudo-i.rules.auth.factorseal);
in
assert !(builtins.hasAttr "factorseal" evaluated.systemd.user.services);
assert !evaluated.services.gnome.gnome-keyring.enable;
assert builtins.elem package evaluated.environment.systemPackages;
assert builtins.elem desktop evaluated.environment.systemPackages;
assert
  evaluated.environment.variables.FACTORSEAL_DESKTOP_EXECUTABLE
  == "${desktop}/bin/factorseal-desktop";
assert evaluated.environment.variables.FACTORSEAL_CLI_EXECUTABLE == "${package}/bin/factorseal";
assert evaluated.environment.variables.FACTORSEAL_IDLE_SECONDS == "45";
assert evaluated.environment.variables.FACTORSEAL_MAXIMUM_SECONDS == "900";
assert !(builtins.hasAttr "xdg/autostart/dev.factorseal.Desktop.desktop" evaluated.environment.etc);
assert desktopUnit.serviceConfig.Type == "dbus";
assert desktopUnit.serviceConfig.BusName == "org.freedesktop.secrets";
assert desktopUnit.serviceConfig.ExecStart == "${desktop}/bin/factorseal-desktop --background";
assert builtins.elem "graphical-session.target" desktopUnit.wantedBy;
assert !(lib.any (lib.hasPrefix "factorseal/sudo/") (builtins.attrNames evaluated.environment.etc));
assert skipsEnrollment agent && skipsEnrollment noSudo && skipsEnrollment optedOut;
assert rejectsEnrollment { "../1000" = key; };
assert rejectsEnrollment { "0" = key; };
assert rejectsEnrollment { "4294967295" = key; };
assert rejectsEnrollment { "1000" = "invalid hex"; };
assert pin.text == "${key}\n" && pin.mode == "0444" && pin.user == "root" && pin.group == "root";
assert checkPam enrolled "sudo";
assert enrolled.security.pam.services.sudo.rules.auth.factorseal.args == [ ];
assert !(enrolled.systemd.services ? factorseal-sudo-enrollment);
assert !(enrolled.security.pam.services ? sudo-i.rules.auth.factorseal);
assert checkPam enrolledRs "sudo" && checkPam enrolledRs "sudo-i";
assert enrolled.security.sudo.configFile == evaluated.security.sudo.configFile;
assert evaluated.services.factorseal.sudo.enrollment.enable;
assert checkPam evaluated "sudo";
assert earlyAuth.unix-early.enable && earlyAuth.factorseal.order < earlyAuth.unix-early.order;
assert
  fingerprintAuth.fprintd.enable && fingerprintAuth.factorseal.order < fingerprintAuth.fprintd.order;
assert homedAuth.systemd_home.enable && homedAuth.factorseal.order < homedAuth.systemd_home.order;
assert requiredAuth.fprintd.order < requiredAuth.factorseal.order;
assert
  mfaAuth.google_authenticator.enable
  && mfaAuth.google_authenticator.order < mfaAuth.factorseal.order;
assert evaluated.security.pam.services.sudo.rules.auth.factorseal.args == [ "allow_enrollment" ];
assert interactiveRs.services.factorseal.sudo.enrollment.enable;
assert checkPam interactiveRs "sudo" && checkPam interactiveRs "sudo-i";
assert
  interactiveRs.security.pam.services.sudo-i.rules.auth.factorseal.args == [ "allow_enrollment" ];
assert interactiveRs.environment.etc."factorseal/sudo/1000.pub".text == "${key}\n";
assert builtins.elem enrollmentPolicy evaluated.environment.systemPackages;
assert enrollmentUnit.Type == "dbus" && enrollmentUnit.BusName == "dev.factorseal.SudoEnrollment";
assert enrollmentUnit.ExecStart == "${package}/libexec/factorseal-sudo-enrollment";
assert
  enrollmentUnit.StateDirectory == "factorseal/sudo" && enrollmentUnit.StateDirectoryMode == "0700";
pkgs.runCommand "factorseal-desktop-module-evaluation" { } ''
  test -f ${packageCheck evaluated}
  test -f ${packageCheck enrolled}
  grep -F 'pam_factorseal.so' ${rejectedPackage cliOnly}/testBuildFailure.log
  grep -F 'factorseal-sudo-enrollment' ${rejectedPackage withPam}/testBuildFailure.log
  executable=${desktop}/bin/factorseal-desktop
  # Start the actual D-Bus Exec command with no session environment.
  activation=$(sed -n 's/^Exec=//p' ${desktop}/share/dbus-1/services/org.freedesktop.secrets.service)
  test "$activation" = "$executable --keyring-activation"
  env -i $activation > actual
  printf '%s\n' '${package}/bin/factorseal' 45 900 interactive --keyring-activation > expected
  diff -u expected actual
  env -i ${configuredDesktop enrolled}/bin/factorseal-desktop | grep -Fx managed
  env -i ${configuredDesktop optedOut}/bin/factorseal-desktop | grep -Fx disabled
  grep -Fx "Exec=$executable" ${desktop}/share/applications/dev.factorseal.Desktop.desktop
  grep -Fx "SystemdService=dev.factorseal.Desktop.service" ${desktop}/share/dbus-1/services/org.freedesktop.secrets.service
  grep -F '<allow own="dev.factorseal.SudoEnrollment"/>' ${enrollmentPolicy}/share/dbus-1/system.d/dev.factorseal.SudoEnrollment.conf
  policy=${enrollmentPolicy}/share/polkit-1/actions/dev.factorseal.sudo.policy
  grep -F '<action id="dev.factorseal.sudo.revoke">' "$policy"
  test "$(grep -c '<allow_active>auth_admin</allow_active>' "$policy")" = 2
  touch "$out"
''
