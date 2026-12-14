{ pkgs, module }:

let
  python = pkgs.python3.withPackages (ps: [ ps.dbus-python ]);
in
pkgs.testers.runNixOSTest {
  name = "factorseal-sudo";
  nodes.machine =
    { lib, ... }:
    {
      imports = [ module ];
      services.factorseal = {
        enable = true;
        mode = "desktop";
        desktopPackage = import ./desktop-probe.nix { inherit pkgs; };
        desktop.autostart = false;
      };
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        extraGroups = [ "wheel" ];
        initialPassword = "vm-password";
      };
      # Exercise the stack that would otherwise prompt through unix-early.
      security.pam.services.sudo.failDelay.enable = true;
      security.sudo.extraConfig = "Defaults passwd_tries=1";
      # Stand in for the interactive administrator in this isolated VM.
      security.polkit.extraConfig = ''
        polkit.addRule(function(action, subject) {
          if (action.id == "dev.factorseal.sudo.enroll" && subject.user == "alice")
            return polkit.Result.YES;
        });
      '';
      environment.systemPackages = [ pkgs.openssl ];
      environment.defaultPackages = lib.mkForce [ ];
      system.disableInstallerTools = true;
      system.stateVersion = "26.05";
    };

  testScript = ''
    machine.succeed("systemctl start polkit.service")
    machine.wait_for_unit("factorseal-sudo-enrollment.service")
    machine.succeed("su - alice -c '${python}/bin/python3 ${./sudo-approval.py}'")
  '';
}
