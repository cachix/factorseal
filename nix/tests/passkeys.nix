# The runner supplies a tarball of the local test build and browser fixture.
let
  lock = builtins.fromJSON (builtins.readFile ../../flake.lock);
  pkgs = import (builtins.fetchTree lock.nodes.nixpkgs.locked) { system = "x86_64-linux"; };
  guest =
    { lib, ... }:
    {
      virtualisation = {
        tpm.enable = true;
        restrictNetwork = true;
        memorySize = 3072;
        cores = 2;
        diskSize = 4096;
      };
      security.tpm2.enable = true;
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        extraGroups = [ "tss" ];
      };
      networking.firewall.trustedInterfaces = [ "eth1" ];
      environment.defaultPackages = lib.mkForce [ ];
      environment.systemPackages = [
        pkgs.chromium
        pkgs.dbus
        pkgs.nodejs_24
      ];
      system.disableInstallerTools = true;
      system.stateVersion = "26.05";
    };
in
(pkgs.testers.runNixOSTest {
  name = "factorseal-passkeys";
  nodes.sender = guest;
  nodes.receiver = guest;
  testScript = ''
    import os
    from concurrent.futures import ThreadPoolExecutor
    from datetime import timedelta

    start_all()
    for guest in (sender, receiver):
        guest.wait_for_unit("multi-user.target")
        guest.wait_for_file("/dev/tpmrm0")
        guest.copy_from_host(os.environ["FACTORSEAL_VM_FIXTURE"], "/tmp/fixture.tar")
        guest.succeed("mkdir /fixture && tar -xf /tmp/fixture.tar -C /fixture")
    sender.succeed("install -d -o alice -m 700 /tmp/shared/site")
    sender.wait_until_succeeds("ping -c 1 receiver")

    def run_peer(guest):
        return guest.succeed(
            "cd /fixture && runuser -u alice -- env HOME=/home/alice "
            "FACTORSEAL_CHROMIUM=/run/current-system/sw/bin/chromium "
            f"FACTORSEAL_VM_ROLE={guest.name} "
            "dbus-run-session -- deps/test --ignored --nocapture chromium::vm::passkey_peer 2>&1",
            timeout=timedelta(minutes=20),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        for result in pool.map(run_peer, (sender, receiver)):
            print(result)
            assert "1 passed" in result
  '';
}).driver
