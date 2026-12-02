{
  lib,
  pkgs,
  senix,
  testers,

  ...
}:
testers.runNixOSTest {
  name = "metafs-failure";

  node.pkgsReadOnly = false;

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [
        senix
      ];
      boot.kernelPackages = pkgs.linuxPackages_testing;

      security.selinux = {
        enable = true;
        mode = "permissive";
      };

      # The real failure is a race (the daemon occasionally exits during
      # mount), so a deterministic `ExecStart` is substituted here. The unit
      # must fail before `READY=1`, `selinux-init` must not start,
      # `initrd-fs.target` must fail and the boot must stop in the initrd
      # emergency shell instead of switch-rooting into a host whose
      # `/nix/store` is not overlaid.
      boot.initrd.systemd.services.selinux-metafs.serviceConfig.ExecStart =
        lib.mkForce "${pkgs.coreutils}/bin/false";
    };

  testScript =
    # python
    ''
      import time

      start_all()

      machine.wait_for_console_text("selinux-metafs.service: Failed with result 'exit-code'")
      machine.wait_for_console_text("Dependency failed for selinux-init.service")
      machine.wait_for_console_text("Dependency failed for Initrd File Systems")
      # The test driver sets `boot.panic_on_fail`, and `panic-on-fail.service`
      # is pulled by `emergency.target`: the VM panics (sysrq-c) from the initrd
      # emergency instead of waiting for a login prompt.
      machine.wait_for_console_text("sysrq: Trigger a crash")

      # Emergency isolation must have cancelled the switch-root job. Give a
      # racing switch-root time to show up, then assert it never did.
      time.sleep(10)
      assert "Switching root" not in machine.get_console_log()
    '';
}
