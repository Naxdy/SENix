{
  senix,
  testers,
  ...
}:
testers.runNixOSTest {
  name = "polkit-helper";
  node.pkgsReadOnly = false;

  nodes.machine =
    { pkgs, ... }:
    let
      probe = pkgs.writeText "polkit-helper-probe.py" ''
        import os
        import socket
        from pathlib import Path

        result = Path("/tmp/polkit-helper-probe")
        context = Path("/proc/self/attr/current").read_text().strip("\0\n")
        try:
            assert os.geteuid() == 1000 and context == "user_u:user_r:user_t:s0", context
            with socket.socket(socket.AF_UNIX) as client:
                client.connect("/run/polkit/agent-helper.socket")
        except (AssertionError, OSError) as exc:
            result.write_text(f"{context}: {exc!r}\n")
            raise
        result.write_text(f"{context}: connected\n")
      '';
    in
    {
      imports = [ senix ];
      boot.kernelPackages = pkgs.linuxPackages_testing;
      security.selinux = {
        enable = true;
        mode = "enforcing";
        overlayPackages = false;
      };
      security.polkit.enable = true;
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        linger = true;
      };
      systemd.user.services.polkit-helper-probe = {
        after = [ "basic.target" ];
        wantedBy = [ "default.target" ];
        unitConfig.ConditionUser = "alice";
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${pkgs.python3}/bin/python3 ${probe}";
        };
      };
    };

  testScript = ''
    from datetime import timedelta

    machine.wait_for_unit("multi-user.target")
    machine.succeed('test "$(getenforce)" = Enforcing')
    machine.wait_for_unit("polkit-agent-helper.socket")
    machine.wait_for_unit("user@1000.service")
    machine.wait_until_succeeds("test -s /tmp/polkit-helper-probe", timeout=timedelta(seconds=30))
    result = machine.succeed("cat /tmp/polkit-helper-probe").strip()
    assert result == "user_u:user_r:user_t:s0: connected", result
  '';
}
