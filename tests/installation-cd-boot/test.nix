{
  pkgs,
  system,
  nixosLib,
  nixpkgsSrc,
  senixFlake,
  testers,
  ...
}:
let
  # The image is the real `installation-cd-minimal` configuration, evaluated
  # again only to add the test driver's instrumentation. That is the same
  # approach upstream uses in `nixos/tests/boot.nix`; the shipped image itself
  # stays free of test-only settings.
  iso =
    (nixosLib.nixosSystem {
      inherit system;
      modules = [
        (import ../../iso/installation-cd-minimal.nix {
          nixpkgs = nixpkgsSrc;
          senix = senixFlake;
        })
        "${nixpkgsSrc}/nixos/modules/testing/test-instrumentation.nix"
        {
          # The AVC gate counts every denial, so the kernel's printk rate
          # limiter must not drop any.
          boot.kernel.sysctl."kernel.printk_ratelimit" = 0;
          # Read by the channel check; not part of the real image.
          environment.systemPackages = [ pkgs.jq ];
        }
      ];
    }).config.system.build.isoImage;

  # Upstream's own ISO boot tests (`nixos/tests/boot.nix`) drive QEMU directly
  # with the image attached as a CD-ROM; the test driver appends its own
  # monitor, serial and virtio-console flags to the start command. Reuse the
  # same helper so the CPU/machine selection matches the host.
  qemu-common = import "${pkgs.path}/nixos/lib/qemu-common.nix" {
    inherit (pkgs) lib stdenv;
  };

  # `-m 4096` because an enforcing boot relabels the store twice (initrd and
  # post-switch-root) and the installer's store is larger than a plain test
  # system's. The image is read-only, so no writable disk is needed.
  startCommand =
    "${qemu-common.qemuBinary pkgs.qemu_test} "
    + "-m 4096 "
    + "-netdev user,id=net0 -device virtio-net-pci,netdev=net0 "
    + "-cdrom ${iso}/iso/${iso.isoName}";
in
testers.runNixOSTest {
  name = "installation-cd-boot";

  # The driver's default is an hour, which a stalled boot (e.g. the backdoor
  # service being denied under enforcement) would burn; a KVM boot of the
  # image finishes in a couple of minutes.
  globalTimeout = 20 * 60;

  # No configured node: the machine under test *is* the ISO, started with the
  # command above from the test script.
  nodes = { };

  testScript =
    # python
    ''
      import datetime as dt

      machine = create_machine("${startCommand}", name="machine")
      machine.start()

      with subtest("the installer boots to multi-user.target"):
          machine.wait_for_unit("multi-user.target", timeout=dt.timedelta(minutes=15))
          machine.succeed("systemctl is-active multi-user.target")

      with subtest("SELinux is active over the metafs store"):
          # Both Enforcing and Permissive are valid here: the image ships in
          # enforcing mode, but a permissive run must still exercise the boot
          # (and trip only the final AVC gate).
          machine.succeed("selinuxenabled")
          print("[senix] SELinux mode:", machine.succeed("getenforce").strip())
          # The core invariant: the running store is the FUSE overlay, not the
          # backing filesystem.
          machine.succeed("grep -q ' /nix/store fuse ' /proc/mounts")

      # Surface the denials as early as possible: under enforcement a functional
      # check below can fail before the final AVC gate is reached, and the list
      # should still be in the log. The serial console captures every kernel
      # audit line from initrd onwards (`journalctl -k` depends on journald
      # reading /dev/kmsg, which enforcement itself can deny).
      console_avcs = [line for line in machine.full_console_log if "avc:" in line]
      print("[senix] AVC denials observed during boot:\n" + "\n".join(console_avcs))
      print("[senix] failed units:", machine.succeed("systemctl --failed --no-legend || true"))

      with subtest("the console autologins the nixos user"):
          # A live process of the autologin user proves the console (and its PAM
          # stack) came up, rather than merely the target being reached.
          machine.wait_until_succeeds("pgrep -u nixos", timeout=dt.timedelta(minutes=2))

      with subtest("the installed channel evaluates"):
          # The installer pins `nixpkgs` in the flake registry to the bundled
          # channel source. Resolve that path directly: tests have no network, so
          # the global registry cannot be fetched, and the channel-init service
          # that would normally install it needs AVCs fixed.
          nixpkgs = machine.succeed(
              "jq -er '.flakes[] | select(.from.id == \"nixpkgs\") | .to.path' /etc/nix/registry.json"
          ).strip()
          machine.succeed(f"test -d '{nixpkgs}'")
          # Evaluating the full NixOS module tree needs its host `pkgs`, which is
          # what a real `nixos-install` supplies; a plain `hello` is enough to
          # prove the bundled sources (kernel, channels) are intact and readable.
          machine.succeed(f"nix-instantiate --dry-run '{nixpkgs}' -A hello")

      with subtest("the running store verifies"):
          # Reads every path of the current system through metafs' passthrough
          # and checks the NAR hashes.
          machine.succeed(
              "nix store verify --no-trust -r --option experimental-features nix-command /run/current-system"
          )

      # Last: the boot has settled, so count every AVC it logged.
      # `kernel.printk_ratelimit` is disabled in the image so nothing is dropped
      # by the kernel's rate limiter.
      with subtest("no AVCs were logged during boot"):
          # Recollect at the end: the checks above can emit denials too.
          avcs = [line for line in machine.full_console_log if "avc:" in line]
          assert not avcs, f"{len(avcs)} AVC(s) were logged"

      machine.shutdown()
    '';
}
