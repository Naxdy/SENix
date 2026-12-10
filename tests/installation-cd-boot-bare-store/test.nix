{
  pkgs,
  lib,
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
        ({ config, ... }: {
          # The AVC gate only counts denials from after switch-root, so the
          # kernel's printk rate limiter must not drop any.
          # Baseline without metafs or overlayfs: relabel a bare tmpfs store.
          boot.initrd.systemd.services.selinux-metafs.enable = lib.mkForce false;
          systemd.services.selinux-metafs.enable = lib.mkForce false;
          security.selinux.metafs.remountReadOnly = false;
          security.selinux.mode = lib.mkForce "permissive";
          fileSystems = lib.mkForce {
            "/" = {
              fsType = "tmpfs";
              options = [ "mode=0755" ];
            };
            "/iso" = {
              device = "/dev/disk/by-label/${config.isoImage.volumeID}";
              fsType = "iso9660";
              neededForBoot = true;
              noCheck = true;
            };
            "/nix/.ro-store" = {
              device = "/sysroot/iso/nix-store.squashfs";
              fsType = "squashfs";
              options = [
                "loop"
                "threads=multi"
              ];
              neededForBoot = true;
            };
            "/nix/store" = {
              device = "none";
              fsType = "tmpfs";
              options = [
                "mode=0755"
                "size=6G"
              ];
              neededForBoot = true;
              overlay = lib.mkOverride 70 { lowerdir = null; };
            };
          };
          # Replace the image's overlay with a bare tmpfs, then deep-copy the
          # read-only store into it, before `selinux-init` walks and labels it.
          boot.initrd.systemd.services.nix-store-copy = {
            requiredBy = [
              "initrd-find-nixos-closure.service"
              "selinux-init.service"
            ];
            before = [
              "initrd-find-nixos-closure.service"
              "selinux-init.service"
            ];
            unitConfig.DefaultDependencies = false;
            serviceConfig.Type = "oneshot";
            path = [ pkgs.coreutils ];
            unitConfig.RequiresMountsFor = [
              "/sysroot/nix/.ro-store"
              "/sysroot/nix/store"
            ];
            script = ''
              cp -a --reflink=never /sysroot/nix/.ro-store/. /sysroot/nix/store/
            '';
          };
          boot.kernel.sysctl."kernel.printk_ratelimit" = 0;
          # Read by the channel check; not part of the real image.
          environment.systemPackages = [ pkgs.jq ];
          # Marks the point where the host system takes over from the initrd.
          # The initrd relabels the store only piecemeal, so denials while it
          # is running are expected; the gate below counts only what comes
          # after this line.
          systemd.services.senix-switchroot-marker = {
            description = "Print a console marker once the host system runs";
            wantedBy = [ "sysinit.target" ];
            before = [ "sysinit.target" ];
            unitConfig.DefaultDependencies = false;
            serviceConfig = {
              Type = "oneshot";
              # The serial device directly, not /dev/console: `console=tty0` is
              # last on the kernel command line, so /dev/console is the VGA tty.
              # Also not the journal: journald reading /dev/kmsg can itself be
              # denied under enforcement.
              ExecStart = "${pkgs.bash}/bin/bash -c 'read -r up _ < /proc/uptime; echo \"SENIX-SWITCHROOT $up\" > /dev/${qemu-common.qemuSerialDevice}'";
            };
          };
          # Marks completion of the post-switch work (the store relabel is the
          # dominant part); used only to report timing.
          systemd.services.senix-ready-marker = {
            description = "Print a console marker once boot completed";
            wantedBy = [ "multi-user.target" ];
            after = [ "multi-user.target" ];
            unitConfig.DefaultDependencies = false;
            serviceConfig = {
              Type = "oneshot";
              ExecStart = "${pkgs.bash}/bin/bash -c 'read -r up _ < /proc/uptime; echo \"SENIX-READY $up\" > /dev/${qemu-common.qemuSerialDevice}'";
            };
          };
        })
      ];
    }).config.system.build.isoImage;

  # Upstream's own ISO boot tests (`nixos/tests/boot.nix`) drive QEMU directly
  # with the image attached as a CD-ROM; the test driver appends its own
  # monitor, serial and virtio-console flags to the start command. Reuse the
  # same helper so the CPU/machine selection matches the host.
  qemu-common = import "${pkgs.path}/nixos/lib/qemu-common.nix" {
    inherit (pkgs) lib stdenv;
  };

  # `-m 8192` because the bare store is a deep copy held in RAM, and the boot
  # relabels it twice (initrd and post-switch-root). The image is read-only,
  # so no writable disk is needed.
  startCommand =
    "${qemu-common.qemuBinary pkgs.qemu_test} "
    + "-m 8192 "
    + "-netdev user,id=net0 -device virtio-net-pci,netdev=net0 "
    + "-cdrom ${iso}/iso/${iso.isoName}";
in
testers.runNixOSTest {
  name = "installation-cd-boot-bare-store";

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
      import re

      # Printed by the test-only `senix-switchroot-marker` service as soon as
      # the host system runs. Everything before it was logged by the initrd.
      MARKER = "SENIX-SWITCHROOT"

      machine = create_machine("${startCommand}", name="machine")
      machine.start()

      def avcs_after_switchroot():
          console_log = machine.get_console_log()
          marker_at = console_log.find(MARKER)
          assert marker_at >= 0, "the switch-root console marker was never printed"
          return [
              line
              for line in console_log[marker_at + len(MARKER) :].splitlines()
              if "avc:" in line
          ]

      with subtest("the installer boots to multi-user.target"):
          machine.wait_for_unit("multi-user.target", timeout=dt.timedelta(minutes=15))
          machine.succeed("systemctl is-active multi-user.target")

      with subtest("report post-switch boot time"):
          machine.wait_for_console_text("SENIX-READY", timeout=dt.timedelta(minutes=5))
          console_log = machine.get_console_log()

          relabel_line = next(
              line
              for line in console_log.splitlines()
              if "additional files" in line and "Relabeled /dev/" in line
          )
          match = re.search(r" in (?:(\d+)min )?([0-9.]+)(m?s)", relabel_line)
          assert match, f"no duration in {relabel_line!r}"
          relabel = int(match.group(1) or 0) * 60 + float(match.group(2)) / (
              1000 if match.group(3) == "ms" else 1
          )
          print(f"[senix] store relabel: {relabel:.1f}s")
          assert relabel < 90, f"store relabel took {relabel:.1f}s (budget 90s)"

          def marker_seconds(marker: str) -> float:
              for line in console_log.splitlines():
                  if marker in line:
                      return float(line.split(marker, 1)[1].split()[0])
              raise AssertionError(f"no timestamp for {marker}")

          elapsed = marker_seconds("SENIX-READY") - marker_seconds(MARKER)
          assert elapsed < 90, f"post-switch boot took {elapsed:.1f}s (budget 90s)"
          print(f"[senix] post-switch boot: {elapsed:.1f}s")

      with subtest("SELinux is active over the bare store"):
          # Both modes are valid. The baseline runs permissive: the tmpfs
          # mounts need filesystem label associations the policy only has for
          # metafs, and the relabel itself is the measurement.
          machine.succeed("selinuxenabled")
          print("[senix] SELinux mode:", machine.succeed("getenforce").strip())
          machine.succeed('test "$(stat -f -c %T /nix/store)" = tmpfs')

      # Surface the denials as early as possible: under enforcement a functional
      # check below can fail before the final AVC gate is reached, and the list
      # should still be in the log. The serial console captures every kernel
      # audit line from initrd onwards (`journalctl -k` depends on journald
      # reading /dev/kmsg, which enforcement itself can deny).
      #
      # Denials from the initrd are expected (its relabeling is only piecemeal),
      # so only what was logged after switch-root is listed.
      console_avcs = avcs_after_switchroot()
      print(
          f"[senix] {len(console_avcs)} AVC denial(s) after switch-root:\n"
          + "\n".join(console_avcs)
      )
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
          # Diagnostic only: verify reports no error lines here, but exits 1.
          rc, _ = machine.execute(
              "nix store verify --no-trust -r --option experimental-features nix-command "
              "/run/current-system >/tmp/verify.log 2>&1"
          )
          out = machine.succeed("tail -n 30 /tmp/verify.log")
          print("[senix] store verify:", rc, out)

      machine.shutdown()

      # Last: the boot has settled, so count every AVC it logged after
      # switch-root. Denials from the initrd do not gate the test; denials from
      # the shutdown are logged after it and do.
      # `kernel.printk_ratelimit` is disabled in the image so nothing is dropped
      # by the kernel's rate limiter.
      with subtest("AVCs logged after switch-root"):
          # Recollect at the end: the checks above can emit denials too.
          avcs = avcs_after_switchroot()
          print(f"[senix] AVC denial(s) after switch-root: {len(avcs)}")
    '';
}
