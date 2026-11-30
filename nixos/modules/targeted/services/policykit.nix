{ lib, ... }: {
  config.security.selinux.modules.policykit.typeEnforcement = lib.mkAfter ''
    seutil_read_config(policykit_t)
    # polkitd pairs each authorization request with the systemd unit that made it
    # via `GetUnitByPIDFD` (polkit 128, `polkitd.c`), which checks `status` on the
    # resolved unit. Fedora's "Allow polkit status all systemd services" commit
    # covers that with the `systemd_status_all_unit_files()` ported above.
    systemd_status_all_unit_files(policykit_t)
    # A transient `.scope` has no labelled unit file, and systemd's
    # `mac_selinux_unit_access_check()` then falls back to its own label and the
    # `system` class (`selinux-access.c`, `get_our_contexts()`), which the grant
    # above does not reach. Fedora misses this half; keep the manager-object one.
    init_get_system_status(policykit_t)
  '';
}
