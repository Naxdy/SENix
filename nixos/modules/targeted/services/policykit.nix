{ lib, ... }: {
  config.security.selinux.modules.policykit = {
    typeEnforcement = lib.mkAfter ''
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
      # Polkit's socket-activated password helper is a distinct endpoint.
      # systemd puts the listener in policykit_auth_t; only this socket's
      # pathname needs to be writable by the confined client.
      gen_require(`
        type user_t, var_run_t;
      ')
      type policykit_agent_socket_t;
      files_runtime_file(policykit_agent_socket_t)
      stream_connect_pattern(user_t, var_run_t, policykit_agent_socket_t, policykit_auth_t)
    '';

    fileContext.rules."/run/polkit/agent-helper\\.socket" =
      "-s gen_context(system_u:object_r:policykit_agent_socket_t,s0)";
  };
}
