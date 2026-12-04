{
  config,
  lib,
  pkgs,
  ...
}:
{
  config = lib.mkIf config.services.nscd.enable {
    security.selinux = {
      # The unit gets a type of its own below; keep the automatic
      # `systemd_unit_t` catch-all (`targeted/system/init.nix`) off it, or both
      # rules would claim the same store path with different types.
      exclusions.systemdUnits = [ config.systemd.services.nscd.name ];

      modules.nscd = {
        typeEnforcement = ''
          gen_require(`
            type nscd_t;
            class process { getsched };
          ')

          allow nscd_t self:process getsched;
          kernel_read_net_sysctls(nscd_t);
        '';
        interface.exports."nscd_systemctl" = {
          summary = "Allow the specified domain to control nscd through systemctl.";
          desc = ''
            <p>
              Ported from Fedora policy/modules/contrib/nscd.if, which keys the
              grant on the type it names `nscd_unit_file_t`. Grants systemctl
              execution plus the service permissions of the unit, so a domain
              may start, stop, reload and query nscd.service — for example
              NetworkManager restarting the cache after a resolv.conf write.
            </p>
            <p>
              Fedora also calls init_reload_services(); that interface is not in
              the pinned reference policy, and its service reload half is
              already contained in the permission set below for the typed unit.
            </p>
          '';
          params = {
            "\$1" = {
              name = "domain";
              description = "Domain allowed access.";
            };
          };
          gen_require = ''
            type nscd_unit_t;
            type nscd_t;
            class service { start stop status reload enable disable };
          '';
          content = ''
            systemd_exec_systemctl(''$1)
            allow ''$1 nscd_unit_t:file read_file_perms;
            # Fedora manage_service_perms permission set
            allow ''$1 nscd_unit_t:service { start stop status reload enable disable };
            ps_process_pattern(''$1,nscd_t)
          '';
          rolecap = true;
        };
        fileContext = {
          storePaths = {
            nscd = lib.optional (!config.services.nscd.enableNsncd) [
              config.services.nscd.package
            ];
            nsncd = lib.optional config.services.nscd.enableNsncd pkgs.nsncd;
            # The generated unit is not part of the package above.
            unit = [ config.systemd.units.${config.systemd.services.nscd.name}.unit ];
          };
          rules = {
            "@nscd@/bin/nscd" = "--	gen_context(system_u:object_r:nscd_exec_t,s0)";
            "@nsncd@/bin/nsncd" = "--	gen_context(system_u:object_r:nscd_exec_t,s0)";
            "/run/nscd/socket" = "-s gen_context(system_u:object_r:nscd_runtime_t,s0)";
            "@unit@/nscd\\.service" = "--	gen_context(system_u:object_r:nscd_unit_t,s0)";
            "/etc/systemd/system/nscd\\.service" = "-l	gen_context(system_u:object_r:nscd_unit_t,s0)";
          };
        };
      };
    };
  };
}
