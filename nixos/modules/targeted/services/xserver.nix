{ config, lib, ... }:
{
  # SDDM's greeter is Qt Quick / QML, so Qt 6's QV4 JavaScript engine compiles
  # QML functions into anonymous executable memory. `sddm-greeter-qt6` is
  # labeled `xdm_exec_t` (the reference policy's `/usr/bin/sddm-greeter(-qt6)?`
  # rule) and runs as `xdm_t`, which therefore asks for `execmem` on its own
  # process. The reference policy places exactly that grant under the
  # `xserver_gnome_xdm` tunable (`allow xdm_t self:process execmem`, default
  # off and still so in upstream `main`) — it names the tunable after
  # gnome-shell's gdm greeter, but the rule is the same one SDDM's Qt greeter
  # needs. Fedora takes the grant out of that tunable and instead allows
  # `xdm_t` execmem by default, with `deny_execmem` (default off) opting out
  # (`policy/modules/services/xserver.te` + `policy/global_tunables`).
  #
  # Enabling the existing tunable therefore grants the single permission the
  # greeter asks for, without a new module, type, or role. Alternative: a
  # bespoke `xdm`-module rule mirroring Fedora's default — same permission,
  # but carried outside the refpolicy module that owns `xdm_t`, and without
  # the tunable's opt-out.
  config.security.selinux.booleans.xserver_gnome_xdm = lib.mkDefault true;

  # Neither the reference policy nor Fedora has a counterpart to
  # `xserver_read_xdm_lib_files` for writing: its `xdm_var_lib_t` tree is the
  # display manager's private home (/var/lib/<dm>), and only `xdm_t` itself
  # manages it there (`manage_dirs_pattern`/`manage_files_pattern` in both
  # `xserver.te` files). A display-manager greeter session therefore cannot
  # create the XDG state/data tree (`$HOME/.local/...`) that its session
  # services keep below that home: unlike a real user home, `xdg.fc`'s
  # `HOME_DIR/\.local` rule does not match /var/lib/<dm>, so everything the
  # session services create there stays `xdm_var_lib_t` and the `xdg_*`
  # interfaces (`xdg_manage_data()`) do not reach it. This interface grants
  # the same two patterns to such a domain.
  config.security.selinux.modules.xserver.interface.exports."xserver_manage_xdm_lib_files" = {
    summary = "Manage XDM var lib files.";
    desc = ''
      <p>
        Allow the specified domain to create and manage files and directories
        in the XDM var lib tree.
      </p>
    '';
    params = {
      "$1" = {
        name = "domain";
        description = "Domain allowed access.";
      };
    };
    gen_require = ''
      type xdm_var_lib_t;
    '';
    content = ''
      manage_dirs_pattern($1, xdm_var_lib_t, xdm_var_lib_t)
      manage_files_pattern($1, xdm_var_lib_t, xdm_var_lib_t)
    '';
  };

  config.security.selinux.modules.xserver.fileContext =
    lib.mkIf config.services.displayManager.sddm.enable
      {
        storePaths.sddm = lib.unique (
          [
            config.services.displayManager.sddm.package
          ]
          ++ lib.optionals (config.services.displayManager.sddm.package ? unwrapped) [
            config.services.displayManager.sddm.package.unwrapped
          ]
          ++ lib.filter (
            p: lib.isDerivation p && (p.name or "") == "sddm-wrapped"
          ) config.environment.systemPackages
        );
        rules = {
          "@sddm@/bin/sddm" = "--	gen_context(system_u:object_r:xdm_exec_t,s0)";
          "@sddm@/bin/sddm-greeter(-qt6)?" = "--	gen_context(system_u:object_r:xdm_exec_t,s0)";
          "@sddm@/libexec(/.*)?" = "--	gen_context(system_u:object_r:xdm_exec_t,s0)";
        };
      };
}
