{ helpers, ... }:
{
  imports = [
    (helpers.mkSenixAppModule {
      name = "pipewire";
      category = "services";
      rules = {
        # PipeWire daemon executable.
        "@pipewire@/bin/pipewire" = "-- gen_context(system_u:object_r:pipewire_exec_t,s0)";
      };
    })
    ({ lib, ... }: {
      config.security.selinux.modules.pipewire = {
        layer = lib.mkDefault "apps";
        typeEnforcement = lib.mkAfter ''
          # /etc/selinux/config (libselinux initialisation).
          seutil_read_config(pipewire_t)
          # Read the XDM var/lib tree: PipeWire links libselinux, but it also runs
          # inside display-manager greeter sessions, where the session user's HOME
          # is /var/lib/<dm> (xdm_var_lib_t). xdg_search_config_dirs() therefore
          # probes $HOME/.config there, which userdom_search_user_home_dirs() does
          # not cover. Same approach as refpolicy apps/pulseaudio.te.
          optional_policy(`
            xserver_read_xdm_lib_files(pipewire_t)
          ')
        '';
      };
    })
  ];
}
