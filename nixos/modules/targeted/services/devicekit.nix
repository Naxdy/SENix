{ lib, ... }: {
  config.security.selinux.modules.devicekit = {
    typeEnforcement = lib.mkAfter ''
      optional_policy(`
        udev_read_runtime_files(devicekit_power_t)
      ')
      optional_policy(`
        seutil_read_config(devicekit_power_t)
      ')
    '';
  };
}
