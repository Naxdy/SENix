{ lib, ... }: {
  config.security.selinux.modules.ntp.typeEnforcement = lib.mkAfter ''
    kernel_read_net_sysctls(ntpd_t)
  '';
}
