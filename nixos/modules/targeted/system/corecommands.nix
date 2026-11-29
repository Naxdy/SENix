{ lib, ... }: {
  # Since `/nix/store` is a nosuid mount, and these macros are mostly used for
  # files that reside within `/bin`, `/usr`, etc. of FHS-compliant systems,
  # we need to additionally permit `nosuid_transition`s here.
  config.security.selinux.modules.corecommands.interface.exports = {
    "corecmd_bin_spec_domtrans".content = lib.mkAfter ''
      allow $1 $2:process2 nosuid_transition;
    '';
    "corecmd_shell_spec_domtrans".content = lib.mkAfter ''
      allow $1 $2:process2 nosuid_transition;
    '';
  };
}
