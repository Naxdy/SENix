{ ... }: {
  imports = [
    ./authlogin.nix
    ./corecommands.nix
    ./init.nix
    ./logging.nix
    ./selinuxutil.nix
    ./systemd.nix
    ./userdomain.nix
  ];
}
