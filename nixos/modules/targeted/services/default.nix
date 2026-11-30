{ ... }: {
  imports = [
    ./accountsd.nix
    ./dbus.nix
    ./devicekit.nix
    ./fail2ban.nix
    ./nscd.nix
    ./policykit.nix
    ./xserver.nix
  ];
}
