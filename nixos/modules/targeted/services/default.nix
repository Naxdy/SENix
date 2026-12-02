{ ... }: {
  imports = [
    ./accountsd.nix
    ./dbus.nix
    ./devicekit.nix
    ./fail2ban.nix
    ./nscd.nix
    ./ntp.nix
    ./policykit.nix
    ./xserver.nix
  ];
}
