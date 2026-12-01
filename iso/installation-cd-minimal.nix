{
  nixpkgs,
  senix,
}:
{
  pkgs,
  ...
}:
{
  imports = [
    senix.nixosModules.senix
    "${nixpkgs}/nixos/modules/installer/cd-dvd/installation-cd-minimal.nix"
  ];

  boot.kernelPackages = pkgs.linuxPackages_testing;

  boot.supportedFilesystems.zfs = false;

  security.selinux = {
    enable = true;
    mode = "enforcing";
  };
}
