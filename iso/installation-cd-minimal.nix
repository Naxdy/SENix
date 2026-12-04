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
    # The installer store is the live overlay (`iso-image.nix`), and everything
    # that installs into it — `nix-channel-init`, `nixos-install`,
    # `nixos-rebuild` — expects to write there. Unlike an installed system the
    # store must stay writable for every process, so there is nothing to lock
    # down on top of metafs.
    metafs.remountReadOnly = false;
  };
}
