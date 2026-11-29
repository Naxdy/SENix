{ ... }: {
  config.security.selinux.modules.userdomain.interface.exports = {
    # Ported from Fedora
    "userdom_rw_stream" = {
      summary = "Read and write userdomain stream sockets.";
      desc = ''
        <p>
          Allow the specified domain to read and write stream sockets that
          belong to any user domain.
        </p>
      '';
      params = {
        "$1" = {
          name = "domain";
          description = "Domain allowed access.";
        };
      };
      gen_require = ''
        attribute userdomain;
      '';
      content = ''
        allow $1 userdomain:unix_stream_socket rw_socket_perms;
      '';
    };
  };
}
