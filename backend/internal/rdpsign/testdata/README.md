Profiles signed by Windows, used as known answers.

`<name>.rdp` is a profile as written before signing. `<name>.signed-by-windows.rdp`
is the same file after `rdpsign.exe /sha256 <thumbprint> <file>` on Windows 11
(build 26200), with a throwaway self-signed certificate that existed only for
this purpose. The signed files contain that certificate and the signatures,
not its private key.

Hosts and names in the profiles are made up. `full.rdp` sets every setting
rdpsign.exe knows, plus some it leaves unsigned.

`issued.rdp` is a profile as the launcher writes one for a connection through a
gateway. It was signed with a 3072-bit certificate issued by a root of its own,
both thrown away after signing. That root was not trusted on the machine, and
rdpsign.exe then puts the signing certificate alone into the signature. On a
machine that trusts the root it adds the root as well, ahead of the signing
certificate; this package always sends both.
