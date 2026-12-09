Profiles signed by Windows, used as known answers.

`<name>.rdp` is a profile as written before signing. `<name>.signed-by-windows.rdp`
is the same file after `rdpsign.exe /sha256 <thumbprint> <file>` on Windows 11
(build 26200), with a throwaway self-signed certificate that existed only for
this purpose. The signed files contain that certificate and the signatures,
not its private key.

Hosts and names in the profiles are made up. `full.rdp` sets every setting
rdpsign.exe knows, plus some it leaves unsigned.
