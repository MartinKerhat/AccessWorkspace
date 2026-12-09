`gateway.signed-by-windows.rdp` is a profile as `rdpsign.exe` left it on disk
(Windows 11, build 26200), signed with a throwaway certificate that existed
only for this purpose. It contains that certificate and the signature, not the
private key, and its hosts are made up. The test uses it as the known answer
for the file layout the launcher writes; the same file is among the backend's
signing test data (`backend/internal/rdpsign/testdata`).
