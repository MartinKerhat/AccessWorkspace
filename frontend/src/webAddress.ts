// Addresses that come from stored objects are opened in the browser. Only
// http and https are opened: a stored "javascript:" address would run in this
// page, and other schemes start whatever program is registered for them.
export function isWebAddress(value: string | null | undefined): boolean {
  if (!value) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}
