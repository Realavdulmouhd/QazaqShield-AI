const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

// The only API calls the browser can make through this server, as the signed-in user.
// Anything else is refused before it reaches the API.
const ALLOWED: [string, RegExp][] = [
  ["POST", /^cases$/],
  ["PATCH", new RegExp(`^cases/${UUID}$`)],
  ["POST", new RegExp(`^cases/${UUID}/(notes|scans)$`)],
  ["GET", new RegExp(`^cases/${UUID}/scans/${UUID}/message$`)],
  ["GET", /^workspace\/indicators\/stix$/],
  ["GET", /^workspace\/attack-layer$/],
  ["POST", /^me\/keys$/],
  ["DELETE", new RegExp(`^me/keys/${UUID}$`)],
  ["PATCH", new RegExp(`^admin/users/${UUID}$`)],
];

export function wsAllowed(method: string, path: string): boolean {
  return ALLOWED.some(([m, re]) => m === method && re.test(path));
}
