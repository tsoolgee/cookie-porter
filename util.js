const TWO_LEVEL_SLD = new Set(["co", "org", "net", "ac", "gov", "com", "edu", "muni", "k12", "ltd", "plc"]);

export function baseDomain(host) {
  host = host.toLowerCase().replace(/^\./, "").replace(/^www\./, "");
  if (/^[\d.]+$/.test(host) || host.includes(":")) return host;
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const take = parts.at(-1).length === 2 && TWO_LEVEL_SLD.has(parts.at(-2)) ? 3 : 2;
  return parts.slice(-take).join(".");
}

export function countSites(cookies) {
  return new Set(cookies.map((c) => baseDomain(c.domain))).size;
}

export function stripCookie(c) {
  const { storeId, ...rest } = c;
  return rest;
}

export function isValidCookie(c) {
  return c && typeof c.name === "string" && typeof c.value === "string" && typeof c.domain === "string" && c.domain.length > 0;
}

export function isExpired(c, nowSec) {
  return !c.session && typeof c.expirationDate === "number" && c.expirationDate <= nowSec;
}

export function toSetDetails(c) {
  const host = c.domain.replace(/^\./, "");
  const path = c.path || "/";
  const details = {
    url: `http${c.secure ? "s" : ""}://${host}${path}`,
    name: c.name,
    value: c.value,
    path,
    secure: !!c.secure,
    httpOnly: !!c.httpOnly,
  };
  // host-only cookies (incl. __Host- prefix) must not get a domain, or they become domain-wide
  if (c.hostOnly === false) details.domain = c.domain;
  if (c.sameSite && c.sameSite !== "unspecified" && !(c.sameSite === "no_restriction" && !c.secure)) {
    details.sameSite = c.sameSite;
  }
  if (!c.session && typeof c.expirationDate === "number") details.expirationDate = c.expirationDate;
  if (c.partitionKey?.topLevelSite) details.partitionKey = c.partitionKey;
  return details;
}
