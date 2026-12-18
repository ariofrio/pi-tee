import { AsnParser } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import { CollateralStore, crlWindow, requireCollateral, type Download, type StoreOptions } from "./collateral-store.js";

export const AMD_KDS_ORIGIN = "https://kdsintf.amd.com";
export const TURIN_CRL_URL = `${AMD_KDS_ORIGIN}/vcek/v1/Turin/crl`;

export function collateralLimit(url: string) {
  return url === TURIN_CRL_URL ? 64 * 1024 : 16 * 1024;
}

function selector(url: string) {
  if (url === TURIN_CRL_URL) return "crl";
  const prefix = AMD_KDS_ORIGIN + "/vcek/v1/Turin/";
  const key = url.slice(prefix.length);
  requireCollateral(url.startsWith(prefix) && /^[a-f0-9]{16}\?fmcSPL=\d{1,3}&blSPL=\d{1,3}&teeSPL=\d{1,3}&snpSPL=\d{1,3}&ucodeSPL=\d{1,3}$/.test(key));
  return key;
}

// Only schedules reuse and guards against rollback. AMD authentication,
// chip/TCB matching, revocation and report verification stay in the Go verifier.
function inspect(entry: Download) {
  const bytes = Buffer.from(entry.body, "base64");
  requireCollateral(bytes.length <= collateralLimit(entry.url) && bytes.toString("base64") === entry.body &&
    Number.isSafeInteger(entry.fetched) && Object.keys(entry.headers).length === 0);
  if (entry.url === TURIN_CRL_URL) {
    const { issued, expires, edition } = crlWindow(bytes);
    requireCollateral(Number.isSafeInteger(edition) && edition >= 0 && issued <= entry.fetched && entry.fetched < expires);
    return { issued, expires: Math.min(expires, entry.fetched + 60_000), edition };
  }
  const { notBefore, notAfter } = AsnParser.parse(bytes, Certificate).tbsCertificate.validity;
  const issued = notBefore.getTime().getTime(), expires = notAfter.getTime().getTime();
  requireCollateral(issued <= entry.fetched && entry.fetched < expires);
  return { issued, expires, edition: 0 };
}

export function amdKds(options: StoreOptions) {
  return new CollateralStore({ name: "amd-kds", selector, inspect }, options);
}

export async function appraiseWithKds<T>(options: StoreOptions & {
  vcekUrl: string;
  load: (url: string) => Promise<Download>;
  authenticateCrl: (crl: Uint8Array) => Promise<void>;
  verifyReport: (vcek: Uint8Array, crl: Uint8Array) => Promise<T>;
}): Promise<T> {
  const store = amdKds(options);
  const get = async (url: string) => Buffer.from((await store.get(url, () => options.load(url))).body, "base64");

  // An authenticated revocation must advance the floor even if VCEK lookup
  // or report verification fails. Stage no chip-specific bytes until then.
  const crl = await get(TURIN_CRL_URL);
  await options.authenticateCrl(crl);
  await store.commit();

  const result = await options.verifyReport(await get(options.vcekUrl), crl);
  // Recheck the same CRL against any intervening floor before accepting the
  // report and saving its now-authenticated chip/TCB-specific certificate.
  await store.commit();
  return result;
}
