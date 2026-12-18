import { intel, INTEL_PCS_URL, Quote, verify, type getCollateral } from "@phala/dcap-qvl";
import { appraiseSnpReport, IntelPcs, rateAuthenticatedTdxHost, TeeError, withAbort, type SnpReportVerifier } from "pi-tee-core";
import type { TdxQuoteVerifier } from "@nearai/inference-sdk/node";
import type { NearSnpEvidence } from "./dstack.js";

export interface NearHostRating { host: 1 | 2; observed: string[] }

/** What the authenticated launch configuration says about where the CVM's keys come from. */
function keyProviderNote(provider: string, id: string | undefined) {
  if (provider !== "kms") return `SEV-SNP: the launch configuration names key provider ${provider}${id ? ` with ID ${id}` : ""}, not a KMS`;
  return id ? `SEV-SNP: the launch configuration binds key provider kms with ID ${id}` : "SEV-SNP: the launch configuration names key provider kms without an ID, so the KMS identity is not bound";
}

/**
 * Intel quotes keep the same SVN and collateral-edition floors as
 * floorTDXArtifact. Handles from the route's NearSnpEvidence resolve to AMD
 * SEV-SNP reports, authenticated by the packaged verifier and rated on the
 * shared SNP floors; their launch configuration stands in for RTMR3.
 */
export function createNearCpuVerifier(options: {
  signal?: AbortSignal;
  onRating: (rating: NearHostRating) => void;
  collateral?: typeof getCollateral;
  verify?: typeof verify;
  snp?: NearSnpEvidence;
  comparison?: AbortSignal;
  snpFetch?: typeof globalThis.fetch;
  snpVerify?: SnpReportVerifier;
}): TdxQuoteVerifier {
  const appraisals = new Map<string, ReturnType<typeof appraiseSnpReport>>();
  return async quote => {
    const signal = options.signal ?? AbortSignal.timeout(60000);
    const snp = options.snp?.get(quote);
    if (snp) {
      let appraisal = appraisals.get(quote);
      if (!appraisal) appraisals.set(quote, appraisal = appraiseSnpReport(snp.report, snp.hostData, { signal, comparison: options.comparison, fetch: options.snpFetch, verify: options.snpVerify }));
      const { authenticated, host, observed } = await appraisal;
      // The verifier authenticated HOST_DATA as this launch configuration's hash; the report's
      // REPORT_DATA must be the one dstack's envelope presents.
      if (authenticated.reportData !== Buffer.from(snp.reportData).toString("hex")) throw new TeeError("TEE_CPU_POLICY_REJECTED");
      options.onRating({ host, observed: [...observed,
        "SEV-SNP host: AMD's ARK-Turin root and KDS collateral are hardware authorities for this route",
        "SEV-SNP: HOST_DATA binds dstack's launch configuration and compose hash in place of RTMR3 replay; no runtime events are attested",
        keyProviderNote(snp.config.keyProvider, snp.config.keyProviderId),
      ] });
      return { tcbStatus: host === 1 ? "UpToDate" : "OutOfDate", advisoryIds: [], debugEnabled: false,
        reportData: Buffer.from(authenticated.reportData, "hex"), mrConfigId: snp.mrConfigId, rtMr3: snp.rtMr3 };
    }
    if (!/^(?:[a-fA-F0-9]{2})+$/.test(quote)) throw new TeeError("TEE_CPU_POLICY_REJECTED");
    const bytes = Buffer.from(quote, "hex");
    const pcs = new IntelPcs({ signal });
    const collateral = await withAbort(options.collateral
      ? options.collateral(INTEL_PCS_URL, bytes) : pcs.dcap(Quote.parse(bytes), intel), signal);
    const checked = (options.verify ?? verify)(bytes, collateral, Math.floor(Date.now() / 1000));
    await pcs.commit();
    const td = checked.report.asTd10();
    if (!td) throw new TeeError("TEE_CPU_POLICY_REJECTED");
    options.onRating(rateAuthenticatedTdxHost(checked.status, td.teeTcbSvn, collateral));
    return { tcbStatus: checked.status, advisoryIds: checked.advisory_ids, debugEnabled: !!(td.tdAttributes[0]! & 1), reportData: td.reportData, mrConfigId: td.mrConfigId, rtMr3: td.rtMr3 };
  };
}
