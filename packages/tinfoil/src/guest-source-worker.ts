import { parentPort, workerData } from "node:worker_threads";
import { verifyCommitObject, verifyTreeListing } from "./guest-source.js";

type Task = { kind: "commit"; commit: string; bytes: Uint8Array } | { kind: "tree"; tree: string; bytes: Uint8Array; paths: string[] };
try {
  const task = workerData as Task;
  const bytes = Buffer.from(task.bytes);
  parentPort!.postMessage(task.kind === "commit"
    ? { tree: verifyCommitObject(task.commit, bytes) }
    : { blobs: [...verifyTreeListing(task.tree, bytes, task.paths)] });
} catch {
  parentPort!.postMessage({ error: true });
}
