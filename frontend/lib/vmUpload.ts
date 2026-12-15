// Chunked upload for weekly exports: each request carries at most CHUNK bytes, so
// files larger than the reverse proxy's per-request limit (100 MB) still upload.
// Every chunk carries its SHA-256; the server joins the chunks in order and checks
// the file digest (SHA-256 of the per-chunk hex digests). Only one chunk is held in
// memory at a time, and an interrupted upload resumes from the chunks already received.
import { ApiError, vmFetch, vmGet, vmPost } from "./vmApi";

export const CHUNK = 16 * 1024 * 1024;
const RETRIES = 4;

const hex = (buf: ArrayBuffer) => Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

async function sha256(data: ArrayBuffer | Uint8Array): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

type Status = { index: number; chunks: number; chunk_size: number; received: number[]; status: string; file_name: string; size: number };

export type UploadProgress = (sentBytes: number, totalBytes: number) => void;

/** Upload one file into an open batch; `index` resumes an earlier start. Returns the file index. */
export async function uploadFileChunked(batchId: string, file: File, onProgress: UploadProgress,
                                        signal?: AbortSignal, index?: number): Promise<number> {
  let st: Status;
  if (index === undefined) {
    const s = await vmPost<Status>(`/uploads/batches/${batchId}/chunked`, { file_name: file.name, size: file.size, chunk_size: CHUNK });
    st = { ...s, received: [] } as Status;
  } else {
    st = await vmGet<Status>(`/uploads/batches/${batchId}/chunked/${index}`);
    if (st.file_name !== file.name || st.size !== file.size) throw new Error(`${file.name} is not the file that was being uploaded`);
    if (st.status !== "receiving") return st.index;
  }
  const have = new Set(st.received);
  const digests: string[] = [];
  let sent = 0;
  for (let n = 0; n < st.chunks; n++) {
    if (signal?.aborted) throw new Error("Upload cancelled");
    const blob = file.slice(n * st.chunk_size, Math.min(file.size, (n + 1) * st.chunk_size));
    const data = new Uint8Array(await blob.arrayBuffer());
    const d = await sha256(data);
    digests.push(d);
    if (!have.has(n)) {
      for (let attempt = 0; ; attempt++) {
        try {
          await vmFetch(`/uploads/batches/${batchId}/chunked/${st.index}/${n}`, {
            method: "PUT", body: data, signal, headers: { "Content-Type": "application/octet-stream", "X-Chunk-SHA256": d },
          });
          break;
        } catch (e) {
          const retriable = !(e instanceof ApiError) || [422, 429, 500, 502, 503, 504].includes(e.status);
          if (signal?.aborted || !retriable || attempt >= RETRIES) throw e;
          await sleep(1000 * 2 ** attempt);
        }
      }
    }
    sent += blob.size;
    onProgress(sent, file.size);
  }
  const fileDigest = await sha256(new TextEncoder().encode(digests.join("")));
  await vmPost(`/uploads/batches/${batchId}/chunked/${st.index}/complete`, { file_digest: fileDigest });
  return st.index;
}

// Remember an in-progress batch so the page can offer to resume after a reload.
const KEY = "vm.upload.inprogress";
export type Pending = { batchId: string; week: string; kind: string; files: { name: string; size: number; index?: number; done?: boolean }[] };
export function savePending(p: Pending | null) {
  try { if (p) localStorage.setItem(KEY, JSON.stringify(p)); else localStorage.removeItem(KEY); } catch { /* storage unavailable */ }
}
export function loadPending(): Pending | null {
  try { const v = localStorage.getItem(KEY); return v ? (JSON.parse(v) as Pending) : null; } catch { return null; }
}
